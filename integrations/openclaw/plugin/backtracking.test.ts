/**
 * Every regex in the plugin's sources is checked for catastrophic backtracking by recheck, a static ReDoS analyser, so
 * a pattern whose match time grows faster than linearly with its input (nested or overlapping repeats, an unanchored
 * `x+$`) fails here before anything runs, on any machine.
 *
 * Checked: every regex literal, every `RegExp("…")` call whose arguments are literals, and every pattern the modules
 * build with `RegExp` while they load. A pattern built from runtime data when a function runs is not seen.
 *
 * The analysis has no time limits (only step limits), so its verdict does not depend on the machine.
 */
import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

import * as acorn from "acorn";
import { check, type Diagnostics } from "recheck";

const DIR = path.dirname(fileURLToPath(import.meta.url));

/**
 * Patterns recheck flags that are kept anyway, each with the reason its match time stays linear. Keep it short: fix the
 * pattern instead where you can.
 */
const ALLOWED: ReadonlyArray<{ source: string; flags: string; why: string }> = [];

type Found = { source: string; flags: string; where: string };

/** The regex literals and literal `RegExp(…)` calls in one module, and where it calls `RegExp` with other values. */
function regexesIn(file: string, source: string): { found: Found[]; dynamic: string[] } {
  const js = file.endsWith(".ts") ? stripTypeScriptTypes(source, { mode: "strip" }) : source;
  const found: Found[] = [];
  const dynamic: string[] = [];
  const literal = (n: any): string | null =>
    n?.type === "Literal" && typeof n.value === "string"
      ? n.value
      : n?.type === "TemplateLiteral" && n.expressions.length === 0
        ? n.quasis[0].value.cooked
        : null;
  const walk = (n: any): void => {
    if (!n || typeof n.type !== "string") return;
    const where = () => `${file}:${n.loc.start.line}`;
    if (n.type === "Literal" && n.regex) found.push({ source: n.regex.pattern, flags: n.regex.flags, where: where() });
    if (
      (n.type === "NewExpression" || n.type === "CallExpression") &&
      n.callee.type === "Identifier" &&
      n.callee.name === "RegExp"
    ) {
      const [pattern, flags] = n.arguments;
      const p = literal(pattern);
      const f = flags === undefined ? "" : literal(flags);
      if (p !== null && f !== null) found.push({ source: p, flags: f, where: where() });
      else dynamic.push(where());
    }
    for (const [key, value] of Object.entries(n)) {
      if (key === "loc") continue;
      if (Array.isArray(value)) value.forEach(walk);
      else if (value && typeof value === "object") walk(value);
    }
  };
  walk(acorn.parse(js, { ecmaVersion: "latest", sourceType: "module", locations: true }));
  return { found, dynamic };
}

/** The shipped modules: the `.ts` and `.js` entries of `files` in package.json. */
function shippedModules(): string[] {
  const pkg = JSON.parse(readFileSync(path.join(DIR, "package.json"), "utf8")) as { files: string[] };
  return pkg.files.filter((f) => /\.(?:ts|js)$/.test(f));
}

/** The patterns `RegExp` builds while the modules load, recorded by a stand-in for the global `RegExp`. */
async function builtAtLoad(modules: string[]): Promise<Found[]> {
  const found: Found[] = [];
  const Real = globalThis.RegExp;
  const record = (args: unknown[]) => {
    const [p, f] = args;
    const source = p instanceof Real ? p.source : String(p);
    const flags = f === undefined ? (p instanceof Real ? p.flags : "") : String(f);
    found.push({ source, flags, where: "built at module load" });
  };
  globalThis.RegExp = new Proxy(Real, {
    construct(target, args, newTarget) {
      record(args);
      return Reflect.construct(target, args, newTarget === globalThis.RegExp ? target : newTarget);
    },
    apply(target, self, args) {
      record(args);
      return Reflect.apply(target, self, args);
    },
  });
  try {
    for (const m of modules.filter((f) => f.endsWith(".ts"))) await import(pathToFileURL(path.join(DIR, m)).href);
  } finally {
    globalThis.RegExp = Real;
  }
  return found;
}

/**
 * recheck's verdict on one pattern: null when it is safe, else what is wrong. Nothing in it reads the clock, so a slow
 * machine gets the same verdict as a fast one: the time limits are off (the analysis is bounded by step counts), and
 * recall validation is skipped (it times the attack it found, and calls the pattern safe when the attack runs fast).
 */
async function problem(source: string, flags: string): Promise<string | null> {
  // The `d` flag (match indices) only adds to what a match returns; recheck does not take it.
  const r: Diagnostics = await check(source, flags.replace("d", ""), {
    timeout: null,
    attackTimeout: null,
    incubationTimeout: null,
    seedingTimeout: null,
    recallTimeout: -1,
  });
  if (r.status === "safe") return null;
  if (r.status === "vulnerable") {
    const c = r.complexity;
    const growth = c.type === "polynomial" ? `polynomial (degree ${c.degree})` : "exponential";
    return `${growth}; attack ${r.attack.pattern}`;
  }
  return `not analysed: ${r.error.kind}${"message" in r.error ? ` (${r.error.message})` : ""}`;
}

// ---- the analyser: what it must flag and what it must pass --------------------------------------------------------

for (const [source, growth] of [
  ["(a+)+$", "exponential"],
  ["(\\w|\\d)+x", "exponential"],
  ["\\s*\\s*x", "polynomial"],
  ["\\/+$", "polynomial"],
  ["^\\s*[+-]?(?:\\d+\\.?\\d*|\\.\\d+)\\s*$", "polynomial"],
] as const) {
  test(`recheck flags ${source} as ${growth}`, async () => {
    assert.match((await problem(source, "")) ?? "safe", new RegExp(`^${growth}`));
  });
}

for (const [source, flags] of [
  ["^[a-z]+$", ""],
  ["\\{(E\\d+)\\}", "g"],
  ["gh[pousr]_[A-Za-z0-9]{20,}", "g"],
  ["(?<![\\\\])\\\\+[rnt]|\\s+", "g"],
  ["^\\s*\\*\\*\\* (?:Add File|Move to): (.+)$", ""],
] as const) {
  test(`recheck passes ${source}`, async () => {
    assert.equal(await problem(source, flags), null);
  });
}

test("a pattern recheck cannot analyse is reported, not passed", async () => {
  assert.match((await problem("(?:\\w+)+x", "v")) ?? "safe", /^not analysed/);
});

// ---- the collector ------------------------------------------------------------------------------------------------

test("the collector finds literals and literal RegExp calls, and names the calls it cannot read", () => {
  const src = [
    "const a: RegExp = /x+y/gi;",
    'const b = new RegExp("p(q)", "m");',
    "const c = RegExp(`r`);",
    "const d = new RegExp(`${a.source}z`);",
    "function e(s: string) { return new RegExp(s, 'g'); }",
    'const f = "/not a regex/";',
  ].join("\n");
  const { found, dynamic } = regexesIn("m.ts", src);
  assert.deepEqual(
    found.map((p) => [p.source, p.flags, p.where]),
    [
      ["x+y", "gi", "m.ts:1"],
      ["p(q)", "m", "m.ts:2"],
      ["r", "", "m.ts:3"],
    ],
  );
  assert.deepEqual(dynamic, ["m.ts:4", "m.ts:5"]);
});

// ---- the plugin's patterns ----------------------------------------------------------------------------------------

// Each pattern is its own test, so the per-test timeout bounds the analysis of one pattern, not of every pattern in
// the plugin: the whole set takes minutes on a busy CI runner, and one pattern alone can take most of a minute.

const key = (p: { source: string; flags: string }) => `${p.flags}/${p.source}`;
const modules = shippedModules();
const all: Found[] = [];
for (const m of modules) all.push(...regexesIn(m, readFileSync(path.join(DIR, m), "utf8")).found);
all.push(...(await builtAtLoad(modules)));
const unique = new Map<string, Found>();
for (const p of all) if (!unique.has(key(p))) unique.set(key(p), p);
const allowed = new Set(ALLOWED.map(key));

test("the collector still reads the plugin's sources", () => {
  assert.ok(all.length > 200, `only ${all.length} patterns found: is the collector still reading the sources?`);
});

for (const p of unique.values()) {
  if (allowed.has(key(p))) continue;
  const shown = p.source.length > 60 ? `${p.source.slice(0, 60)}…` : p.source;
  test(`no super-linear backtracking: ${p.where} /${shown}/${p.flags}`, async () => {
    const why = await problem(p.source, p.flags);
    assert.equal(
      why,
      null,
      `${p.where}: /${p.source}/${p.flags}: ${why}\nfix this pattern (or allowlist it in ALLOWED with the reason it stays linear)`,
    );
  });
}

test("every allowlisted pattern is still in the plugin and still flagged", async () => {
  const stale: string[] = [];
  for (const a of ALLOWED) if (!unique.has(key(a)) || (await problem(a.source, a.flags)) === null) stale.push(a.source);
  assert.deepEqual(stale, [], "allowlisted patterns that are no longer flagged, or no longer in the plugin: remove them");
});
