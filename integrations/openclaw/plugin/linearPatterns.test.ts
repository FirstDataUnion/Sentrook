/**
 * Patterns rewritten to match in linear time (see backtracking.test.ts) give the same answers as the forms they
 * replace, checked against those forms on random inputs built from the characters that matter. Where a rewrite is
 * code rather than a regex, a scaling check also times it on the input that was slow.
 */
import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { test } from "node:test";

import { THREAD_SUFFIX } from "./planir.ts";
import { KEY_LINE_BREAKS, NOT_SECRET_KEY, notSecretKey } from "./redact.ts";
import * as scaling from "./scaling.testutil.ts";
import { targetsOf } from "./selfEdit.ts";
import { daysOf } from "./setupReport.ts";
import { trimChars, trimEndChars } from "./text.ts";

/** A seeded generator, so a failure names an input that reproduces. */
function rng(seed: number) {
  let s = seed >>> 0;
  const next = () => ((s = (Math.imul(s, 1664525) + 1013904223) >>> 0) / 2 ** 32);
  return { pick: <T>(xs: readonly T[]): T => xs[Math.floor(next() * xs.length)]!, int: (n: number) => Math.floor(next() * n) };
}
const texts = (seed: number, parts: readonly string[], n = 4000, max = 10) => {
  const r = rng(seed);
  return Array.from({ length: n }, () => Array.from({ length: r.int(max + 1) }, () => r.pick(parts)).join(""));
};

test("trimEndChars and trimChars remove what the regexes did", () => {
  for (const s of texts(1, ["/", "*", ".", "=", " ", "\t", "\r", "\n", "a", "\0", "é"])) {
    assert.equal(trimEndChars(s, "/"), s.replace(/\/+$/, ""), JSON.stringify(s));
    assert.equal(trimEndChars(s, "."), s.replace(/\.+$/, ""), JSON.stringify(s));
    assert.equal(trimEndChars(s, "="), s.replace(/=+$/, ""), JSON.stringify(s));
    assert.equal(trimEndChars(s, "/*"), s.replace(/[/*]+$/, ""), JSON.stringify(s));
    assert.equal(trimChars(s, " \t\r\n"), s.replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, ""), JSON.stringify(s));
  }
});

test("notSecretKey answers as the single regex with the run-on words did", () => {
  const reference = new RegExp(
    NOT_SECRET_KEY.source.replace("(?:^|[_.-])(?:", "(?:^|[_.-])(?:trace\\w*|span\\w*|request\\w*|thread\\w*|"),
    NOT_SECRET_KEY.flags,
  );
  assert.notEqual(reference.source, NOT_SECRET_KEY.source);
  const parts = ["span", "SPAN", "Trace", "request", "thread", "ſpan", "_", "_", "-", ".", "id", "ID", "0", "x", "é"];
  let yes = 0;
  for (const key of [...texts(2, [...parts, "\n", " ", "\0", "ts", "parent", "key"]), "", "span", "_span", "a.trace_x"]) {
    assert.equal(notSecretKey(key), reference.test(key), JSON.stringify(key));
    yes += Number(notSecretKey(key));
  }
  assert.ok(yes > 500, `only ${yes} keys were not secret: the inputs do not exercise the words`);
});

test("notSecretKey takes linear time on a long run of word parts, whether or not it reaches the end", () => {
  // A run that stops short of the end (the slow case of the single regex), and one that reaches it, so every `_` in it
  // is a place a word could start.
  for (const [unit, tail] of [["_SPAN0", "\0"], ["_x", ""]] as const) {
    scaling.assertLinear((d) => `6${unit.repeat(Math.floor(2_000_000 / unit.length / d))}${tail}`, notSecretKey, unit);
  }
});

test("KEY_LINE_BREAKS removes what the regex matched from inside a run of backslashes did", () => {
  for (const s of texts(3, ["\\", "\\", "\\", "r", "n", "t", " ", "\n", "x"], 4000, 14)) {
    assert.equal(s.replace(KEY_LINE_BREAKS, ""), s.replace(/\\+[rnt]|\s+/g, ""), JSON.stringify(s));
  }
});

test("a patch's files are the same with the header indent kept to its line", () => {
  const before = /^\s*\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$/gm;
  const headers = ["*** Add File: a.md", "*** Update File: b/c.md", "*** Move to: d", "*** Delete File: e"];
  for (const input of texts(4, [...headers, "\n", "\n", "\r\n", " ", "\t", " ", "x", "***"], 3000, 12)) {
    const want = [...input.matchAll(before)].map((m) => m[1]!.trim());
    assert.deepEqual(targetsOf("apply_patch", { input }), want, JSON.stringify(input));
  }
});

test("a number spelled as text reads the same", () => {
  const before = /^\s*[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?\s*$/;
  const read = (raw: string) => daysOf({ days: before.test(raw) ? Number(raw) : undefined });
  for (const raw of texts(5, ["1", "7", "0", ".", "e", "E", "+", "-", " ", "x"], 4000, 8)) {
    assert.equal(daysOf({ days: raw }), read(raw), JSON.stringify(raw));
  }
});

test("a thread or topic suffix is stripped as before, and also when a line break follows it", () => {
  const before = /(?:^|:)(?:thread|topic):.*$/i;
  for (const key of texts(6, ["agent", ":", "main", "thread", "TOPIC", "topic", "9", "x"], 3000, 10)) {
    assert.equal(key.replace(THREAD_SUFFIX, ""), key.replace(before, ""), key);
  }
  assert.equal("agent:main:discord:channel:1:thread:2\nx".replace(THREAD_SUFFIX, ""), "agent:main:discord:channel:1");
});
