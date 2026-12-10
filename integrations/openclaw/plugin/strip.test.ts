import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

import * as strip from "./strip.ts";

/** Shared with the Hermes plugin's tests: both hosts must give these exact bytes. */
const FIXTURE = fileURLToPath(new URL("../../fixtures/feedback/strip/cases.json", import.meta.url));
const CASES: any[] = JSON.parse(readFileSync(FIXTURE, "utf8")).cases;

function built(c: any): string {
  const case_ = strip.caseOf(structuredClone(c.scan), c.resolution);
  for (const d of c.drops) assert.ok(strip.drop(case_, d), d);
  return strip.text(case_);
}

for (const c of CASES) {
  test(`${c.name}: the check matches the shared golden`, () => {
    assert.equal(built(c), c.expected);
  });

  test(`${c.name}: must stay silent: planted people, addresses and content are gone`, () => {
    const out = built(c);
    for (const m of c.must_not_contain) assert.ok(!out.includes(m), m);
    for (const m of c.must_contain) assert.ok(out.includes(m), m);
  });
}

test("the same person keeps one placeholder", () => {
  const c = CASES.find((x) => x.name === "planted");
  const out = JSON.parse(built(c));
  assert.deepEqual(out.call.arguments.cc, ["person-A"]);
  assert.equal(out.scan.entities.E2.display, "person-A");
  assert.ok(out.scan.reasons[0].text.includes("person-A"));
  assert.equal(out.call.arguments.to, "email-A@example.org");
  assert.ok(out.removed.some((r: any) => r.field === "request.text" && r.why === "health"));
});

test("drop refuses fields that must stay or do not exist", () => {
  const case_ = strip.caseOf(structuredClone(CASES[0].scan), null);
  for (const bad of ["format", "removed", "nope", "call.nope.x", "history.9", ""]) assert.equal(strip.drop(case_, bad), false, bad);
  assert.equal(strip.drop(case_, "call.arguments"), true);
  assert.ok(!("arguments" in case_.call));
});

test("numbers print alike on both plugins", () => {
  assert.equal(strip.num(58.0), 58);
  assert.equal(strip.num(0.12345), 0.123);
  assert.equal(strip.num(true), null);
  assert.equal(strip.num(Number.NaN), null);
  assert.equal(strip.num(2 ** 60), null);
});

test("a lone surrogate becomes U+FFFD, as on Hermes", () => {
  const c = structuredClone(CASES[0]);
  c.scan.planir.request.text = "a\uD800b";
  const out = JSON.parse(strip.text(strip.caseOf(c.scan, null)));
  assert.equal(out.request.text, "a�b");
});
