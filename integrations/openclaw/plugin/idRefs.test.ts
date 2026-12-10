import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { idHash, sessionRef } from "./planir.ts";

const GOLDEN = JSON.parse(readFileSync(fileURLToPath(new URL("../../fixtures/id-refs/cases.json", import.meta.url)), "utf8"));

for (const c of GOLDEN.cases) {
  test(`id refs golden: ${c.name}`, () => {
    assert.equal(`${c.prefix}${idHash(GOLDEN.salt, c.id)}`, c.ref);
    assert.equal(`${c.prefix}${idHash(GOLDEN.other_salt, c.id)}`, c.ref_other_salt);
    assert.notEqual(c.ref, c.ref_other_salt);
  });
}

test("a session's ref depends on the install's salt, and keeps its form", () => {
  const key = "agent:main:telegram:direct:447700900123";
  assert.notEqual(sessionRef(key, "salt-a"), sessionRef(key, "salt-b"));
  assert.equal(sessionRef(key, "salt-a"), sessionRef(key, "salt-a"));
  assert.match(sessionRef(key, "salt-a"), /^s_[0-9a-f]{12}$/);
});
