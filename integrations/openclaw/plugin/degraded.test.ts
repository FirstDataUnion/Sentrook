/**
 * A degraded scan (`status: degraded`: one of the scanner's checks failed or timed out, a lookup fell back, content
 * was dropped or the session state was lost) is shown to the owner as weaker protection: on the review card, in the
 * block text, and in `why` and `history`. The texts are shared with the Hermes plugin's tests
 * (`integrations/fixtures/degraded`). Through the plugin: `hold.test.ts`.
 */

import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { DESCRIPTION_BUDGET, reviewCard, TITLE_MAX } from "./card.ts";
import { blockReason, DEGRADED_LINE } from "./decision.ts";
import { formatHistory, formatWhy, HISTORY_NOTE } from "./history.ts";

const FIXTURE = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../fixtures/degraded/cases.json", import.meta.url)), "utf8"),
) as {
  line: string;
  history_note: string;
  cards: { name: string; response: any; tool: string; why_id: string | null; hint?: any; remember?: boolean; openclaw: { title: string; description: string } }[];
  blocks: { name: string; response: any; text: string }[];
  log: any[];
  history: { newest_first: string; ok_only: string };
  why: Record<string, string>;
};
const LINE = FIXTURE.line;

test("the texts match the shared cases", () => {
  assert.equal(DEGRADED_LINE, LINE);
  assert.equal(HISTORY_NOTE, FIXTURE.history_note);
});

for (const c of FIXTURE.cards) {
  test(`review card: ${c.name}`, () => {
    const card = reviewCard(c.response, c.tool, { whyId: c.why_id, hint: c.hint ?? null, remember: c.remember ?? false });
    assert.deepEqual(card, c.openclaw);
    // Must fire on a degraded scan and stay silent on any other, whatever else gives way to fit the budget.
    assert.equal(card.description.split("\n").includes(LINE), c.response.status === "degraded");
    assert.ok(Array.from(card.description).length <= DESCRIPTION_BUDGET);
    assert.ok(Array.from(card.title).length <= TITLE_MAX);
  });
}

test("no answer line pushes the degraded line off the card", () => {
  // Must fire: whatever the card has to say about the answers, a degraded card keeps the line whole.
  for (const c of FIXTURE.cards.filter((c) => c.response.status === "degraded")) {
    for (const hint of [null, { kind: "destination", pattern: "paste.example.net" }])
      for (const remember of [false, true])
        for (const always of [false, true])
          for (const relaxed of [false, true]) {
            const card = reviewCard(c.response, c.tool, { whyId: c.why_id, hint, remember, always, relaxed });
            assert.ok(card.description.split("\n").includes(LINE), JSON.stringify({ name: c.name, hint, remember, always, relaxed }));
            assert.ok(Array.from(card.description).length <= DESCRIPTION_BUDGET);
          }
  }
});

for (const c of FIXTURE.blocks) {
  test(`block text: ${c.name}`, () => {
    assert.equal(blockReason(c.response), c.text);
  });
}

test("history marks a degraded scan and explains the mark", () => {
  const newestFirst = [...FIXTURE.log].reverse().map((scan) => [scan, null] as [any, null]);
  assert.equal(formatHistory(newestFirst, "/sentrook why"), FIXTURE.history.newest_first);
  // Must stay silent: with no degraded scan in the table there is no mark and no note.
  const okOnly = formatHistory([[FIXTURE.log[0], null]], "/sentrook why");
  assert.equal(okOnly, FIXTURE.history.ok_only);
  assert.ok(!okOnly.includes(FIXTURE.history_note));
});

for (const scan of FIXTURE.log) {
  test(`why says when protection was weaker: ${scan.request_id.slice(0, 8)}`, () => {
    const text = formatWhy(scan, null);
    assert.equal(text, FIXTURE.why[scan.request_id]);
    assert.equal(text.split("\n").includes(LINE), scan.response.status === "degraded");
  });
}
