/**
 * The scaling check in `scaling.testutil.ts`. Its decisions are tested with a scripted timer, so they do not depend on
 * the machine; one test at the end runs real work, with the threshold far from both readings.
 */
import "./testEnv.testutil.ts";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as scaling from "./scaling.testutil.ts";
import { DIVISORS, SAMPLES, Scaling, THRESHOLD, exponent } from "./scaling.testutil.ts";

/**
 * A check whose `call` returns `seconds(d, n)` for the n-th timed call at divisor d (the input is the divisor itself),
 * and the list of divisors in the order they were timed.
 */
function scripted(seconds: (d: number, n: number) => number, options: scaling.ScalingOptions = {}) {
  const order: number[] = [];
  const counts = new Map<number, number>();
  const call = ((_work: unknown, x: number) => {
    counts.set(x, (counts.get(x) ?? 0) + 1);
    order.push(x);
    return seconds(x, counts.get(x)!);
  }) as scaling.Call;
  return { check: new Scaling({ minSampleS: 0, beforeSample: () => {}, call, ...options }), order };
}

const run = (check: Scaling, what = "work") => check.assertLinear((d) => d, () => {}, what);
const close = (a: number, b: number, tol = 1e-9) => Math.abs(a - b) <= tol;

// ---- the same rules as the scanner's check ------------------------------------------------------------------------

test("the constants are the scanner's: sentrook/tests/scaling.py", () => {
  const py = readFileSync(fileURLToPath(new URL("../../../sentrook/tests/scaling.py", import.meta.url)), "utf8");
  const constant = (name: string) => {
    const m = py.match(new RegExp(`^${name}(?:: [^=]+)? = (.+)$`, "m"));
    assert.ok(m, `${name} not found in scaling.py`);
    return m[1].trim();
  };
  const num = (name: string) => Number(constant(name).replaceAll("_", ""));
  assert.deepEqual(constant("DIVISORS").replace(/[()\s]/g, "").split(",").filter(Boolean).map(Number), [...DIVISORS]);
  assert.equal(num("THRESHOLD"), scaling.THRESHOLD);
  assert.equal(num("MIN_SAMPLE_S"), scaling.MIN_SAMPLE_S);
  assert.equal(num("SAMPLES"), scaling.SAMPLES);
  assert.equal(num("FLOOR_S"), scaling.FLOOR_S);
  assert.equal(num("MAX_CALLS"), scaling.MAX_CALLS);
  assert.equal(num("MAX_SAMPLE_WALL_S"), scaling.MAX_SAMPLE_WALL_S);
  assert.equal(constant("REPORT_ENV"), JSON.stringify(scaling.REPORT_ENV));
});

// ---- the fit ------------------------------------------------------------------------------------------------------

test("the fit is exact on a power law", () => {
  for (const k of [0.5, 1, 1.5, 2, 3]) {
    assert.ok(close(exponent(DIVISORS, DIVISORS.map((d) => (1 / d) ** k)), k), String(k));
  }
});

test("a constant slowdown does not change the fit, and one size slowed twice moves it by at most a quarter", () => {
  const linear = DIVISORS.map((d) => 0.1 / d);
  assert.ok(close(exponent(DIVISORS, linear), exponent(DIVISORS, linear.map((s) => 3 * s))));
  for (let i = 0; i < DIVISORS.length; i++) {
    const slowed = linear.map((s, j) => (j === i ? 2 * s : s));
    assert.ok(Math.abs(exponent(DIVISORS, slowed) - 1) <= 0.25 + 1e-9, String(i));
  }
});

// ---- must stay silent ---------------------------------------------------------------------------------------------

test("linear work passes, first time", () => {
  const reading = run(scripted((d) => 0.2 / d).check);
  assert.ok(close(reading.exponent, 1) && !reading.remeasured);
});

test("n log n work passes, and linear work on a slow machine passes", () => {
  const full = 1_000_000;
  assert.ok(run(scripted((d) => 1e-7 * (full / d) * Math.log(full / d)).check).exponent < 1.2);
  run(scripted((d) => 40 / d).check);
});

test("a full size slowed on the first pass only passes after measuring again", () => {
  // Another process takes the CPU during every first-pass full-size sample: the reading is over the threshold, the
  // second pass is not, and the fastest of each size counts.
  const reading = run(scripted((d, n) => (d === 1 && n <= SAMPLES ? 0.8 : 0.1 / d)).check);
  assert.ok(reading.remeasured && close(reading.exponent, 1));
});

test("one slow sample among several does not count", () => {
  assert.equal(run(scripted((d, n) => (n === 1 ? 5 : 0.1) / d).check).remeasured, false);
});

// ---- must fire ----------------------------------------------------------------------------------------------------

test("quadratic work fails after measuring again, and the failure names each size and its time", () => {
  const { check, order } = scripted((d) => 0.5 / d ** 2);
  assert.throws(() => run(check, "quadratic"), (err: Error) => {
    assert.match(err.message, /^quadratic: time grows as size\^2\.00 .*read twice.*Super-linear/);
    for (const d of DIVISORS) assert.ok(err.message.includes(`1/${d}:`), err.message);
    return true;
  });
  assert.equal(order.length, 2 * SAMPLES * DIVISORS.length);
});

test("work just over the threshold fails, and quadratic work on a slow machine fails", () => {
  assert.throws(() => run(scripted((d) => (1 / d) ** (THRESHOLD + 0.05)).check), /Super-linear/);
  assert.throws(() => run(scripted((d) => 30 / d ** 2).check), /Super-linear/);
});

test("a full-size call under the floor fails as too small, and is not measured again", () => {
  const { check, order } = scripted((d) => 0.001 / d);
  assert.throws(() => run(check, "tiny"), /tiny: the full-size call .* too small to show how it grows/);
  assert.equal(order.length, SAMPLES * DIVISORS.length);
});

// ---- how it measures ----------------------------------------------------------------------------------------------

test("sizes are timed in turn, so a slow patch hits each size", () => {
  const { check, order } = scripted((d) => 0.1 / d);
  run(check);
  assert.deepEqual(order, Array.from({ length: SAMPLES }, () => DIVISORS).flat());
});

test("a sample repeats the call until it has spent enough", () => {
  const { check, order } = scripted(() => 0.01, { minSampleS: 0.05 });
  const reading = run(check); // constant time: exponent 0, over the floor
  assert.equal(order.length, 5 * SAMPLES * DIVISORS.length);
  assert.ok(reading.seconds.every((s) => close(s, 0.01)));
});

test("work that waits instead of using CPU ends each sample soon, and fails as too small", () => {
  const calls: number[] = [];
  const idle = new Int32Array(new SharedArrayBuffer(4));
  const call = ((_work: unknown, x: number) => {
    calls.push(x);
    Atomics.wait(idle, 0, 0, 5); // blocks without spending CPU
    return 0;
  }) as scaling.Call;
  const check = new Scaling({ call, maxSampleWallS: 0.02, beforeSample: () => {} });
  assert.throws(() => run(check, "sleeps"), /too small/);
  assert.ok(calls.length < 20 * SAMPLES * DIVISORS.length, String(calls.length));
});

test("only work is timed, it is warmed up first, and the heap is collected before each sample", () => {
  const built: number[] = [];
  const worked: number[] = [];
  let collected = 0;
  const call = (<T>(work: (x: T) => unknown, x: T) => {
    work(x);
    return 0.1 / (x as number);
  }) as scaling.Call;
  new Scaling({ call, minSampleS: 0, beforeSample: () => collected++ }).assertLinear(
    (d) => (built.push(d), d),
    (x) => worked.push(x),
    "w",
  );
  assert.deepEqual([...built].sort(), [...DIVISORS].sort());
  assert.equal(worked[0], DIVISORS[0]); // the warm-up call, untimed
  assert.equal(worked.length, 1 + SAMPLES * DIVISORS.length);
  assert.equal(collected, SAMPLES * DIVISORS.length);
});

test("the real timer counts CPU time, not waiting", () => {
  const idle = new Int32Array(new SharedArrayBuffer(4));
  assert.ok(scaling.cpuCall(() => Atomics.wait(idle, 0, 0, 50), null) < 0.02);
});

test("the test script exposes the collector, so the default check collects before each sample", () => {
  assert.equal(typeof (globalThis as { gc?: unknown }).gc, "function");
});

// ---- reports ------------------------------------------------------------------------------------------------------

test("a report line is written per check, in the scanner's format", () => {
  const report = path.join(mkdtempSync(path.join(tmpdir(), "sentrook-scaling-")), "scaling.jsonl");
  const before = process.env[scaling.REPORT_ENV];
  process.env[scaling.REPORT_ENV] = report;
  try {
    run(scripted((d) => 0.1 / d).check, "reported");
  } finally {
    if (before === undefined) delete process.env[scaling.REPORT_ENV];
    else process.env[scaling.REPORT_ENV] = before;
  }
  const rows = readFileSync(report, "utf8").trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(rows.length, 1);
  assert.equal(rows[0].what, "reported");
  assert.deepEqual(rows[0].divisors, [...DIVISORS]);
  assert.ok(close(rows[0].exponent, 1));
  assert.match(rows[0].test, /scaling\.test\.ts$/);
});

// ---- real work, once ----------------------------------------------------------------------------------------------

test("real quadratic work fails and real linear work passes", () => {
  // With the real CPU timer: both readings are far from the threshold, so a busy machine cannot move either across it.
  const quadratic = /QQ\w*?z/; // each start scans to the end of the run of Q
  assert.throws(() => scaling.assertLinear((d) => "Q".repeat(16_000 / d), (s) => quadratic.test(s), "quadratic"), /Super-linear/);
  const linear = scaling.assertLinear((d) => "Q".repeat(16_000_000 / d), (s) => /Qz/.test(s), "linear");
  assert.ok(linear.exponent < THRESHOLD - 0.3, String(linear.exponent));
});
