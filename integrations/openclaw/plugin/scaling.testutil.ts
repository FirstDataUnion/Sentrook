/**
 * Checks that work grows linearly with its input, judged the same way on a fast laptop and a busy CI runner. A test
 * helper only: it is not in the package's `files` list, and the pack check refuses it in the tarball.
 *
 * This is the scanner's check (`sentrook/tests/scaling.py`) ported rule for rule, with the same constants
 * (`scaling.test.ts` compares them). What it guards against is super-linear work: a regex that backtracks, a loop
 * inside a loop. That shows in how the time grows with the input, not in how long one run takes, so a test never
 * compares a time with a number. `assertLinear(make, work, what)` instead:
 *
 * - builds the input at 1/16, 1/4 and full size with `make(d)` (d is the divisor), outside the clock, and times only
 *   `work(input)`;
 * - measures CPU time (`process.cpuUsage()`, user + system), so the time a test worker spends waiting for a CPU on a
 *   shared runner does not count;
 * - calls `work` once untimed first (JIT compilation, compiled patterns, first-call setup);
 * - repeats each call until a sample has spent at least MIN_SAMPLE_S of CPU, takes SAMPLES samples per size in turn
 *   (so a slow patch on the machine hits every size, not one), and keeps the fastest of each;
 * - fits the growth exponent, the slope of log(time) over log(size): about 1.0 for linear work, 1.1 for n log n, 2.0
 *   for quadratic;
 * - fails above THRESHOLD, but only after measuring every size again and still reading over it;
 * - fails a full-size call under FLOOR_S as too small to measure, rather than passing it unmeasured.
 *
 * V8 has no switch to pause the garbage collector the way the scanner's check does, so when the tests run with
 * `--expose-gc` (the `test` script does) the heap is collected before each sample, outside the clock.
 *
 * Hangs are the per-test timeout's job (`--test-timeout` in the `test` script), not this check's.
 * `SENTROOK_SCALING_REPORT=<path>` appends one JSON line per check, in the scanner's report format.
 */
import assert from "node:assert/strict";
import { appendFileSync } from "node:fs";
import { basename } from "node:path";

/** The sizes, as divisors of the full input: a 16x span. */
export const DIVISORS: readonly number[] = [16, 4, 1];
/** Above this growth exponent the work is super-linear. Linear work reads about 1.0, quadratic 2.0. */
export const THRESHOLD = 1.5;
/** A sample repeats the call until it has spent this much CPU, so a small size is timed as reliably as a large one. */
export const MIN_SAMPLE_S = 0.05;
/** Samples per size; the fastest counts. */
export const SAMPLES = 3;
/** A full-size call faster than this is too small for its growth to show: the test must enlarge its input. */
export const FLOOR_S = 0.002;
/** The most calls in one sample, whatever the timer says (it guards a timer that does not advance). */
export const MAX_CALLS = 100_000;
/** A sample also stops after this much wall-clock time, so work that waits ends its sample quickly. A loop guard only. */
export const MAX_SAMPLE_WALL_S = 1.0;
export const REPORT_ENV = "SENTROOK_SCALING_REPORT";

/** `call(work, x)` returns the CPU seconds of one call of `work(x)`. */
export type Call = <T>(work: (x: T) => unknown, x: T) => number;

/** One call's CPU time, user plus system, in seconds. */
export const cpuCall: Call = (work, x) => {
  const t0 = process.cpuUsage();
  work(x);
  const spent = process.cpuUsage(t0);
  return (spent.user + spent.system) / 1e6;
};

/** Least-squares slope of log(time) over log(size), where size is 1/divisor. */
export function exponent(divisors: readonly number[], seconds: readonly number[]): number {
  assert.equal(divisors.length, seconds.length);
  const xs = divisors.map((d) => -Math.log(d));
  const ys = seconds.map((s) => Math.log(Math.max(s, 1e-12)));
  const mx = xs.reduce((a, b) => a + b, 0) / xs.length;
  const my = ys.reduce((a, b) => a + b, 0) / ys.length;
  let num = 0;
  let den = 0;
  for (let i = 0; i < xs.length; i++) {
    num += (xs[i] - mx) * (ys[i] - my);
    den += (xs[i] - mx) ** 2;
  }
  return num / den;
}

export type Reading = {
  what: string;
  divisors: number[];
  /** Per call, the fastest sample at each size. */
  seconds: number[];
  exponent: number;
  remeasured: boolean;
};

export type ScalingOptions = {
  call?: Call;
  threshold?: number;
  minSampleS?: number;
  samples?: number;
  floorS?: number;
  maxSampleWallS?: number;
  /** Run before each sample, outside the clock. Defaults to a full collection when `--expose-gc` is on. */
  beforeSample?: () => void;
};

const collect = () => (globalThis as { gc?: () => void }).gc?.();

export class Scaling {
  readonly call: Call;
  readonly threshold: number;
  readonly minSampleS: number;
  readonly samples: number;
  readonly floorS: number;
  readonly maxSampleWallS: number;
  readonly beforeSample: () => void;

  constructor(options: ScalingOptions = {}) {
    this.call = options.call ?? cpuCall;
    this.threshold = options.threshold ?? THRESHOLD;
    this.minSampleS = options.minSampleS ?? MIN_SAMPLE_S;
    this.samples = options.samples ?? SAMPLES;
    this.floorS = options.floorS ?? FLOOR_S;
    this.maxSampleWallS = options.maxSampleWallS ?? MAX_SAMPLE_WALL_S;
    this.beforeSample = options.beforeSample ?? collect;
  }

  /** The mean CPU time of one call, over as many calls as it takes to spend minSampleS (or MAX_CALLS / the wall cap). */
  private sample<T>(work: (x: T) => unknown, x: T): number {
    this.beforeSample();
    let spent = 0;
    let calls = 0;
    const stopAt = performance.now() + this.maxSampleWallS * 1000;
    while (calls < MAX_CALLS) {
      spent += this.call(work, x);
      calls++;
      if (spent >= this.minSampleS || performance.now() >= stopAt) break;
    }
    return spent / calls;
  }

  private measure<T>(work: (x: T) => unknown, inputs: Map<number, T>, divisors: readonly number[]): number[] {
    const best = divisors.map(() => Infinity);
    for (let s = 0; s < this.samples; s++) {
      divisors.forEach((d, i) => {
        best[i] = Math.min(best[i], this.sample(work, inputs.get(d) as T));
      });
    }
    return best;
  }

  /** Measures without judging (see `assertLinear`); re-measures once if the first reading is over the threshold. */
  read<T>(make: (d: number) => T, work: (x: T) => unknown, what = "", divisors: readonly number[] = DIVISORS, remeasure = true): Reading {
    const inputs = new Map(divisors.map((d) => [d, make(d)] as const));
    work(inputs.get(divisors[0]) as T); // warm-up: JIT, compiled patterns, first-call setup
    let seconds = this.measure(work, inputs, divisors);
    let growth = exponent(divisors, seconds);
    let remeasured = false;
    if (remeasure && growth > this.threshold && seconds[seconds.length - 1] >= this.floorS) {
      const again = this.measure(work, inputs, divisors);
      seconds = seconds.map((s, i) => Math.min(s, again[i]));
      growth = exponent(divisors, seconds);
      remeasured = true;
    }
    const reading: Reading = { what, divisors: [...divisors], seconds, exponent: growth, remeasured };
    report(reading);
    return reading;
  }

  /**
   * `make(d)` builds the input at 1/d of its full size; `work(x)` is the code under test, the only part timed. Fails
   * if the time grows faster than about linearly (see the module comment).
   */
  assertLinear<T>(make: (d: number) => T, work: (x: T) => unknown, what = ""): Reading {
    const reading = this.read(make, work, what);
    const sizes = reading.divisors.map((d, i) => `1/${d}: ${(reading.seconds[i] * 1e3).toFixed(2)} ms`).join(", ");
    const full = reading.seconds[reading.seconds.length - 1];
    assert.ok(
      full >= this.floorS,
      `${what}: the full-size call takes ${(full * 1e3).toFixed(2)} ms of CPU, under the ${this.floorS * 1e3} ms floor: ` +
        "too small to show how it grows. Enlarge the input.",
    );
    assert.ok(
      reading.exponent <= this.threshold,
      `${what}: time grows as size^${reading.exponent.toFixed(2)} (limit ${this.threshold}; linear is about 1, quadratic 2), ` +
        `read twice. CPU time per call: ${sizes}. Super-linear work?`,
    );
    return reading;
  }
}

function report(reading: Reading): void {
  const path = process.env[REPORT_ENV];
  if (!path) return;
  const line = { test: `integrations/openclaw/plugin/${basename(process.argv[1] ?? "")}`, ...reading };
  appendFileSync(path, JSON.stringify(line) + "\n", "utf8");
}

const shared = new Scaling();

/** The check with its defaults: see `Scaling.assertLinear`. */
export function assertLinear<T>(make: (d: number) => T, work: (x: T) => unknown, what = ""): Reading {
  return shared.assertLinear(make, work, what);
}
