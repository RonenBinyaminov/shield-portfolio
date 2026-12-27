// Test-only: time bounds that hold when several suites run at once. No test compares two single
// timings. A row is timed between two runs of a fixed small loop of plain string work (the
// calibration), and its bound is the floor of a quiet machine scaled by how much slower the
// slower of the two calibrations ran than on a quiet machine. A loaded machine slows both alike,
// a quadratic or runaway path still costs many times the bound.
//
// QUIET_CAL_MS: the calibration in the mod runtime (claude plugin test) on the owner's machine
// with nothing else running, 33 to 42 ms over five runs on 2026-12-19.
export const QUIET_CAL_MS = 35
const CAL_ROUNDS = 3_000

// The time of the calibration loop, in milliseconds.
export function calibrate(): number {
  const t0 = performance.now()
  let n = 0
  for (let i = 0; i < CAL_ROUNDS; i++) {
    const s = ('password: abc' + i + ' ').repeat(40)
    n += s.indexOf('abc' + (i + 1)) + s.split(' ').length + s.replace(/a/g, 'b').length
  }
  // the work is used, so it is not left out
  if (n === -1) throw new Error('never')
  return performance.now() - t0
}

// floorMs on a quiet machine, scaled up by a calibration that ran slower than QUIET_CAL_MS.
export function scaledBound(floorMs: number, calMs: number): number {
  return floorMs * Math.max(1, calMs / QUIET_CAL_MS)
}

// Runs fn between two calibrations: its time, the bound it is held to, and what it threw.
export function timed(floorMs: number, fn: () => void): { ms: number; bound: number; threw: boolean } {
  const before = calibrate()
  let threw = false
  const t0 = performance.now()
  try {
    fn()
  } catch {
    threw = true
  }
  const ms = performance.now() - t0
  const after = calibrate()
  return { ms, bound: scaledBound(floorMs, Math.max(before, after)), threw }
}

// Whether ms, timed right after the calibration before (taken before the row), is under floorMs
// scaled by the slower of that calibration and one taken now.
export function within(ms: number, floorMs: number, before: number): boolean {
  return ms < scaledBound(floorMs, Math.max(before, calibrate()))
}

// How the time grows from a size to four times the size. run(n) prepares one size and gives what is timed. Of
// each size the best run counts, since a busy machine makes a run longer and never shorter, and of three at
// least. Whether four times the size took less than ten times the time: an even walk takes four, a square one
// sixteen.
export function growsEvenly(n: number, run: (n: number) => () => void): boolean {
  const sizes = [run(n), run(4 * n)], least = [Infinity, Infinity]
  for (let k = 1; k <= 12; k++) {
    for (const [i, f] of sizes.entries()) {
      const t0 = performance.now()
      f()
      least[i] = Math.min(least[i]!, performance.now() - t0)
    }
    if (k >= 3 && least[1]! < 10 * least[0]!) return true
  }
  return false
}
