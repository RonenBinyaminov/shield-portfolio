import { expect, test } from 'claude-code/testing'
import { MEGABYTES, MEGABYTES_KNOWN, PIPELINE_MEGABYTES } from './gen/megabytes'
import { KnownValues } from './known'
import { applyMask, EXACT, findIn, SessionValues, TYPED } from './pipeline'
import { scan, type ScanContext } from './scan'
import { timed } from './gen/timing'

// Every crafted megabyte shape of the reviewers, one test each, so a loaded machine cannot push
// several of them past the runner's own limit for a single test.
//
// The bound is 5,000 ms per shape, every shape at most a megabyte. Its job is to catch a
// quadratic or runaway path, which costs tens of seconds a megabyte in the mod runtime. That
// runtime is about 8 times slower than node on dense shapes (the cookie line: about 1,650 ms a
// megabyte there, 257 ms in node, 2026-12-18), so the 1,500 ms of the other suites is too low for
// these shapes. The real budget, 300 ms a megabyte in node, is measured by tools/bench. The bound
// is the floor of a quiet machine, scaled by a calibration timed around each call (gen/timing.ts),
// so several suites at once do not fail it.
const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
const BOUND_MS = 5000

test('the megabyte shapes have names of their own', () => {
  expect([MEGABYTES.length > 0, new Set(MEGABYTES.map((m) => m.id)).size]).toEqual([true, MEGABYTES.length])
})

for (const shape of MEGABYTES) {
  test(`${shape.id}: scans under 5,000 ms and does not throw`, { timeoutMs: 30_000 }, () => {
    const text = shape.build()
    const r = timed(BOUND_MS, () => void scan(text, CTX))
    expect([shape.id, text.length <= 1_000_000, r.threw, r.ms < r.bound]).toEqual([shape.id, true, false, true])
  })
}

// The shapes with stored values, each scanned with its own list.
test('the megabyte shapes with stored values have names of their own', () => {
  expect([MEGABYTES_KNOWN.length > 0, new Set(MEGABYTES_KNOWN.map((m) => m.id)).size]).toEqual([true, MEGABYTES_KNOWN.length])
})

for (const shape of MEGABYTES_KNOWN) {
  test(`${shape.id}: scans with its stored values under 5,000 ms and does not throw`, { timeoutMs: 30_000 }, () => {
    const { text, known } = shape.build()
    const r = timed(BOUND_MS, () => void scan(text, { door: 'typed', known }))
    expect([shape.id, text.length <= 1_000_000, r.threw, r.ms < r.bound]).toEqual([shape.id, true, false, true])
  })
}

// Task 1E fix round 1: every shape through the pipeline, findIn then applyMask under TYPED, in one
// session per shape. A value found in the shape is fed, and the second pass reads the text again.
for (const shape of MEGABYTES) {
  test(`${shape.id}: findIn and applyMask under 5,000 ms, no throw`, { timeoutMs: 30_000 }, () => {
    const text = shape.build()
    const r = timed(BOUND_MS, () => {
      const s = new SessionValues(1)
      applyMask(findIn(text, 'typed', TYPED, s), s)
    })
    expect([shape.id, r.threw, r.ms < r.bound]).toEqual([shape.id, false, true])
  })
}

// Task 1E fix round 2: values whose walk is long. Each call under the bound: findIn and applyMask
// under TYPED, then the same text again under EXACT in the same session.
for (const shape of PIPELINE_MEGABYTES) {
  test(`${shape.id}: each call under 5,000 ms, also the same text again under EXACT`, { timeoutMs: 60_000 }, () => {
    const text = shape.build(), s = new SessionValues(1), fast: boolean[] = []
    let threw = false
    for (const [door, policy] of [['typed', TYPED], ['tool-result', EXACT]] as const) {
      let found: ReturnType<typeof findIn> | undefined
      const a = timed(BOUND_MS, () => void (found = findIn(text, door, policy, s)))
      const b = timed(BOUND_MS, () => void (found !== undefined && applyMask(found, s)))
      threw ||= a.threw || b.threw
      fast.push(a.ms < a.bound, b.ms < b.bound)
    }
    expect([shape.id, threw, fast.length, fast.every((x) => x)]).toEqual([shape.id, false, 4, true])
  })
}
