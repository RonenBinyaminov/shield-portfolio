import { expect, test } from 'claude-code/testing'
import { FORMS, outcome } from './gen/forms'
import { KnownValues } from './known'
import { scan, type ScanContext } from './scan'

// The 230 line forms against their snapshot. A failure shows the form's id, the draw
// and the outcome, never the value.
const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
const DRAWS = 20

// 141 forms of the review, the 19 of version 5, Task 1 (the space form and a misspelled word),
// the 55 of version 8, Task 3 (a password with letters of any script) and the 15 of its fix wave.
test('the snapshot holds the 230 forms, each id once', () => {
  expect([FORMS.length, new Set(FORMS.map((f) => f.id)).size]).toEqual([230, 230])
})

test('every line form behaves as its snapshot, 20 draws each', { timeoutMs: 30_000 }, () => {
  for (const f of FORMS) for (let i = 0; i < DRAWS; i++) {
    const v = f.value(), t = f.build(v), hits = scan(t, CTX)
    expect([f.id, i, outcome(hits, t, v)]).toEqual([f.id, i, f.expect])
  }
})

test('outcome tells exact, covers and none apart, and a finding over part of the value is none', () => {
  const t = 'k=' + 'v'.repeat(10) + ' tail', at = 2, end = 12
  expect(outcome([{ start: at, end }], t, 'v'.repeat(10))).toBe('exact')
  expect(outcome([{ start: 0, end: end + 1 }], t, 'v'.repeat(10))).toBe('covers')
  expect(outcome([{ start: at + 1, end }], t, 'v'.repeat(10))).toBe('none')
  expect(outcome([{ start: end + 1, end: t.length }], t, 'v'.repeat(10))).toBe('none')
  expect(outcome([], t, 'v'.repeat(10))).toBe('none')
})
