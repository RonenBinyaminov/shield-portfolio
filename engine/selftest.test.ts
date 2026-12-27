// The self-test of the engine: a token and a known value it makes up at run time, masked,
// restored and found in base64. A failing assertion prints booleans and lengths, never a value.
import { expect, test } from 'claude-code/testing'

import { findIn, SessionValues, TYPED } from './pipeline'
import { SELF_TEST_REASONS, selfTest } from './selftest'

test('selfTest() passes on this build and its reason never holds a value', () => {
  const runs = Array.from({ length: 20 }, () => selfTest())
  expect(runs.filter((r) => r !== undefined).length).toBe(0)
  // every reason it can give is a fixed sentence: short, and no rule of the engine finds anything in it
  const reasons = Object.values(SELF_TEST_REASONS)
  const found = reasons.map((r) => findIn(r, 'typed', TYPED, new SessionValues(1)).findings.length)
  expect([reasons.length >= 4, reasons.every((r) => r.length > 0 && r.length <= 80), found.every((n) => n === 0)]).toEqual([true, true, true])
})

test('the self-test checks a key block in tool output, with a fixed reason of its own', () => {
  const reasons = Object.values(SELF_TEST_REASONS)
  expect([reasons.includes(SELF_TEST_REASONS.keyMissed), new Set(reasons).size === reasons.length, reasons.length]).toEqual([true, true, 7])
})

test('the self-test checks the answer of a machine row by every rule, with a fixed reason of its own', () => {
  const reasons = Object.values(SELF_TEST_REASONS)
  expect([typeof SELF_TEST_REASONS.outputMissed, reasons.includes(SELF_TEST_REASONS.outputMissed), new Set(reasons).size === reasons.length, selfTest()]).toEqual(['string', true, true, undefined])
})
