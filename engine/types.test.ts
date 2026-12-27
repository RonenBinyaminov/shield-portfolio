import { expect, test } from 'claude-code/testing'
import type { Finding } from './types'
test('a finding carries offsets in the original text', () => {
  const f: Finding = { rule: 'r', slug: 's', type: 'T', tier: 'certain', start: 2, end: 5, value: 'abc', reason: 'x', notify: true }
  expect('__abc__'.slice(f.start, f.end)).toBe(f.value)
})
