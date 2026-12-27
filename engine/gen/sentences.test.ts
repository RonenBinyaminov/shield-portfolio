import { expect, test } from 'claude-code/testing'
import { seeded } from './megabytes'
import { sentenceText } from './sentences'

// A line with every letter, digit and sign a value can hold replaced by one stand-in, so two draws
// of the same structure give the same string while their values differ.
const skeleton = (t: string): string => t.replace(/[\p{L}\p{N}!@#%]/gu, 'x')

test('2,000 seeded sentence lines: no throw, and every secret and ID stands in its text', () => {
  for (let seed = 1; seed <= 2000; seed++) {
    let threw = false, inText = false
    try {
      const d = sentenceText(seeded(seed))
      inText = [...d.secrets, ...d.ids].every((v) => v.length > 0 && d.text.includes(v))
    } catch {
      threw = true
    }
    expect([seed, threw, inText]).toEqual([seed, false, true])
  }
})

test('the same seed gives the same structure, and the seeds give more than one', () => {
  const seen = new Set<string>()
  for (let seed = 1; seed <= 200; seed++) {
    const a = sentenceText(seeded(seed)), b = sentenceText(seeded(seed))
    expect([seed, skeleton(a.text) === skeleton(b.text), a.secrets.length === b.secrets.length, a.ids.length === b.ids.length]).toEqual([seed, true, true, true])
    seen.add(skeleton(a.text))
  }
  expect(seen.size > 100).toBe(true)
})
