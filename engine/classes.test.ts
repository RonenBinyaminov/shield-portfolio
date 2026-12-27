// classCopy: one ASCII stand-in per character, by its Unicode class. The values here are single
// characters named by code point and runs of the stand-in letters, never a secret.
import { expect, test } from 'claude-code/testing'

import { classCopy, hasUncased, isAscii } from './classes'
import { SCHEME_START } from './rules-keyword'
import { isPlaceholder, isTemplatePlaceholder } from './values'

test('classCopy: ASCII is itself', () => {
  const all = Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)).join('')
  expect(classCopy(all)).toBe(all)
  expect(isAscii(all)).toBe(true)
})

test('classCopy: one stand-in per class, by code point', () => {
  const lower = (cp: number) => 'gjkqvwz'[cp % 7]!, upper = (cp: number) => 'GJKQVWZ'[cp % 7]!
  const cases: Array<[number, string]> = [
    [0x05d0, lower(0x05d0)], [0x05ea, lower(0x05ea)],   // Hebrew letters, no case
    [0x0627, lower(0x0627)],                             // an Arabic letter, no case
    [0x0436, lower(0x0436)], [0x0416, upper(0x0416)],   // Cyrillic lowercase and capital
    [0x03b4, lower(0x03b4)], [0x0394, upper(0x0394)],   // Greek lowercase and capital
    [0x01c5, upper(0x01c5)],                             // a titlecase letter
    [0x05b8, lower(0x05b8)], [0x0301, lower(0x0301)],   // combining marks
    [0x0663, String(0x0663 % 10)],                       // an Arabic-Indic digit
    [0x00bd, '7'], [0x2167, '7'],                        // a fraction, a Roman numeral
    [0x20ac, '~'], [0x05be, '~'], [0x00a0, '~'],         // a currency sign, Hebrew punctuation, a no-break space
  ]
  for (const [cp, want] of cases) expect([cp.toString(16), classCopy(String.fromCodePoint(cp))]).toEqual([cp.toString(16), want])
})

test('classCopy: the length of the original in UTF-16 units, also above the basic plane', () => {
  const astralCapital = String.fromCodePoint(0x10400), emoji = String.fromCodePoint(0x1f600)
  expect(classCopy(astralCapital)).toBe('GJKQVWZ'[0x10400 % 7]!.repeat(2))
  expect(classCopy(emoji)).toBe('~~')
  expect(classCopy('\ud800')).toBe('~')               // a lone surrogate
  const mixed = 'ab' + astralCapital + String.fromCodePoint(0x05d0) + emoji + '9'
  expect(classCopy(mixed).length).toBe(mixed.length)
})

test('classCopy: one letter repeated stays one letter repeated, and hasUncased tells a script with no case', () => {
  const alef = String.fromCodePoint(0x05d0)
  expect(new Set(classCopy(alef.repeat(6))).size).toBe(1)
  expect([hasUncased(alef), hasUncased(String.fromCodePoint(0x0436)), hasUncased('abc')]).toEqual([true, false, false])
})

test('a copy of letters never spells a filler word, a placeholder or the name of a hash', { timeoutMs: 30_000 }, () => {
  for (const set of ['gjkqvwz', 'GJKQVWZ']) {
    const walk = (s: string): void => {
      if (s.length > 0) {
        const repeated = s.length >= 3 && new Set(s).size === 1
        expect([s, isTemplatePlaceholder(s), isPlaceholder(s), SCHEME_START.test(s)]).toEqual([s, repeated, repeated, false])
      }
      if (s.length < 5) for (const c of set) walk(s + c)
    }
    walk('')
  }
})
