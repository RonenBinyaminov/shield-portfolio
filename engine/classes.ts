// The class copy of a value: one ASCII stand-in per character, chosen by the character's Unicode
// class, so the tests written for English letters can judge a value of any script. The copy is
// for judging only. It is never logged, stored, returned in a finding or put in an error.
//
//   ASCII                                  itself
//   a capital or titlecase letter          one of UPPER_STANDINS, by code point modulo 7
//   a lowercase letter, a letter of a      one of LOWER_STANDINS, by code point modulo 7
//   script with no case, a combining mark
//   a decimal digit                        the digit of the code point modulo 10
//   any other number                       7
//   anything else, a lone surrogate too    ~
//
// The stand-in letters hold no vowel and no hex digit, so a copy of a value wholly outside ASCII
// spells no word of the engine's word lists and never reads as a hex ID, by construction. The test
// asks the placeholder tests and the scheme start of the space form, for copies of up to 5 letters.
// A value that mixes ASCII letters with stand-ins is not covered by that. A code point above
// U+FFFF writes its stand-in twice, so the copy has the length of the original in UTF-16 units
// and an offset on it holds on the original.
// Every function here is one linear walk.

export const LOWER_STANDINS = 'gjkqvwz'
export const UPPER_STANDINS = 'GJKQVWZ'

// Each class is tested in place at an index (sticky), so no string is built per character. The
// likeliest class outside ASCII, a letter with no case or a lowercase letter, is asked first. The
// classes do not overlap, so the order changes no answer.
const LOWER = /[\p{Ll}\p{Lo}\p{Lm}\p{M}]/uy
const UPPER = /[\p{Lu}\p{Lt}]/uy
const DECIMAL = /\p{Nd}/uy
const NUMBER = /\p{N}/uy
const UNCASED = /\p{Lo}/u

export function isAscii(value: string): boolean {
  for (let i = 0; i < value.length; i++) if (value.charCodeAt(i) > 0x7f) return false
  return true
}

// Whether the class re holds the character at i of value.
function isAt(re: RegExp, value: string, i: number): boolean {
  re.lastIndex = i
  return re.test(value)
}

// The stand-in of the character outside ASCII whose code point cp starts at i of value.
function standIn(value: string, i: number, cp: number): string {
  if (isAt(LOWER, value, i)) return LOWER_STANDINS[cp % 7]!
  if (isAt(UPPER, value, i)) return UPPER_STANDINS[cp % 7]!
  if (isAt(DECIMAL, value, i)) return String(cp % 10)
  if (isAt(NUMBER, value, i)) return '7'
  return '~'
}

export function classCopy(value: string): string {
  let out = ''
  for (let i = 0; i < value.length; ) {
    const c = value.charCodeAt(i)
    if (c <= 0x7f) {
      out += value[i]
      i += 1
      continue
    }
    const cp = value.codePointAt(i)!
    const st = standIn(value, i, cp)
    if (cp > 0xffff) {
      out += st + st
      i += 2
    } else {
      out += st
      i += 1
    }
  }
  return out
}

// True when the value holds a letter of a script with no letter case (Hebrew, Arabic, Chinese).
export function hasUncased(value: string): boolean {
  return UNCASED.test(value)
}
