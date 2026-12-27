// The shape of a value: a short class word built from its length and its character classes only.
// The corpus tool (tools/measure) agrees with it on the classes only: for a value outside ASCII it
// names another alphabet. It may be logged, stored and shown: it holds no character of the value,
// and two values of the same alphabet, length and classes give one word.
//
// The word is the alphabet, the length and the classes in brackets, as in alnum40[aA9]:
//   alphabet  hex, alnum, b64, b64url, ascii (printable, no space), other
//   length    exact up to 64, then 65-99, 100-199, 200-499, 500+
//   classes   a lowercase, A capital, 9 digit, # any other sign
// A value with a character outside ASCII is of the alphabet other, and its classes are read from
// its class copy (classes.ts), so a letter of any script counts as a letter and not as a sign.
// Every test below is one linear walk of the value.

import { classCopy, isAscii } from './classes'

const lengthWord = (n: number): string => (n <= 64 ? String(n) : n < 100 ? '65-99' : n < 200 ? '100-199' : n < 500 ? '200-499' : '500+')

function alphabetOf(v: string): string {
  if (/^[0-9a-fA-F]+$/.test(v)) return 'hex'
  if (/^[A-Za-z0-9]+$/.test(v)) return 'alnum'
  if (/^[A-Za-z0-9+/=]+$/.test(v)) return 'b64'
  if (/^[A-Za-z0-9_\-=]+$/.test(v)) return 'b64url'
  if (/^[!-~]+$/.test(v)) return 'ascii'
  return 'other'
}

export function shapeOf(value: string): string {
  // alphabetOf already gives other to a value outside ASCII.
  const c = isAscii(value) ? value : classCopy(value)
  const classes = (/[a-z]/.test(c) ? 'a' : '') + (/[A-Z]/.test(c) ? 'A' : '') + (/\d/.test(c) ? '9' : '') + (/[^A-Za-z0-9]/.test(c) ? '#' : '')
  return `${alphabetOf(value)}${lengthWord(value.length)}[${classes}]`
}
