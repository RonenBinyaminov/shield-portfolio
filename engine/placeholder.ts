// Shield's placeholder <SECRET:slug#n>: the one home of its format.
//
// A slug is lowercase letters, digits and hyphens. A number is a positive safe integer,
// written in its canonical digits (no leading zero). A placeholder that fits the pattern but
// not these rules, such as #01 or a number beyond the safe integers, is not well-formed:
// placeholdersIn leaves it out, so nothing reserves or restores it.

import { NO_STEPS, type Steps } from './limits'

// The placeholder pattern, its number in group 1. The flag g makes it stateful: test and
// exec move lastIndex. Callers use hasPlaceholder and placeholdersIn, which own their state.
export const PLACEHOLDER_RE: RegExp = /<SECRET:[a-z0-9-]+#(\d+)>/g

const SLUG = /^[a-z0-9-]+$/
const CANONICAL = /^[1-9]\d*$/

// Private copies with their own state. ONE has no flag g, so test keeps no position.
const ONE = new RegExp(PLACEHOLDER_RE.source)
const PARTS = /<SECRET:([a-z0-9-]+)#(\d+)>/g

export function isSlug(slug: unknown): slug is string {
  return typeof slug === 'string' && SLUG.test(slug)
}

export function isPlaceholderNumber(n: unknown): n is number {
  return typeof n === 'number' && Number.isSafeInteger(n) && n >= 1
}

// <SECRET:slug#n>. A slug that is not a string of lowercase letters, digits and hyphens, or
// a number that is not a positive safe integer, throws a RangeError, so every placeholder
// made here is well-formed.
export function placeholder(slug: string, n: number): string {
  if (!isSlug(slug)) throw new RangeError('placeholder: the slug is not lowercase letters, digits and hyphens')
  if (!isPlaceholderNumber(n)) throw new RangeError('placeholder: the number is not a positive safe integer')
  return `<SECRET:${slug}#${n}>`
}

// Whether text holds anything in the placeholder pattern, well-formed or not: true for any text
// that fits it, a number with leading zeros (#01) or beyond the safe integers included, while
// placeholdersIn gives only the well-formed ones. The same answer on every call.
export function hasPlaceholder(text: string): boolean {
  return ONE.test(text)
}

export type PlaceholderAt = { start: number; end: number; slug: string; n: number }

// The well-formed placeholders in text, in order: the digits are the canonical form of a
// positive safe integer. steps, from a scan with limits, counts one step per placeholder.
export function placeholdersIn(text: string, steps: Steps = NO_STEPS): PlaceholderAt[] {
  const out: PlaceholderAt[] = []
  PARTS.lastIndex = 0
  for (let m = PARTS.exec(text); m !== null; m = PARTS.exec(text)) {
    steps.step()
    const digits = m[2]!, n = Number(digits)
    if (!CANONICAL.test(digits) || !isPlaceholderNumber(n) || String(n) !== digits) continue
    out.push({ start: m.index, end: m.index + m[0].length, slug: m[1]!, n })
  }
  PARTS.lastIndex = 0
  return out
}
