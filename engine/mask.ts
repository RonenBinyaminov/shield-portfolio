// The vault, mask and restore. mask replaces each finding's value with <SECRET:slug#n> and
// the vault keeps the value under its number, so the same value always gets the same number.
// restore is the one way back from a placeholder to its value.
//
// The vault lives in module memory and never leaves the machine. Nothing it exposes holds a
// value: entries() gives numbers, slugs, types and lengths, JSON gives the same, and String,
// a template or concatenation give only the count. valueOf(n) gives a value, for restore, and
// surerTexts() gives those a surer rule found, for the comparison of surer.ts.
//
// The format of a placeholder lives in placeholder.ts. PLACEHOLDER_RE and placeholder are
// exported here too.

import { asMeant } from './normalize'
import { isPlaceholderNumber, isSlug, placeholder, placeholdersIn } from './placeholder'
import type { Finding, Tier } from './types'

export { placeholder, PLACEHOLDER_RE } from './placeholder'

export type VaultEntry = { n: number; slug: string; type: string; length: number }
// What the first finding of a value said about itself, kept beside its slug and type.
export type FirstLabels = { tier: Tier; notify: boolean }

// slugs: every slug the vault was asked to write for this number. slug is the first.
type Held = { slug: string; type: string; value: string; slugs: Set<string>; first?: FirstLabels }
// What rules surer than a keyword rule found at the places of a number. isValue: its value itself.
// texts: other texts, a part of the value or the value in another form, as they were found.
type SurerFinds = { isValue: boolean; texts: Set<string> }

export class Vault {
  // Private fields: enumeration, JSON and object inspection do not reach them.
  #next: number
  #numberOf = new Map<string, number>()
  // The key of each value that was held before it was ever masked (keyFor), and how many were given so far.
  #keyOf = new Map<string, number>()
  #keys = 0
  #held = new Map<number, Held>()
  // The numbers whose value a rule surer than a keyword rule found, the first time or later, or in
  // whose place one found something, the last found last. One stays when its value is forgotten: an
  // Undo may put it back, and no other value ever takes it. letGo drops it when no Undo can.
  #surer = new Map<number, SurerFinds>()
  // Numbers at or above #next that are never handed out: they stand in a text given to mask.
  #reserved = new Set<number>()

  // next is the first number to hand out, 1 when not given. The caller keeps vault.next with
  // the conversation and starts the next vault from it, so a number never comes to mean a
  // second value.
  constructor(next = 1) {
    if (!isPlaceholderNumber(next)) throw new RangeError('Vault: the first number is not a positive safe integer')
    this.#next = next
  }

  // The next number that would be handed out. Never a reserved one.
  get next(): number {
    return this.#next
  }

  // The number of a value. A value already held keeps its number, whatever slug it is asked
  // with now, and its entry keeps the slug and type it was first given. Every slug asked for
  // is recorded, for restore. A new value gets the next number that is not reserved. Numbers
  // only grow, so a forgotten number is never handed out again.
  // first, when given for a new value, is kept as the tier and notify of its first finding. Given
  // again for a value already held, it only tells that a surer rule found the value too (surer).
  numberFor(value: string, slug: string, type: string, first?: FirstLabels): number {
    if (typeof value !== 'string' || value.length === 0) throw new TypeError('Vault: only a non-empty string gets a number')
    if (!isSlug(slug)) throw new RangeError('Vault: the slug is not lowercase letters, digits and hyphens')
    const known = this.#numberOf.get(value)
    if (known !== undefined) {
      this.#held.get(known)!.slugs.add(slug)
      if (first !== undefined && first.tier !== 'suspected') this.setSurer(known)
      return known
    }
    if (!isPlaceholderNumber(this.#next)) throw new RangeError('Vault: no safe number is left to hand out')
    const n = this.#next++
    this.#skipReserved()
    // A flat copy, not the value as given. In V8 a slice of 13 or more characters points into
    // its parent string, so holding the slice would keep alive every text that brought a new
    // value, a megabyte of tool output for one token. The concatenation is flattened when it
    // is sliced, and the slice then points into that new copy only.
    const flat = (' ' + value).slice(1)
    this.#numberOf.set(flat, n)
    this.#held.set(n, { slug, type, value: flat, slugs: new Set([slug]), first: first === undefined ? undefined : { tier: first.tier, notify: first.notify } })
    if (first !== undefined && first.tier !== 'suspected') this.setSurer(n)
    return n
  }

  // The number a value is held under, or its key: the session may know a value before it masks it (pipeline.ts).
  // A key is below zero, so no placeholder names it, and valueOf and entry answer for it as for a number.
  // numberFor gives the value a number where it is masked the first time, and the key stays beside it.
  keyFor(value: string, slug: string, type: string, first: FirstLabels): number {
    const known = this.#numberOf.get(value) ?? this.#keyOf.get(value)
    if (known !== undefined) return known
    const k = -(++this.#keys), flat = (' ' + value).slice(1) // a flat copy, as in numberFor
    this.#keyOf.set(flat, k)
    this.#held.set(k, { slug, type, value: flat, slugs: new Set([slug]), first: { tier: first.tier, notify: first.notify } })
    return k
  }

  // The key of a value, undefined when it has none, and the last one that was given, 0 when none was.
  keyOf(value: string): number | undefined {
    return this.#keyOf.get(value)
  }

  get lastKey(): number {
    return -this.#keys
  }

  // Rules surer than a keyword rule found these texts at a place that n masks (Finding.surer). Left out,
  // the value itself. They are kept as they were found and not as the whole value: a short one says
  // nothing as a part of a longer text (surer.ts), and what stands around one, a user name or a host,
  // is no secret. n is the last found now. No effect on a number the vault does not hold.
  setSurer(n: number, found?: readonly string[]): void {
    const h = this.#held.get(n)
    if (h === undefined) return
    const finds = this.#surer.get(n) ?? { isValue: false, texts: new Set<string>() }
    for (const t of (found ?? [h.value]).map(asMeant)) {
      if (t === asMeant(h.value)) finds.isValue = true
      else finds.texts.add((' ' + t).slice(1)) // a flat copy, as in numberFor
    }
    // a Map leaves a number it holds where it is
    this.#surer.delete(n)
    this.#surer.set(n, finds)
  }

  // Number n is never handed out. No effect on a number the vault holds or has passed, and
  // anything that is not a positive safe integer is ignored.
  reserve(n: number): void {
    if (!isPlaceholderNumber(n) || n < this.#next) return
    this.#reserved.add(n)
    this.#skipReserved()
  }

  #skipReserved(): void {
    while (this.#reserved.has(this.#next)) {
      this.#reserved.delete(this.#next)
      this.#next++
    }
  }

  // Whether the vault holds n and was asked to write it with this slug. For restore.
  wrote(n: number, slug: string): boolean {
    return this.#held.get(n)?.slugs.has(slug) === true
  }

  // The value held under n, undefined when n was never handed out or was forgotten.
  valueOf(n: number): string | undefined {
    return this.#held.get(n)?.value
  }

  // The entry of n, a copy without the value, with the first finding's tier and notify when they
  // were given. undefined when n was never handed out or was forgotten.
  entry(n: number): (VaultEntry & { first?: FirstLabels }) | undefined {
    const h = this.#held.get(n)
    if (h === undefined) return undefined
    const e: VaultEntry & { first?: FirstLabels } = { n, slug: h.slug, type: h.type, length: h.value.length }
    if (h.first !== undefined) e.first = { ...h.first }
    return e
  }

  // The numbers held now at whose places a rule surer than a keyword rule found something, the last
  // found first.
  surer(): number[] {
    return [...this.#surer.keys()].reverse().filter((n) => this.#held.has(n))
  }

  // What such rules found there, in the order of surer().
  surerTexts(): string[] {
    return this.surer().flatMap((n) => {
      const { isValue, texts } = this.#surer.get(n)!
      return isValue ? [this.#held.get(n)!.value, ...texts] : [...texts]
    })
  }

  // Copies sorted by number. length is the value's length in UTF-16 code units. A value with a key alone has none.
  entries(): VaultEntry[] {
    return [...this.#held].filter(([n]) => n > 0)
      .map(([n, h]) => ({ n, slug: h.slug, type: h.type, length: h.value.length }))
      .sort((a, b) => a.n - b.n)
  }

  // Undo of a release: n holds value again, with its first slug, type and labels. Only when n was
  // handed out by this vault (below next), holds nothing now, and value is held under no other
  // number. Otherwise nothing changes and the answer is false.
  putBack(n: number, value: string, slug: string, type: string, first?: FirstLabels): boolean {
    if (!isPlaceholderNumber(n) || n >= this.#next || this.#held.has(n)) return false
    if (typeof value !== 'string' || value.length === 0 || this.#numberOf.has(value) || !isSlug(slug)) return false
    const flat = (' ' + value).slice(1)
    this.#numberOf.set(flat, n)
    this.#held.set(n, { slug, type, value: flat, slugs: new Set([slug]), first: first === undefined ? undefined : { tier: first.tier, notify: first.notify } })
    return true
  }

  // Another slug, type and first labels for a number that is held: a mark of the local model found the
  // value first, and now a rule did (pipeline.ts). Every slug written so far still restores.
  relabel(n: number, slug: string, type: string, first?: FirstLabels): void {
    const h = this.#held.get(n)
    if (h === undefined || !isSlug(slug)) return
    h.slugs.add(slug)
    h.slug = slug
    h.type = type
    h.first = first === undefined ? undefined : { tier: first.tier, notify: first.notify }
  }

  // The value of a number, or of a key, leaves the vault. What is held under the other of the two stays.
  forget(n: number): void {
    const h = this.#held.get(n)
    if (h === undefined) return
    this.#held.delete(n)
    const names = n < 0 ? this.#keyOf : this.#numberOf
    names.delete(h.value)
  }

  // No Undo brings n back any more: what surer rules found at its places leaves the vault too. No effect while n is
  // held.
  letGo(n: number): void {
    if (!this.#held.has(n)) this.#surer.delete(n)
  }

  toJSON(): VaultEntry[] {
    return this.entries()
  }

  toString(): string {
    const count = this.#held.size
    return `Vault(${count} ${count === 1 ? 'value' : 'values'})`
  }

  // valueOf is also the name JavaScript calls to turn an object into a primitive. Every such
  // conversion comes here instead and gets the count.
  [Symbol.toPrimitive](): string {
    return this.toString()
  }
}

const RULE_ID = /^[a-z0-9-]+$/

// Which finding, for an error message: a rule id only when it fits the id format, so a
// message cannot carry text from a finding, and its offsets as numbers only.
function where(f: Finding): string {
  const rule = typeof f.rule === 'string' && RULE_ID.test(f.rule) ? `rule ${f.rule}` : 'unknown rule'
  const show = (x: unknown): string => (typeof x === 'number' ? String(x) : 'not a number')
  return `${rule} at offsets ${show(f.start)} to ${show(f.end)}`
}

// Checks findings against raw before anything changes, and returns them sorted by start: each
// span is a non-empty integer range inside raw, each slug fits a placeholder, each value is the
// text at its span, no two findings overlap, and a finding that names a number (Finding.n)
// names one the vault holds. A failure throws a RangeError that names the rule and the
// offsets, never the value. Nothing is changed.
export function checkFindings(raw: string, findings: readonly Finding[], vault: Vault): Finding[] {
  for (const f of findings) {
    if (!Number.isSafeInteger(f.start) || !Number.isSafeInteger(f.end) || f.start < 0 || f.start >= f.end || f.end > raw.length) {
      throw new RangeError(`mask: ${where(f)} is empty or outside the text of length ${raw.length}`)
    }
    if (!isSlug(f.slug)) throw new RangeError(`mask: ${where(f)} has a slug that is not lowercase letters, digits and hyphens`)
    if (f.value !== raw.slice(f.start, f.end)) throw new RangeError(`mask: ${where(f)} carries a value that is not the text at its span`)
    if (f.n !== undefined && (!isPlaceholderNumber(f.n) || vault.valueOf(f.n) === undefined)) {
      throw new RangeError(`mask: ${where(f)} names a number the vault does not hold`)
    }
  }
  const sorted = [...findings].sort((a, b) => a.start - b.start)
  for (let i = 1; i < sorted.length; i++) {
    const a = sorted[i - 1]!, b = sorted[i]!
    if (b.start < a.end) throw new RangeError(`mask: ${where(a)} overlaps ${where(b)}`)
  }
  return sorted
}

// raw with each finding's span replaced by its placeholder: the finding's own slug and the
// number of its value. The value is raw.slice(start, end), the exact original text, so a
// restore gives the same characters back, but for the backslashes that Markdown writes before
// an underscore: they are no part of a value (asMeant of normalize.ts).
//
// A finding with n set takes that number: its placeholder is <SECRET:slug#n>, the slug is
// recorded for n (for restore), and no number is handed out for it. This is how a value
// found in another form (base64, URL-encoded, escaped) is written under the number of the
// value it stands for. Restore then gives that value, not the encoded form.
//
// Every finding is checked by checkFindings before anything changes. A failure throws a
// RangeError that names the rule and the offsets, never the value, and leaves the vault as it
// was. The caller fails closed on a throw.
//
// A well-formed placeholder already in raw stays as it is. When the vault does not hold its
// number, the number is reserved before any number is handed out, so the new values of this
// call and of every later call get other numbers.
//
// Findings may come in any order, and the caller's array is not changed. Numbers are handed
// out in text order. The result is built left to right from slices of raw, so every offset
// refers to raw as given and a megabyte with thousands of findings costs one pass.
export function mask(raw: string, findings: readonly Finding[], vault: Vault): string {
  const sorted = checkFindings(raw, findings, vault)
  // Each finding may need a new number. Refused here, before the first one is handed out.
  if (sorted.length > Number.MAX_SAFE_INTEGER - vault.next + 1) throw new RangeError('mask: the vault has fewer numbers left than there are findings')

  for (const p of placeholdersIn(raw)) if (vault.valueOf(p.n) === undefined) vault.reserve(p.n)
  const numbers = sorted.map((f) => {
    if (f.n === undefined) return vault.numberFor(asMeant(f.value), f.slug, f.type)
    vault.numberFor(vault.valueOf(f.n)!, f.slug, f.type) // records the slug for restore, gives f.n back
    return f.n
  })
  const parts: string[] = []
  let pos = 0
  sorted.forEach((f, i) => {
    parts.push(raw.slice(pos, f.start), placeholder(f.slug, numbers[i]!))
    pos = f.end
  })
  parts.push(raw.slice(pos))
  return parts.join('')
}

// text with each placeholder that this vault wrote put back to its value, in one pass. A
// placeholder is restored only when it is well-formed, the vault holds its number, and the
// slug is one the vault wrote for that number. Every other placeholder stays as it is. A
// value that holds a placeholder itself is put back once and not read again.
//
// Limit: a placeholder pasted from another conversation, whose number this vault already
// handed out under the same slug, cannot be told apart from one this vault wrote. It is
// restored to this vault's value.
export function restore(text: string, vault: Vault): string {
  const parts: string[] = []
  let pos = 0
  for (const p of placeholdersIn(text)) {
    if (!vault.wrote(p.n, p.slug)) continue
    parts.push(text.slice(pos, p.start), vault.valueOf(p.n)!)
    pos = p.end
  }
  parts.push(text.slice(pos))
  return parts.join('')
}
