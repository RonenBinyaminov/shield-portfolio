// Exact match on values Shield was told about: the owner's own secrets (the values of
// his .dev.vars files and environment variables) and every secret masked earlier in
// the session. A stored value is found as itself, URL-encoded, behind string or HTML
// escapes, across line breaks and diff or quote markers, and inside base64 or base64url
// at any byte alignment, wrapped or not. A result is an exact match of the value or of
// one of its encodings, and for base64 the rest of the base64 run on the same line.
// This is the one source that also runs on tool output.
// Values live in #private fields only. A result, a name list and a log carry names and
// offsets, never a value.

import { isTokenEnd, isTokenStart } from './edges'
import { base64Cores, base64Spans, type Base64Core } from './known-base64'
import { CHECK_EVERY, NO_STEPS, Steps, type ScanLimits } from './limits'
import { scanCopy } from './normalize'
import { isTemplatePlaceholder } from './values'

export type KnownEncoding = 'plain' | 'base64' | 'url' | 'escaped'

export interface KnownHit {
  name: string
  start: number
  end: number
  encoding: KnownEncoding
}

const MIN_LENGTH = 8
// A word-like value shorter than this needs the edges of a token on both sides (edges.ts).
const WORD_LIKE_BELOW = 16
const WORD_LIKE = /^(?:[A-Za-z]+[0-9]{0,4}|[0-9]+)$/
const ALNUM = /[A-Za-z0-9]/
// Whether a stored value is such a word. Any other is found at any place, with or without an edge.
export const asksForEdges = (stored: string): boolean => stored.length < WORD_LIKE_BELOW && WORD_LIKE.test(stored)

// ---------- the tolerant matcher ----------

// Rank of a form, and of a match: the highest rank any of its characters used.
const PLAIN = 0, ESCAPED = 1, URL = 2
const RANK_NAME: KnownEncoding[] = ['plain', 'escaped', 'url']

// One way to write one character of a value. `ci`: compare in either letter case (for
// hex digits). This also accepts \U002B and \X2B, which is harmless: no text holds them
// by accident next to the rest of a stored value. `nl`: a line break of the value, which
// a diff or quote marker and indentation may follow when more of the value comes after.
type Form = { s: string; ci: boolean; rank: number; nl: boolean }

const HTML: Record<string, string[]> = {
  '&': ['&amp;'],
  '<': ['&lt;'],
  '>': ['&gt;'],
  '"': ['&quot;'],
  "'": ['&#39;', '&#x27;', '&apos;'],
}

const hex = (n: number, width: number): string => n.toString(16).padStart(width, '0')

// Every form of one character (one code point, or one lone surrogate).
function formsOf(c: string): Form[] {
  const forms: Form[] = [{ s: c, ci: false, rank: PLAIN, nl: c === '\n' }]
  if (c.length === 1 && ALNUM.test(c)) return forms
  const add = (s: string, rank: number, ci = false, nl = false): void => {
    forms.push({ s: ci ? s.toLowerCase() : s, ci, rank, nl })
  }
  if (c === '\n') {
    add('\r\n', PLAIN, false, true)
    add('\\n', ESCAPED, false, true)
    add('\\r\\n', ESCAPED, false, true)
    add('%0d%0a', URL, true)
  }
  if (c === '\t') add('\\t', ESCAPED)
  if (c === ' ') add('+', URL)
  if ('/"\'\\'.includes(c)) add('\\' + c, ESCAPED)
  for (const h of HTML[c] ?? []) add(h, ESCAPED)
  let u = ''
  for (let i = 0; i < c.length; i++) u += '\\u' + hex(c.charCodeAt(i), 4)
  add(u, ESCAPED, true)
  const code = c.charCodeAt(0)
  if (c.length === 1 && code < 0x100) add('\\x' + hex(code, 2), ESCAPED, true)
  let pct = ''
  for (const b of new TextEncoder().encode(c)) pct += '%' + hex(b, 2)
  add(pct, URL, true)
  return forms
}

function formAt(text: string, pos: number, f: Form): boolean {
  if (pos < 0 || pos + f.s.length > text.length) return false
  if (!f.ci) return text.startsWith(f.s, pos)
  // The first character first, so a walk over text that is not this form copies nothing.
  if (text[pos]!.toLowerCase() !== f.s[0]) return false
  return text.slice(pos, pos + f.s.length).toLowerCase() === f.s
}

const isBlank = (text: string, i: number): boolean => text[i] === ' ' || text[i] === '\t'
const isMarker = (text: string, i: number): boolean => text[i] === '+' || text[i] === '-' || text[i] === '>'

// Keeps the lowest rank seen for a position.
function keep(states: Map<number, number>, pos: number, rank: number): void {
  const had = states.get(pos)
  if (had === undefined || rank < had) states.set(pos, rank)
}

// The blanks of indentation a line break of a value may take in the text. No real indentation
// is longer, and the bound keeps the walk over a run of blanks linear.
export const INDENT_MAX = 256

// Where the next character of the value may start after a line break that ends at e:
// right there, or after a marker (+ - >) and blanks, or after blanks alone. At most INDENT_MAX
// blanks, each one step.
function afterBreak(text: string, e: number, rank: number, next: Map<number, number>, steps: Steps): void {
  keep(next, e, rank)
  for (let q = e; q - e < INDENT_MAX && isBlank(text, q); ) {
    steps.step()
    keep(next, ++q, rank)
  }
  if (!isMarker(text, e)) return
  keep(next, e + 1, rank)
  for (let q = e + 1; q - e - 1 < INDENT_MAX && isBlank(text, q); ) {
    steps.step()
    keep(next, ++q, rank)
  }
}

// Where a line break may end, when the next character of the value starts at p: after at most
// INDENT_MAX blanks before p, and a marker before them. Each blank is one step.
function beforeNext(text: string, p: number, steps: Steps): number[] {
  const ends = [p]
  let q = p
  while (p - q < INDENT_MAX && isBlank(text, q - 1)) {
    steps.step()
    ends.push(--q)
  }
  if (isMarker(text, q - 1)) ends.push(q - 1)
  return ends
}

// Matches chars[from..] forward from pos. Returns every end reached, with its rank. Each state
// counts one step per form it tries.
//
// While there is one state the walk keeps it in two numbers and makes no map: the common walk over
// a value that does not branch. It turns to maps at the first character with more than one way on.
function forward(text: string, pos: number, chars: Form[][], from: number, rank: number, steps: Steps): Map<number, number> {
  let p1 = pos, r1 = rank, i = from, counted = false
  for (; i < chars.length; i++) {
    steps.step(chars[i]!.length)
    const more = i < chars.length - 1
    let np = -1, nr = 0, branch = false
    const forms = chars[i]!
    for (let k = 0; k < forms.length; k++) {
      const f = forms[k]!
      if (!formAt(text, p1, f)) continue
      const e = p1 + f.s.length, fr = f.rank > r1 ? f.rank : r1
      if ((f.nl && more) || (np !== -1 && e !== np)) {
        branch = true
        break
      }
      nr = np === -1 || fr < nr ? fr : nr
      np = e
    }
    if (branch) {
      counted = true
      break
    }
    if (np === -1) return new Map()
    p1 = np
    r1 = nr
  }
  let states = new Map([[p1, r1]])
  for (; i < chars.length && states.size > 0; i++) {
    const next = new Map<number, number>()
    const more = i < chars.length - 1
    for (const [p, r] of states) {
      if (counted) counted = false
      else steps.step(chars[i]!.length)
      for (const f of chars[i]!) {
        if (!formAt(text, p, f)) continue
        const nr = Math.max(r, f.rank)
        if (f.nl && more) afterBreak(text, p + f.s.length, nr, next, steps)
        else keep(next, p + f.s.length, nr)
      }
    }
    states = next
  }
  return states
}

// Matches chars[0..to) backward, ending at pos. Returns every start reached, with its rank. Each
// state counts one step per form it tries.
// The same one-state path as forward.
function backward(text: string, pos: number, chars: Form[][], to: number, rank: number, steps: Steps): Map<number, number> {
  let p1 = pos, r1 = rank, i = to - 1, counted = false
  for (; i >= 0; i--) {
    steps.step(chars[i]!.length)
    let np = -1, nr = 0, branch = false
    const forms = chars[i]!
    for (let k = 0; k < forms.length; k++) {
      const f = forms[k]!
      if (f.nl) {
        branch = true
        break
      }
      const s0 = p1 - f.s.length
      if (!formAt(text, s0, f)) continue
      const fr = f.rank > r1 ? f.rank : r1
      if (np !== -1 && s0 !== np) {
        branch = true
        break
      }
      nr = np === -1 || fr < nr ? fr : nr
      np = s0
    }
    if (branch) {
      counted = true
      break
    }
    if (np === -1) return new Map()
    p1 = np
    r1 = nr
  }
  let states = new Map([[p1, r1]])
  for (; i >= 0 && states.size > 0; i--) {
    const next = new Map<number, number>()
    for (const [p, r] of states) {
      if (counted) counted = false
      else steps.step(chars[i]!.length)
      for (const f of chars[i]!) {
        const nr = Math.max(r, f.rank)
        for (const e of f.nl ? beforeNext(text, p, steps) : [p]) {
          if (formAt(text, e - f.s.length, f)) keep(next, e - f.s.length, nr)
        }
      }
    }
    states = next
  }
  return states
}

type Match = { start: number; end: number; rank: number }

// The widest span of the states on each side, with the rank of the chosen ends.
function widest(starts: Map<number, number>, ends: Map<number, number>): Match | null {
  let start = -1, end = -1
  for (const s of starts.keys()) if (start === -1 || s < start) start = s
  for (const e of ends.keys()) if (e > end) end = e
  if (start === -1 || end === -1) return null
  return { start, end, rank: Math.max(starts.get(start)!, ends.get(end)!) }
}

// A value to match character by character, with its anchor: the first longest run of
// [A-Za-z0-9], which no form changes ('' when there is none).
type Pattern = { chars: Form[][]; anchor: string; anchorFrom: number }

function patternOf(value: string): Pattern {
  const cps = Array.from(value)
  let anchor = '', anchorFrom = 0
  for (let i = 0; i < cps.length; ) {
    if (!ALNUM.test(cps[i]!)) {
      i++
      continue
    }
    let j = i
    while (j < cps.length && ALNUM.test(cps[j]!)) j++
    if (j - i > anchor.length) {
      anchor = cps.slice(i, j).join('')
      anchorFrom = i
    }
    i = j
  }
  return { chars: cps.map(formsOf), anchor, anchorFrom }
}

// Every start of needle in text, by indexOf.
function positions(text: string, needle: string, steps: Steps): number[] {
  const out: number[] = []
  for (let i = text.indexOf(needle); i !== -1; i = text.indexOf(needle, i + 1)) {
    steps.step()
    out.push(i)
  }
  return out
}

// One step per place tried. The walk from one place is bounded by the value's length.
function patternMatches(text: string, pt: Pattern, steps: Steps): Match[] {
  const out: Match[] = []
  const push = (m: Match | null): void => {
    if (m !== null) out.push(m)
  }
  if (pt.anchor.length > 0) {
    const anchorTo = pt.anchorFrom + pt.anchor.length
    for (const p of positions(text, pt.anchor, steps)) {
      steps.step()
      const starts = backward(text, p, pt.chars, pt.anchorFrom, PLAIN, steps)
      if (starts.size > 0) push(widest(starts, forward(text, p + pt.anchor.length, pt.chars, anchorTo, PLAIN, steps)))
    }
    return out
  }
  // No letter or digit: try from every place where some form of the first character starts.
  const starters = new Set<string>()
  for (const f of pt.chars[0]!) starters.add(f.s[0]!).add(f.s[0]!.toUpperCase())
  const tried = new Set<number>()
  for (const c of starters) {
    for (const p of positions(text, c, steps)) {
      steps.step()
      if (tried.has(p)) continue
      tried.add(p)
      push(widest(new Map([[p, PLAIN]]), forward(text, p, pt.chars, 0, PLAIN, steps)))
    }
  }
  return out
}

// ---------- merge ----------

// Overlapping hits become one result from the earliest start to the latest end, named
// after the hit that starts first (the longer one when two start together).
function merge(hits: KnownHit[], steps: Steps): KnownHit[] {
  hits.sort((a, b) => a.start - b.start || b.end - b.start - (a.end - a.start))
  const out: KnownHit[] = []
  for (const h of hits) {
    steps.step()
    const last = out[out.length - 1]
    if (last !== undefined && h.start < last.end) last.end = Math.max(last.end, h.end)
    else out.push({ ...h })
  }
  return out
}

// ---------- the store ----------

interface Entry {
  name: string
  patterns: Pattern[] // the stored form, and the raw value when it differs
  bounded: boolean
  cores: Base64Core[]
  length: number // of the stored form, for the step budget
}

// Both line-ending versions of a text that holds a line break: line feeds only, and CRLF.
function lineEndings(s: string): string[] {
  if (!s.includes('\n') && !s.includes('\r')) return [s]
  const lf = s.replace(/\r\n?/g, '\n')
  return [s, lf, lf.replace(/\n/g, '\r\n')]
}

function entryOf(name: string, stored: string, raw: string): Entry {
  const rawNoCr = raw.replace(/\r/g, '')
  const patterns = [patternOf(stored)]
  if (rawNoCr !== stored) patterns.push(patternOf(rawNoCr))
  return {
    name,
    patterns,
    bounded: asksForEdges(stored),
    cores: base64Cores([...lineEndings(stored), ...lineEndings(raw)]),
    length: stored.length,
  }
}

// ---------- the step budget ----------

// The character steps one stored value may take in one text: its matcher walks and its base64
// spans together. The cost of a value is its length times the places its anchor occurs, and no
// rule on the value alone bounds that (a value of one short unit repeated, or a period broken
// once, walks its whole length from every place). Past the budget the value is not searched any
// more in this text, and find names it in overran().
export function stepBudget(textLength: number, valueLength: number): number {
  return 8 * textLength + 64 * valueLength
}

const OVER: unique symbol = Symbol('over budget')

// The steps of one stored value: the clock as Steps reads it, and the budget.
// The clock is read through check() every CHECK_EVERY steps, as Steps does: one method per step.
class BudgetSteps extends Steps {
  used = 0
  readonly #budget: number
  #tick = CHECK_EVERY
  constructor(limits: ScanLimits | undefined, budget: number) {
    super(limits, 'known')
    this.#budget = budget
  }

  override step(n = 1): void {
    this.used += n
    if (this.used > this.#budget) throw OVER
    this.#tick -= n
    if (this.#tick > 0) return
    this.#tick = CHECK_EVERY
    this.check()
  }
}

export class KnownValues {
  #byStored = new Map<string, Entry>()
  // Each name and the stored forms kept under it, so remove reads only that name's forms.
  #byName = new Map<string, Set<string>>()
  #overran: string[] = []

  // Stores the scan-copy form of the value, carriage returns dropped, and keeps the raw
  // value for its encoded forms. Refuses a stored form under 8 characters and a template
  // placeholder. Never throws.
  add(name: string, value: string): boolean {
    const stored = scanCopy(value).text.replace(/\r/g, '')
    if (stored.length < MIN_LENGTH || isTemplatePlaceholder(value)) return false
    if (!this.#byStored.has(stored)) {
      this.#byStored.set(stored, entryOf(name, stored, value))
      let keys = this.#byName.get(name)
      if (keys === undefined) {
        keys = new Set()
        this.#byName.set(name, keys)
      }
      keys.add(stored)
    }
    return true
  }

  // Drops every value stored under this name. True when there was one. Never throws. It reads
  // the name's own stored forms only, not the whole list.
  remove(name: string): boolean {
    const keys = this.#byName.get(name)
    if (keys === undefined) return false
    this.#byName.delete(name)
    let removed = false
    for (const stored of keys) if (this.#byStored.delete(stored)) removed = true
    return removed
  }

  clear(): void {
    this.#byStored.clear()
    this.#byName.clear()
  }

  get size(): number {
    return this.#byStored.size
  }

  // The names whose value passed its step budget in the last call of find, each once.
  overran(): string[] {
    return [...this.#overran]
  }

  names(): string[] {
    const seen = new Set<string>()
    for (const e of this.#byStored.values()) seen.add(e.name)
    return [...seen]
  }

  // Expects scan-copy text (scanCopy(raw).text), the form the scanner always passes.
  // Results are sorted by start and never overlap. With limits the clock is read for each
  // stored value and every CHECK_EVERY steps of a walk, and ScanOverrun is thrown past the deadline.
  // Each stored value has stepBudget(text.length, its length) steps. One that passes it keeps the
  // hits it found so far, is not searched any more in this text, and is named by overran(). The
  // base64 search runs over all values at once (known-base64.ts), so a value's base64 spans are
  // charged after it: the spans of a value past its budget are dropped.
  find(text: string, limits?: ScanLimits): KnownHit[] {
    this.#overran = []
    if (this.#byStored.size === 0 || text.length === 0) return []
    const steps = limits === undefined ? NO_STEPS : new Steps(limits, 'known')
    const hits: KnownHit[] = []
    const used = new Map<Entry, number>()
    const over = new Set<string>()
    for (const e of this.#byStored.values()) {
      steps.check()
      const es = new BudgetSteps(limits, stepBudget(text.length, e.length))
      try {
        for (const pt of e.patterns) {
          for (const m of patternMatches(text, pt, es)) {
            es.step()
            if (e.bounded && !(isTokenStart(text, m.start) && isTokenEnd(text, m.end))) continue
            hits.push({ name: e.name, start: m.start, end: m.end, encoding: RANK_NAME[m.rank]! })
          }
        }
        used.set(e, es.used)
      } catch (x) {
        if (x !== OVER) throw x
        over.add(e.name)
      }
    }
    const sets: { name: string; cores: Base64Core[] }[] = []
    for (const e of used.keys()) sets.push({ name: e.name, cores: e.cores })
    const spans = base64Spans(text, sets, steps)
    const charged = new Map<string, number>()
    for (const e of used.keys()) charged.set(e.name, Math.max(charged.get(e.name) ?? 0, stepBudget(text.length, e.length) - used.get(e)!))
    for (const sp of spans) {
      const left = (charged.get(sp.name) ?? 0) - (1 + sp.end - sp.start)
      charged.set(sp.name, left)
      if (left < 0) over.add(sp.name)
    }
    for (const sp of spans) if (!over.has(sp.name)) hits.push({ name: sp.name, start: sp.start, end: sp.end, encoding: 'base64' })
    this.#overran = [...over]
    return merge(hits, steps)
  }
}
