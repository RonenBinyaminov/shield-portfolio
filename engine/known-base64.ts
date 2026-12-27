// Base64 and base64url forms of known values. A value is found inside a longer base64
// text (Basic auth is base64 of user:value) at any byte alignment, also when the base64
// is wrapped over several lines. A hit is widened to the rest of the base64 run on the
// lines the match itself occupies, never further.

import { isAnyB64, isStdChar, isUrlChar } from './chars'
import { isAfterOther, ownEnd } from './edges'
import { NO_STEPS, type Steps } from './limits'

export type Alphabet = 'std' | 'url' | 'either'
// `before` and `after`: a partial character (one that holds bits of the value and of its
// neighbour) sits right before or right after the core in the encoded stream.
export type Base64Core = { text: string; alphabet: Alphabet; before: boolean; after: boolean }
export type Base64Span = { name: string; start: number; end: number }

// ---------- alphabets, by the character classes of chars.ts ----------

const ALPHABET: Record<Alphabet, (c: number) => boolean> = { std: isStdChar, url: isUrlChar, either: isAnyB64 }

// ---------- cores ----------

function utf8Binary(s: string): string {
  let bin = ''
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b)
  return bin
}

// For each text, the base64 characters that depend on its UTF-8 bytes alone, when they
// start at byte offset k (0, 1 or 2) of a three-byte group. Characters the filler
// touches, the last character that would change with the byte after the value, and
// padding are dropped. A core with + or / also gets its base64url form. A core with
// neither fits both alphabets.
export function base64Cores(texts: Iterable<string>): Base64Core[] {
  const cores: Base64Core[] = []
  const seen = new Set<string>()
  const push = (text: string, alphabet: Alphabet, before: boolean, after: boolean): void => {
    if (text.length === 0 || seen.has(text)) return
    seen.add(text)
    cores.push({ text, alphabet, before, after })
  }
  const bins = new Set<string>()
  for (const t of texts) bins.add(utf8Binary(t))
  for (const bin of bins) {
    for (let k = 0; k < 3; k++) {
      const enc = btoa('\0'.repeat(k) + bin)
      // At offset 0 the core starts on the value's first bit. The value ends on a character
      // boundary when offset plus length is a multiple of 3.
      const before = k > 0, after = (k + bin.length) % 3 !== 0
      const core = enc.slice(Math.ceil((8 * k) / 6), Math.floor((8 * (k + bin.length)) / 6))
      if (/[+/]/.test(core)) {
        push(core, 'std', before, after)
        push(core.replace(/\+/g, '-').replace(/\//g, '_'), 'url', before, after)
      } else {
        push(core, 'either', before, after)
      }
    }
  }
  return cores
}

// ---------- the view without line breaks ----------

// A line break inside wrapped base64: a line feed, CRLF, or the two-character texts
// backslash-n and backslash-r backslash-n, each with the spaces and tabs after it.
const BREAK = /(?:\r?\n|\\r\\n|\\n)[ \t]*/g
const BREAK_AT = /(?:\r?\n|\\r\\n|\\n)[ \t]*/y

type View = {
  view: string
  map: Uint32Array | null // map[j] = index in the text of view character j, plus an end entry
  breaks: number[] // view indices where a removed line break was, ascending
}

// The text with every line break between two base64 characters removed. With no break
// in the text the view is the text and nothing is built.
function dewrap(text: string, steps: Steps): View {
  if (!text.includes('\n') && !text.includes('\\n')) return { view: text, map: null, breaks: [] }
  const parts: string[] = []
  const map = new Uint32Array(text.length + 1)
  const breaks: number[] = []
  let j = 0, last = 0
  const copy = (to: number): void => {
    parts.push(text.slice(last, to))
    for (let i = last; i < to; i++) map[j++] = i
    steps.step(to - last)
  }
  for (const m of text.matchAll(BREAK)) {
    steps.step()
    const at = m.index, after = at + m[0].length
    if (at > 0 && isAnyB64(text.charCodeAt(at - 1)) && after < text.length && isAnyB64(text.charCodeAt(after))) {
      copy(at)
      breaks.push(j)
      last = after
    }
  }
  copy(text.length)
  map[j] = text.length
  return { view: parts.join(''), map: map.subarray(0, j + 1), breaks }
}

// The last break at or before p, and the first break at or after p.
function lineOf(breaks: number[], s: number, e: number, length: number): [number, number] {
  let lo = 0, hi = breaks.length - 1, left = 0
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (breaks[mid]! <= s) {
      left = breaks[mid]!
      lo = mid + 1
    } else hi = mid - 1
  }
  lo = 0
  hi = breaks.length - 1
  let right = length
  while (lo <= hi) {
    const mid = (lo + hi) >> 1
    if (breaks[mid]! >= e) {
      right = breaks[mid]!
      hi = mid - 1
    } else lo = mid + 1
  }
  return [left, right]
}

// The rest of the base64 run around [s, e), on the line where s sits (to the left) and
// the line where e sits (to the right), then up to two '=' of padding, also when one
// line break sits between the run and the padding. A hyphen beside a Hebrew word ends the run.
function widen(v: View, s: number, e: number, core: Pick<Base64Core, 'alphabet' | 'before' | 'after'>, steps: Steps): [number, number] {
  const ok = ALPHABET[core.alphabet]
  const [lo, hi] = lineOf(v.breaks, s, e, v.view.length)
  let a = s, z = e
  while (a > lo && ok(v.view.charCodeAt(a - 1))) {
    a--
    steps.step()
  }
  while (z < hi && ok(v.view.charCodeAt(z))) {
    z++
    steps.step()
  }
  // A partial character right before or right after the core carries bits of the value,
  // so it joins the span also when a line break separates it from the core. Nothing more
  // of that neighbouring line is taken, and no character that holds no bit of the value.
  if (core.before && a === s && s > 0 && ok(v.view.charCodeAt(s - 1))) a = s - 1
  if (core.after && z === e && e < v.view.length && ok(v.view.charCodeAt(e))) z = e + 1
  // No part of the run (edges.ts): the hyphens before it that join it to a word outside English, and the
  // one behind it that such a word is glued to.
  while (a < s && v.view[a] === '-' && isAfterOther(v.view, a)) a++
  z = Math.max(e, ownEnd(v.view, a, z))
  let p = z
  if (v.view.charCodeAt(p) !== 61) {
    BREAK_AT.lastIndex = p
    const m = BREAK_AT.exec(v.view)
    if (m !== null) p += m[0].length
  }
  let pads = 0
  while (pads < 2 && v.view.charCodeAt(p) === 61) {
    p++
    pads++
  }
  return [a, pads > 0 ? p : z]
}

// ---------- search ----------

type CoreHit = { name: string; s: number; e: number; alphabet: Alphabet; before: boolean; after: boolean }

// Every place where text holds a base64 form of a value, as spans in text. steps, from a scan
// with limits, reads the clock before each core is searched, and counts one step per place found
// and per character widened.
export function base64Spans(text: string, sets: Iterable<{ name: string; cores: Base64Core[] }>, steps: Steps = NO_STEPS): Base64Span[] {
  const v = dewrap(text, steps)
  const hits: CoreHit[] = []
  for (const { name, cores } of sets) {
    for (const core of cores) {
      // One core is one or more passes over the whole text: a clock read for each.
      steps.check()
      for (let i = v.view.indexOf(core.text); i !== -1; i = v.view.indexOf(core.text, i + 1)) {
        steps.step()
        hits.push({ name, s: i, e: i + core.text.length, alphabet: core.alphabet, before: core.before, after: core.after })
      }
    }
  }
  hits.sort((x, y) => x.s - y.s || y.e - x.e)
  const out: Base64Span[] = []
  let ps = -1, pe = -1
  for (const h of hits) {
    steps.step()
    if (h.s >= ps && h.e <= pe) continue // entirely inside the previous result
    const [a, z] = widen(v, h.s, h.e, h, steps)
    ps = a
    pe = z
    out.push({ name: h.name, start: v.map === null ? a : v.map[a]!, end: v.map === null ? z : v.map[z - 1]! + 1 })
  }
  return out
}
