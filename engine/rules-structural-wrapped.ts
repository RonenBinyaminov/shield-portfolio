// The base64-wrapped private key rule (private-key-wrapped) of the structural rules, and the
// base64 and line primitives they share: the base64 alphabets, runs with their padding, line
// breaks and the decoder. A wrapped key is base64 text over one line or many (a kubeconfig
// value, the output of base64 at 64 or 76 columns, a JSON string). Its decoded text is judged
// by the plain-block code of rules-structural.ts, which passes it in, so the two modules do not
// import each other.

import { code, isAnyB64 } from './chars'
import { isAfterAlone, isAfterOther, isTokenStart } from './edges'
import { NO_STEPS, type Steps } from './limits'
import type { Candidate } from './types'

// The base64 of "-----BEGIN " as far as it does not depend on the byte after the space.
const WRAPPED_KEYWORD = 'LS0tLS1CRUdJTi'
// At most this many base64 characters of one wrapped text are decoded.
const WRAPPED_DECODE_MAX = 65536

const WRAPPED: Pick<Candidate, 'rule' | 'slug' | 'tier' | 'reason' | 'notify'> = {
  rule: 'private-key-wrapped', slug: 'private-key', tier: 'certain', notify: true, reason: 'a base64 value that decodes to a private key block',
}

// A private block found in a decoded text: where it ends (after its END line and that line's
// break when it has one, at the end of its body when it is open).
export type DecodedBlock = { stop: number; closed: boolean }

// ---------- characters and lines ----------

const isBlank = (c: number): boolean => c === 32 || c === 9

// The end of up to two = of padding at j.
export function paddingEnd(text: string, j: number): number {
  for (let pad = 0; pad < 2 && code(text, j) === 61; pad++) j++
  return j
}

// The end of a run of `inside` characters from i, with its padding.
export function runEnd(text: string, i: number, inside: (c: number) => boolean, steps: Steps = NO_STEPS): number {
  let j = i
  while (inside(code(text, j))) {
    j++
    steps.step()
  }
  return paddingEnd(text, j)
}

// The length of a line break at i: a line feed, a carriage return with or without a line
// feed, or the same written as text inside a string (backslash n, backslash r, both). 0 if none.
export function breakLen(text: string, i: number): number {
  const c = code(text, i)
  if (c === 10) return 1
  if (c === 13) return code(text, i + 1) === 10 ? 2 : 1
  if (c !== 92) return 0
  const d = code(text, i + 1)
  if (d === 110) return 2
  if (d === 114) return code(text, i + 2) === 92 && code(text, i + 3) === 110 ? 4 : 2
  return 0
}

export function skipBlanks(text: string, i: number): number {
  while (isBlank(code(text, i))) i++
  return i
}

// A run may start at i when the character before it is not one of the run's own, or where a token may
// start (edges.ts). To a token + and / are always an edge, here they are characters of the run: only a +
// that stands alone (an added line of a diff) is one, or signs behind a word outside English.
function startsRun(text: string, i: number, inside: (c: number) => boolean): boolean {
  if (i === 0 || !inside(code(text, i - 1))) return true
  const sign = text[i - 1]
  return sign === '+' || sign === '/' ? isAfterAlone(text, i) || isAfterOther(text, i) : isTokenStart(text, i)
}

// ---------- the rule ----------

// Every wrapped key in text. blocksOf gives the private blocks of a decoded text, in order.
// steps counts one step per keyword, per line and per character walked.
export function wrappedFindings(text: string, out: Candidate[], blocksOf: (decoded: string) => DecodedBlock[], steps: Steps = NO_STEPS): void {
  let i = text.indexOf(WRAPPED_KEYWORD)
  while (i !== -1) {
    steps.step()
    let next = i + 1
    if (startsRun(text, i, isAnyB64)) {
      const runs = wrappedRuns(text, i, steps)
      next = runs[runs.length - 1]!
      const end = wrappedEnd(text, runs, blocksOf, steps)
      if (end > i) out.push({ ...WRAPPED, type: 'Private key (base64 wrapped)', start: i, end })
    }
    i = text.indexOf(WRAPPED_KEYWORD, next)
  }
}

// The base64 text that starts at i, as the start and end of each of its runs, one per line: the
// run at i, then every next line that holds after its indentation one base64 run with optional
// padding, and ends there, at the end of the text or at a closing quote. A line with padding, or
// one that ends at a quote, is the last.
function wrappedRuns(text: string, i: number, steps: Steps): number[] {
  const runs = [i, runEnd(text, i, isAnyB64, steps)]
  for (;;) {
    steps.step()
    const q = runs[runs.length - 1]!, b = breakLen(text, q)
    if (b === 0 || code(text, q - 1) === 61) return runs
    const p = skipBlanks(text, q + b)
    let r = p
    while (isAnyB64(code(text, r))) {
      r++
      steps.step()
    }
    const e = paddingEnd(text, r), c = code(text, e), quote = c === 34 || c === 39
    if (r === p || (e < text.length && breakLen(text, e) === 0 && !quote)) return runs
    runs.push(p, e)
    if (quote) return runs
  }
}

// Where the span of a wrapped key ends, or -1 when its decoded text holds no block to mask. Its
// first WRAPPED_DECODE_MAX base64 characters are decoded and searched as a whole. The span ends
// with the group of four that encodes the last byte of the END line of the last private block.
// An open block ends with the character that encodes its last body byte, or at the end of the
// base64 text when the decoding was cut inside it.
function wrappedEnd(text: string, runs: number[], blocksOf: (decoded: string) => DecodedBlock[], steps: Steps): number {
  let b64 = '', cut = false
  for (let k = 0; k < runs.length && !cut; k += 2) {
    steps.step()
    const room = WRAPPED_DECODE_MAX - b64.length, s = runs[k]!, e = runs[k + 1]!
    cut = e - s > room
    b64 += text.slice(s, cut ? s + room : e)
  }
  steps.step(b64.length)
  const decoded = decodeB64(b64)
  const blocks = decoded === null ? [] : blocksOf(decoded)
  const last = blocks[blocks.length - 1]
  if (!last) return -1
  if (!last.closed && cut) return runs[runs.length - 1]!
  const b = last.stop - 1 // the last byte of the block
  const chars = Math.min(b64.length, last.closed ? 4 * Math.ceil(last.stop / 3) : 4 * Math.floor(b / 3) + (b % 3) + 2)
  // the place in the text right after base64 character number `chars`
  let seen = 0
  for (let k = 0; k < runs.length; k += 2) {
    steps.step()
    const n = runs[k + 1]! - runs[k]!
    if (chars <= seen + n) return runs[k]! + chars - seen
    seen += n
  }
  return runs[runs.length - 1]!
}

// ---------- base64 ----------

const B64_VALUES: Int8Array = (() => {
  const t = new Int8Array(128).fill(-1)
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  for (let k = 0; k < alphabet.length; k++) t[alphabet.charCodeAt(k)] = k
  t[45] = 62 // -
  t[95] = 63 // _
  return t
})()

// The bytes of a base64 string in either alphabet as a string of char codes 0 to 255. It ends
// at the first =, and a last partial group gives no byte. Null on any other character.
export function decodeB64(s: string): string | null {
  const bytes = new Uint8Array((s.length * 3) >> 2)
  let acc = 0, bits = 0, n = 0
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k)
    if (c === 61) break
    const v = c < 128 ? B64_VALUES[c]! : -1
    if (v < 0) return null
    acc = ((acc << 6) | v) & 0xffff
    bits += 6
    if (bits >= 8) {
      bits -= 8
      bytes[n++] = (acc >> bits) & 0xff
    }
  }
  // apply takes the typed array as its list of char codes, 8192 at a time.
  let out = ''
  for (let k = 0; k < n; k += 8192) out += String.fromCharCode.apply(null, bytes.subarray(k, Math.min(n, k + 8192)) as unknown as number[])
  return out
}
