// Secrets known by their structure, not by a prefix: a private key in a PEM block, the same
// block wrapped in base64 (a kubeconfig value, the output of base64, one line or many), a
// Cloudflare Tunnel token (base64 of a small JSON object) and a JWT, of which only the
// signature is masked so the claims stay readable.
//
// Every walk here is manual (indexOf and a loop over character codes) and stops at the first
// character that does not belong, and the next search starts after what was walked, so no long
// run is walked twice and nothing backtracks. The END line of a PEM block is looked for once
// per stretch of text, not once per BEGIN line. The prefix a tool prints before each line (a line
// number, a file name) is read back from a BEGIN line at most PREFIX_MAX characters, and at the
// start of each later line at most PREFIX_READ characters. An open block is read plainly first,
// and with the prefix only when that finds no block, so each of its lines is read at most twice.
//
// keyFindings is what the rows a machine wrote are read with (KEYS of pipeline.ts): only a block
// that is a real private key, and a wrapped key.
//
// The wrapped key rule and the base64 and line primitives sit in rules-structural-wrapped.ts.
// It judges a decoded text with privateBlocks, passed in from here.

import { isStartBySign, ownEnd, TOKEN_START } from './edges'
import { isPublicPemLabel } from './exclusions'
import { code, isAlnum, isAnyB64, isStdChar, isUrlChar } from './chars'
import { NO_STEPS, Steps, type Limited } from './limits'
import { breakLen, decodeB64, paddingEnd, runEnd, skipBlanks, wrappedFindings } from './rules-structural-wrapped'
import type { Candidate } from './types'

const PEM_BEGIN = '-----BEGIN '
const PEM_END = '-----END'
const JWT_KEYWORD = 'eyJ'

// A body counts when it holds this many base64 characters, white space and escapes left out.
const MIN_BODY = 64
// The label is looked for this far after "-----BEGIN ".
const LABEL_MAX = 80
// The labels a type may name. Any other label gives the plain type, so no text of a message
// enters a type name.
const LABELS_SHOWN = new Set(['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'PGP PRIVATE KEY BLOCK', 'ARGO TUNNEL TOKEN'])
// A block is closed when its END line comes this close after its BEGIN line.
const CLOSED_MAX = 64_000
// RFC 1421 and armor header lines ("Proc-Type: 4,ENCRYPTED") right after the BEGIN line.
const HEADER_LINES_MAX = 8
const HEADER_NAME_MAX = 40
const HEADER_LINE_MAX = 200
const TUNNEL_MIN = 60
const TUNNEL_MAX = 4096
// The s field of a tunnel token, its secret, is this long at least.
const TUNNEL_SECRET_MIN = 16
// The third part of a JWT, its signature, is this long at least.
const SIGNATURE_MIN = 16

type Meta = Pick<Candidate, 'rule' | 'slug' | 'tier' | 'reason' | 'notify'>

const BLOCK: Meta = { rule: 'private-key-block', slug: 'private-key', tier: 'certain', notify: true, reason: 'a PEM block with a full body and a label that is not a public one' }
const TUNNEL: Meta = { rule: 'cloudflare-tunnel-token', slug: 'cloudflare-tunnel-token', tier: 'certain', notify: true, reason: 'decodes to the JSON fields of a Cloudflare Tunnel token' }
const JWT: Meta = { rule: 'jwt', slug: 'jwt-signature', tier: 'certain', notify: false, reason: 'the signature of a JWT, its header and claims stay readable' }

// A JWT or a tunnel token starts where a catalog token starts (edges.ts). + and / are not
// base64url, so a JWT may start right after them.
const EYJ_START = new RegExp(TOKEN_START + JWT_KEYWORD, 'y')

// With ctx.limits every walk below counts its steps, and the clock is read every CHECK_EVERY of them.
export function structuralFindings(text: string, ctx?: Limited): Candidate[] {
  const out: Candidate[] = []
  const steps = new Steps(ctx?.limits, 'structural')
  pemFindings(text, out, steps)
  wrappedFindings(text, out, (decoded) => privateBlocks(decoded, steps), steps)
  eyjFindings(text, out, steps)
  return out
}

// ---------- lines ----------

// The start of the line after i, past blanks and one line break, then the next line's blanks. -1
// when no line break follows.
function nextLine(text: string, i: number): number {
  const e = skipBlanks(text, i), b = breakLen(text, e)
  return b === 0 ? -1 : skipBlanks(text, e + b)
}

// ---------- PEM block ----------

// A block to mask: its span, where it ends (after its END line and that line's break when it is
// closed, at the end of its body when it is open) and its type. at: where its "-----BEGIN " stands,
// label: the label of its BEGIN line.
type Body = { start: number; end: number; stop: number; closed: boolean; type: string }
type Block = Body & { at: number; line: number; label: string }

function pemFindings(text: string, out: Candidate[], steps: Steps): void {
  for (const b of privateBlocks(text, steps)) out.push({ ...BLOCK, type: b.type, start: b.start, end: b.end })
}

// ---------- the key source of the rows a machine wrote ----------

// What KEYS of pipeline.ts reads: a private key block that is a real key (isRealKey), and a
// wrapped key as structuralFindings finds it. No JWT and no tunnel token. The typed door's rule,
// structuralFindings, does not change.
export function keyFindings(text: string, ctx?: Limited): Candidate[] {
  const out: Candidate[] = []
  const steps = new Steps(ctx?.limits, 'structural')
  for (const b of privateBlocks(text, steps)) if (isRealKey(text, b, steps)) out.push({ ...BLOCK, type: b.type, start: b.start, end: b.end })
  wrappedFindings(text, out, (decoded) => privateBlocks(decoded, steps), steps)
  return out
}

// A real private key: the label of its BEGIN line, in any letter case, holds PRIVATE KEY or SECRET
// KEY, is ARGO TUNNEL TOKEN, or starts with OpenVPN and holds key, and its span is a key body
// (isKeyBody).
function isRealKey(text: string, b: Block, steps: Steps): boolean {
  const l = b.label.toUpperCase()
  const named = l.includes('PRIVATE KEY') || l.includes('SECRET KEY') || l === 'ARGO TUNNEL TOKEN' || (l.startsWith('OPENVPN') && l.includes('KEY'))
  return named && isKeyBody(text, b, steps)
}

// Every base64 run of a key body is this long at least, save the short last line of a key (the
// only run of its line, after a line that ended in a full run) and the last run of the body.
const RUN_MIN = 16

// Where the line of the place i starts, by what stands before it past at most PREFIX_MAX blanks:
// 'real' after a line feed, a carriage return or at the start of the text, 'written' after a
// written break in a string, 'none' when another character stands there.
function lineStartOf(text: string, i: number): 'real' | 'written' | 'none' {
  let k = i
  while (k > 0 && i - k < PREFIX_MAX && (code(text, k - 1) === 32 || code(text, k - 1) === 9)) k--
  if (k === 0) return 'real'
  const c = code(text, k - 1)
  if (c === 10 || c === 13) return 'real'
  return (c === 110 || c === 114) && code(text, k - 2) === 92 ? 'written' : 'none'
}

// Whether a block's span is made of base64 runs and nothing else, with MIN_BODY base64 characters
// or more, and every run of RUN_MIN or more. A shorter run is allowed as the last line of a key,
// wherever it stands in the span (a diff of a rotated key holds two): the only run of its line,
// after a line that ended in a run of RUN_MIN or more. After it the body may go on. A shorter
// run is also allowed as the last run of the body, and right after = (a PGP checksum). So words
// between two armor lines are no key body: a short run that shares its line with another run, or
// stands on the first line, is no key's last line. Left out: at the start of a line after a real
// line break the longest leading part of the BEGIN line's prefix shape that the line takes, then
// blanks, header lines before the first base64 character, line breaks (also written in a string,
// escaped once or more), = of padding, blanks and a written tab. The start of the span counts as
// a line start when only blanks stand between it and its line's start. An escaped slash and a
// backslash-u escape stand for one base64 character. Anything else, a quote, a comma, a bracket or
// a letter of another script, makes the span no key body. One walk of the span, and each line's
// prefix read once.
function isKeyBody(text: string, b: Block, steps: Steps): boolean {
  const shape = prefixShape(text, b.at, b.line)
  const start = lineStartOf(text, b.start)
  // short: a short run that can only be the body's last. lastLine: a short run that is a key's
  // last line if no other run follows on its line. runs: the runs of this line so far. longBefore:
  // the line before this one ended in a full run. longEnd: the last run of this line was full.
  let n = 0, i = b.start, run = 0, short = false, lastLine = false, afterEq = false
  let runs = 0, longBefore = false, longEnd = false
  let line = start !== 'none', real = start === 'real'
  steps.step(b.end - b.start)
  const endRun = (): void => {
    if (run === 0) return
    longEnd = run >= RUN_MIN
    if (!longEnd) {
      if (runs === 1 && longBefore) lastLine = true
      else short = true
    }
    run = 0
  }
  const endLine = (): void => {
    endRun()
    if (runs > 0) longBefore = longEnd
    runs = 0
    lastLine = false
    afterEq = false
  }
  // one base64 character: false when a run starts after a short one
  const take = (): boolean => {
    if (run === 0) {
      if ((short || lastLine) && !afterEq) return false
      runs++
    }
    run++
    n++
    afterEq = false
    return true
  }
  while (i < b.end) {
    if (line) {
      line = false
      if (real && shape !== null) i = Math.min(afterPrefix(text, i, shape), b.end)
      real = false
      i = Math.min(skipBlanks(text, i), b.end)
      const h = n === 0 && i < b.end ? headerEnd(text, i) : -1
      if (h >= 0 && h <= b.end) i = h
      continue
    }
    const c = code(text, i), br = breakLen(text, i)
    if (br > 0) {
      endLine()
      real = c === 10 || c === 13
      line = true
      i += br
    } else if (isStdChar(c)) {
      if (!take()) return false
      i++
    } else if (c === 61) {
      endRun()
      afterEq = true
      i++
    } else if (c === 32 || c === 9) {
      endRun()
      afterEq = false
      i++
    } else if (c === 92) {
      let j = i
      while (code(text, j) === 92) j++
      const d = code(text, j)
      if (d === 110 || d === 114) {
        endLine()
        line = true
      } else if (d === 47) {
        if (!take()) return false
      } else if (d === 117 && isHex4(text, j + 1)) {
        if (!take()) return false
        j += 4
      } else if (d === 116) {
        endRun()
        afterEq = false
      } else return false
      i = j + 1
    } else return false
  }
  return n >= MIN_BODY
}

function isHex4(text: string, i: number): boolean {
  for (let k = i; k < i + 4; k++) {
    const c = code(text, k) | 32
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false
  }
  return true
}

// Every block of text to mask, in order. Also searches the decoded text of a wrapped key.
function privateBlocks(text: string, steps: Steps = NO_STEPS): Block[] {
  const blocks: Block[] = []
  // The first "-----END" at or after the place last asked for, -1 when there is none. Places
  // are asked for in order, so it is looked for again only once it is passed.
  let end = -2
  const endFrom = (from: number): number => {
    if (end === -2 || (end >= 0 && end < from)) end = text.indexOf(PEM_END, from)
    return end
  }
  // The start of the line of each BEGIN, read back from it only as far as the BEGIN before it (the
  // stretch before that was read for that one) and at most PREFIX_MAX + 1 characters, so no stretch
  // is read back twice. -1 when the line starts further back than PREFIX_MAX.
  let prevAt = 0, prevStart = 0
  const lineOf = (at: number): number => {
    const stop = Math.max(prevAt, at - PREFIX_MAX - 1)
    let k = at
    while (k > stop && code(text, k - 1) !== 10 && code(text, k - 1) !== 13) k--
    const found = k > stop || (k === 0) || code(text, k - 1) === 10 || code(text, k - 1) === 13
    const start = found ? k : stop === prevAt ? prevStart : -1
    prevAt = at
    prevStart = start
    return start
  }
  for (let at = text.indexOf(PEM_BEGIN); at !== -1; ) {
    steps.step()
    const next = text.indexOf(PEM_BEGIN, at + PEM_BEGIN.length)
    const b = judgePem(text, at, lineOf(at), next, endFrom, steps)
    if (b) blocks.push(b)
    at = next
  }
  return blocks
}

// The block that starts with "-----BEGIN " at `at`, when it is one to mask: its label is not
// public and its body is full. It is closed when an END line with the same label follows within
// CLOSED_MAX characters and before the next BEGIN at `next`, and is then judged as a whole.
// Otherwise it is open and judged by its lines.
function judgePem(text: string, at: number, line: number, next: number, endFrom: (from: number) => number, steps: Steps): Block | null {
  const from = at + PEM_BEGIN.length, close = labelEnd(text, from)
  const label = close < 0 ? '' : text.slice(from, close).trim()
  if (label === '' || isPublicPemLabel(label)) return null // no label: not a block
  const type = LABELS_SHOWN.has(label) ? `Private key (${label})` : 'Private key'
  const bodyFrom = close + 5, e = endFrom(bodyFrom), endLabel = e + PEM_END.length + 1
  let body: Body | null | undefined
  if (e >= 0 && (next < 0 || e < next) && e - bodyFrom <= CLOSED_MAX && code(text, endLabel - 1) === 32) {
    const endClose = labelEnd(text, endLabel)
    // The walks of a closed block are bounded by CLOSED_MAX: they count as the length of its body.
    if (endClose >= 0 && text.slice(endLabel, endClose).trim() === label) {
      steps.step(e - bodyFrom)
      body = closedBlock(text, bodyFrom, e, endClose + 5, type)
    }
  }
  if (body === undefined) body = openBlock(text, at, line, bodyFrom, type, steps)
  return body === null ? null : { ...body, at, line, label }
}

// The "-----" that closes a label starting at from, on the same line and within LABEL_MAX. -1 if none.
function labelEnd(text: string, from: number): number {
  for (let i = from; i < text.length && i - from <= LABEL_MAX; i++) {
    if (breakLen(text, i) > 0) return -1
    if (text.startsWith('-----', i)) return i
  }
  return -1
}

// A closed block is one finding from the line after its BEGIN line to the line before its END
// marker, with every prefix, quote and escape on the lines between, when that holds MIN_BODY
// base64 characters. With no line break between, it runs from dash to dash. When the BEGIN line
// goes on with a group of base64 characters after its dashes, or the END line holds one before its
// marker, the body shares that line and the span runs to the dashes there.
function closedBlock(text: string, from: number, to: number, stop: number, type: string): Body | null {
  let start = from, end = to
  const first = firstBreak(text, from, to)
  if (first >= 0 && !hasGroup(text, from, first)) start = first + breakLen(text, first)
  const last = lastBreak(text, start, to)
  if (last && !hasGroup(text, last[1], to)) end = last[0]
  if (countB64(text, start, end) < MIN_BODY) return null
  return { start, end, stop: stop + breakLen(text, stop), closed: true, type }
}

function firstBreak(text: string, from: number, to: number): number {
  for (let i = from; i < to; i++) if (breakLen(text, i) > 0) return i
  return -1
}

// The last line break that lies in [from, to), as its start and end, or null. Backslashes right
// before a written break belong to it (a double-escaped break).
function lastBreak(text: string, from: number, to: number): [number, number] | null {
  for (let k = to - 1; k >= from; k--) {
    const c = code(text, k)
    let s = k
    if (c === 10) s = code(text, k - 1) === 13 ? k - 1 : k
    else if ((c === 110 || c === 114) && code(text, k - 1) === 92) {
      s = k - 1
      if (c === 110 && code(text, s - 1) === 114 && code(text, s - 2) === 92) s -= 2
      while (code(text, s - 1) === 92) s--
    } else if (c !== 13) continue
    return [Math.max(s, from), k + 1]
  }
  return null
}

// True when [from, to) holds four base64 characters in a row, padding included.
function hasGroup(text: string, from: number, to: number): boolean {
  for (let i = from, run = 0; i < to; i++) {
    run = isStdChar(code(text, i)) || code(text, i) === 61 ? run + 1 : 0
    if (run >= 4) return true
  }
  return false
}

// The base64 characters in [from, to): letters, digits, + and /. An escape is left out, except an
// escaped slash and a backslash-u escape, which stand for one character each.
function countB64(text: string, from: number, to: number): number {
  let n = 0
  for (let i = from; i < to; i++) {
    const c = code(text, i)
    if (c !== 92) {
      if (isStdChar(c)) n++
      continue
    }
    while (code(text, i + 1) === 92) i++
    const d = code(text, i + 1)
    if (d === 47) n++
    else if (d === 117) {
      n++
      i += 4
    }
    i++
  }
  return n
}

// An open block counts by its lines alone. The BEGIN line ends with a line break, header lines
// and one empty line may follow it, then every line holds one base64 run and nothing else. = is
// padding at the end of a line only, and a line with padding, or one that ends at the closing
// quote of a string, is the last. An empty line or a line with anything else on it ends the body.
//
// The block is read as here first. Only when that finds no block, and the BEGIN line has a prefix
// (a line number, a file name, a diff sign, a quote), it is read again with the prefix: each line
// as the longest leading part of the prefix's shape it takes, then as here (prefixedBlock). So a
// line is read at most twice.
function openBlock(text: string, at: number, line: number, from: number, type: string, steps: Steps): Body | null {
  const plain = plainBlock(text, from, type, steps)
  if (plain !== null) return plain
  const shape = prefixShape(text, at, line)
  if (shape === null) return null
  const e = skipBlanks(text, from), b = breakLen(text, e)
  return b > 0 ? prefixedBlock(text, e + b, shape, type, steps) : null
}

function plainBlock(text: string, from: number, type: string, steps: Steps): Body | null {
  let p = nextLine(text, from), first = -1, last = -1, count = 0
  for (let h = 0; p >= 0 && h < HEADER_LINES_MAX; h++) {
    const e = headerEnd(text, p)
    if (e < 0) break
    if (first < 0) first = p
    last = e
    p = nextLine(text, e)
  }
  if (p >= 0 && breakLen(text, p) > 0) p = skipBlanks(text, p + breakLen(text, p))
  while (p >= 0) {
    steps.step()
    let q = p, n = 0
    for (let l = bodyCharLen(text, q); l > 0; l = bodyCharLen(text, q)) {
      q += l
      n++
      steps.step()
    }
    if (q === p) break
    const r = paddingEnd(text, q), after = skipBlanks(text, r), c = code(text, after)
    const quote = c === 34 || (c === 92 && code(text, after + 1) === 34)
    if (!quote && after < text.length && breakLen(text, after) === 0) break
    if (first < 0) first = p
    last = r
    count += n
    p = quote || r > q ? -1 : nextLine(text, r)
  }
  return count >= MIN_BODY ? { start: first, end: last, stop: last, closed: false, type } : null
}

// ---------- the prefix of a printed line ----------

// What a tool prints before each line of a file: grep's file name and number, a line number of
// the Read tool or cat -n, a diff sign, a quote. The prefix of a BEGIN line is the text from the
// start of its line to its dashes, at most PREFIX_MAX characters, its trailing blanks left out. Its
// shape is a list of steps, each read on a later line:
// - digits: a run of 1 to NUMBER_MAX digits, any number (a line number grows),
// - pad: the spaces right before a run of digits, at most as many as the BEGIN line has (a
//   right-aligned number loses one for each digit it gains),
// - diff: + or - in the first column, read as + - or a space (a diff),
// - lead: a space in the first column, read as + - a space or > (a diff or Select-String),
// - sign: : or - (grep marks a match line with : and a context line with -),
// - quote: > or a space (Select-String marks the match line with >),
// - char: that character, as on the BEGIN line (a file name, a tab, an arrow, a quote mark).
// A BEGIN line whose prefix is one blank has the shape of a diff context line: one diff step.
// A later line takes the longest leading part of the shape it matches, maybe none of it, so a
// file name and number before code that stands before the dashes (a key in a string literal) is
// still read. After the prefix a line may hold blanks. The prefix of a later line is read once,
// from its start, at most PREFIX_READ characters, so no read of it is long.
const PREFIX_MAX = 200
const NUMBER_MAX = 20
const PREFIX_READ = 2 * PREFIX_MAX
type Step = { kind: 'digits' | 'diff' | 'lead' | 'sign' | 'quote' } | { kind: 'pad'; most: number } | { kind: 'char'; c: number }
type Shape = readonly Step[]

const isDigit = (c: number): boolean => c >= 48 && c <= 57

// The shape of the prefix of the BEGIN line at `at`, or null when it has none (an empty prefix, or
// a blank one of more than one blank) or a longer one than PREFIX_MAX. Only a line feed or a
// carriage return starts a line here: a written break inside a string is no line of a print. line
// is the start of the BEGIN line as privateBlocks found it, -1 when it is further back.
function prefixShape(text: string, at: number, line: number): Shape | null {
  const s = line
  if (s < 0 || at - s > PREFIX_MAX) return null
  if (at - s === 1 && code(text, s) === 32) return [{ kind: 'diff' }]
  let e = at
  while (e > s && (code(text, e - 1) === 32 || code(text, e - 1) === 9)) e--
  if (e === s) return null
  const shape: Step[] = []
  for (let i = s; i < e; ) {
    const c = code(text, i)
    if (isDigit(c)) {
      while (i < e && isDigit(code(text, i))) i++
      shape.push({ kind: 'digits' })
      continue
    }
    if (c === 32) {
      let j = i
      while (j < e && code(text, j) === 32) j++
      if (j < e && isDigit(code(text, j))) {
        shape.push({ kind: 'pad', most: j - i })
        i = j
        continue
      }
    }
    if (i === s && (c === 43 || c === 45)) shape.push({ kind: 'diff' })
    else if (i === s && c === 32) shape.push({ kind: 'lead' })
    else if (c === 58 || c === 45) shape.push({ kind: 'sign' })
    else if (c === 62 || c === 32) shape.push({ kind: 'quote' })
    else shape.push({ kind: 'char', c })
    i++
  }
  return shape
}

// The place after the longest leading part of the shape that the line starting at p takes, and
// the blanks after it. p and its blanks when the line takes no step of it.
function afterPrefix(text: string, p: number, shape: Shape): number {
  let i = p
  for (const step of shape) {
    if (i - p > PREFIX_READ || !takesStep(text, i, step)) break
    i = stepEnd(text, i, step)
  }
  return skipBlanks(text, i)
}

// Whether the line takes step at i.
function takesStep(text: string, i: number, step: Step): boolean {
  const c = code(text, i)
  switch (step.kind) {
    case 'digits': return isDigit(c)
    case 'pad': return true
    case 'diff': return c === 43 || c === 45 || c === 32
    case 'lead': return c === 43 || c === 45 || c === 32 || c === 62
    case 'sign': return c === 58 || c === 45
    case 'quote': return c === 62 || c === 32
    case 'char': return c === step.c
  }
}

// The end of a step the line takes at i.
function stepEnd(text: string, i: number, step: Step): number {
  if (step.kind === 'digits') {
    const from = i
    while (i - from < NUMBER_MAX && isDigit(code(text, i))) i++
    return i
  }
  if (step.kind === 'pad') {
    const from = i
    while (i - from < step.most && code(text, i) === 32) i++
    return i
  }
  return i + 1
}

// The start of the line after the one whose text ends at r: past blanks and one line break. -1
// when no line break follows.
function rawNextLine(text: string, r: number): number {
  const e = skipBlanks(text, r), b = breakLen(text, e)
  return b === 0 ? -1 : e + b
}

// An open block whose lines carry the prefix of its BEGIN line, read from p, the start of the line
// after the BEGIN line, as openBlock reads its lines: header lines, one empty line, then body lines.
// Each line is read once here: its prefix, then its text. The span starts at the start of its
// first line, that line's prefix inside it, and ends at the end of its last body line.
function prefixedBlock(text: string, p: number, shape: Shape, type: string, steps: Steps): Body | null {
  let first = -1, last = -1, count = 0
  let s = afterPrefix(text, p, shape)
  for (let h = 0; p >= 0 && s >= 0 && h < HEADER_LINES_MAX; h++) {
    steps.step()
    const e = headerEnd(text, s)
    if (e < 0) break
    if (first < 0) first = p
    last = e
    p = rawNextLine(text, e)
    s = p < 0 ? -1 : afterPrefix(text, p, shape)
  }
  if (s >= 0 && breakLen(text, s) > 0) {
    p = s + breakLen(text, s)
    s = afterPrefix(text, p, shape)
  }
  while (p >= 0 && s >= 0) {
    steps.step()
    let q = s, n = 0
    for (let l = bodyCharLen(text, q); l > 0; l = bodyCharLen(text, q)) {
      q += l
      n++
      steps.step()
    }
    if (q === s) break
    const r = paddingEnd(text, q), after = skipBlanks(text, r), c = code(text, after)
    const quote = c === 34 || (c === 92 && code(text, after + 1) === 34)
    if (!quote && after < text.length && breakLen(text, after) === 0) break
    if (first < 0) first = p
    last = r
    count += n
    p = quote || r > q ? -1 : rawNextLine(text, r)
    s = p < 0 ? -1 : afterPrefix(text, p, shape)
  }
  return count >= MIN_BODY ? { start: first, end: last, stop: last, closed: false, type } : null
}

// The length of one base64 character of a PEM body at i: a standard character, or an escaped
// slash inside a JSON string. 0 if none.
function bodyCharLen(text: string, i: number): number {
  const c = code(text, i)
  if (isStdChar(c)) return 1
  return c === 92 && code(text, i + 1) === 47 ? 2 : 0
}

// The end of a header line ("Name: value") that starts at i, at its break or at the end of
// the text. -1 when the line is not one, or meets "-----" before its end.
function headerEnd(text: string, i: number): number {
  const first = code(text, i)
  if (!((first >= 65 && first <= 90) || (first >= 97 && first <= 122))) return -1
  let j = i
  while (j - i < HEADER_NAME_MAX && (isAlnum(code(text, j)) || code(text, j) === 45)) j++
  if (code(text, j) !== 58) return -1
  for (let k = j + 1; k - i <= HEADER_LINE_MAX; k++) {
    if (k >= text.length || breakLen(text, k) > 0) return k
    if (code(text, k) === 45 && text.startsWith('-----', k)) return -1
  }
  return -1
}

// ---------- eyJ: JWT and tunnel token ----------

function eyjFindings(text: string, out: Candidate[], steps: Steps): void {
  let i = text.indexOf(JWT_KEYWORD)
  while (i !== -1) {
    steps.step()
    let next = i + 1
    EYJ_START.lastIndex = i
    if (EYJ_START.test(text)) {
      // base64url characters, a dot only between two of them. The first three dots are kept.
      const dots: number[] = []
      let j = i
      for (;;) {
        steps.step()
        const c = code(text, j)
        if (isUrlChar(c)) j++
        else if (c === 46 && isUrlChar(code(text, j - 1)) && isUrlChar(code(text, j + 1))) {
          if (dots.length < 3) dots.push(j)
          j++
        } else break
      }
      // A tunnel token is one run in either base64 alphabet with its padding, judged by itself.
      // A dot ends it, and base64url characters are base64 ones, so the walk above goes on. The
      // hyphens between it and the text (edges.ts) are no part of its base64.
      const whole = dots.length > 0 ? dots[0]! : runEnd(text, j, isAnyB64, steps), run = ownEnd(text, i, whole, true)
      // A run that is no token is passed over whole, but for one that only a sign lets begin here: inside it a token
      // may begin with no such sign. At most a few runs of a text begin so, right behind a letter that ends a run.
      next = Math.max(j, whole)
      if (dots.length >= 2 && text.startsWith(JWT_KEYWORD, dots[0]! + 1)) {
        // The third part is the signature, whatever follows it. The cover is the first three parts.
        const s = dots[1]! + 1, partEnd = dots[2] ?? j, end = dots.length > 2 ? partEnd : paddingEnd(text, j)
        if (partEnd - s >= SIGNATURE_MIN) out.push({ ...JWT, type: 'JWT (signature)', start: s, end, cover: [i, end] })
        else if (isStartBySign(text, i)) next = i + 1
      } else if (run - i >= TUNNEL_MIN && run - i <= TUNNEL_MAX && isTunnelToken(text.slice(i, run))) {
        out.push({ ...TUNNEL, type: 'Cloudflare Tunnel token', start: i, end: run })
      } else if (isStartBySign(text, i)) next = i + 1
    }
    i = text.indexOf(JWT_KEYWORD, next)
  }
}

// A run that decodes to a JSON object whose a, s and t are strings, s of TUNNEL_SECRET_MIN or more.
function isTunnelToken(run: string): boolean {
  const json = decodeB64(run)
  if (json === null || !json.endsWith('}')) return false // most runs stop here, before a parse
  const o = parseJson(json)
  if (typeof o !== 'object' || o === null || Array.isArray(o)) return false
  const { a, s, t } = o as Record<string, unknown>
  return typeof a === 'string' && typeof t === 'string' && typeof s === 'string' && s.length >= TUNNEL_SECRET_MIN
}

// JSON.parse, with any failure as a normal result (undefined): a runtime whose parser recurses
// may throw a RangeError on deep nesting, and that too means "not a tunnel token". Exported for its test.
export function parseJson(s: string): unknown {
  try {
    return JSON.parse(s)
  } catch {
    return undefined
  }
}
