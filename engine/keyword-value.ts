// The keyword value reader: what stands at the value position p of a name and its operator. It
// writes down the rulings of plan 1 (final review C1 and C2, the re-review, the last fix round)
// as one grammar, with one change: a run is bounded by RUN_MAX.
//
// at p (after the operator, its blanks and an optional !!str tag):
//   structure   := opener+ ( Q name Q | name ) blank* op            opener: @ ( [ {     name: [A-Za-z_][A-Za-z0-9_.-]{0,79}
//                                                                   Q here: " ' ` and each of them escaped
//   inner-name  := Q iname Q blank* op blank* nonblank               Q here: " ' ` and each of them escaped
//                | iname blank* op blank* start                     iname: identifier shape, at most 40, a digit only at a word's end,
//                                                                   and a secret name. start: not & | ; # , ) ] } ` CR LF,
//                                                                   not the text end, and not a quote that closes the quote before
//                                                                   the outer name
//                | id-pair
//   id-pair     := idname blank* op blank* ( Q idvalue Q | idvalue ) after
//                                                                   idname: identifier shape, at most 40, an ID name (isIdName of
//                                                                   values.ts). idvalue: an ID shape of 16 or more characters
//                                                                   (isIdShape of exclusions.ts). after: white space, ; , ) ] } or
//                                                                   the end. And Q is not a quote that closes the quote before the
//                                                                   outer name
//   quoted      := Q body close                                      body: at most MAX_QUOTED, one line, \x skipped. close: the closers
//                                                                   of Q in CLOSERS (a curly opening quote also closes at itself)
//   unclosed    := Q (no close within MAX_QUOTED on the line)  ->  run from after Q
//   run         := printable ASCII, at most RUN_MAX, ending at white space, a control or non-ASCII character, an escape
//                  \n \r \t \" \', a , or ; before (white space | quote | line end | pair), a quote before
//                  (white space | , | ; | line end), in a form body (amp) at a & before name= (never name:), and in
//                  a URL at any & or at a # before (pair | white space | end)
//                  pair: name= or name: (NEXT_PAIR, a name of at most 61 characters)
//   wide run    := a run, when the caller sets wide, where a character outside ASCII continues it when it is
//                  \p{L} \p{M} \p{N} or \p{S} and ends it otherwise (white space, a control or format
//                  character, punctuation, a quote, a lone surrogate). A surrogate pair is one character,
//                  never split. A run began in English when it took an ASCII letter before its first
//                  character outside ASCII. The tests that look one character ahead (after a , ; quote
//                  or #) take a continuing character outside ASCII as an ASCII letter, except in a run
//                  that began in English and has taken none yet: there they answer as without wide. A
//                  run that began in English, and whose part from its first character outside ASCII to
//                  its end is letters, marks and symbols outside ASCII only (no ASCII, no digit), gives
//                  what the run gives without wide: Ab3!<Hebrew word> and Ab3!<an emoji> give Ab3!, and
//                  the search goes on from the word or the sign. A character outside ASCII right after the > of a well-formed
//                  placeholder (placeholder.ts) ends the run. RUN_MAX counts UTF-16 units
//   then        := trim trailing . : \ and closers ) ] } > whose opener the run lacks, strip blanks and markup pairs
//                  (<code></code> ** __ || * _ `), and ( ) around an unquoted value
// op := => | := | : (not ::) | = (not ==)
// Q  := " ' ` \" \' and, for quoted, the curly double and single quotes (U+201C U+201D U+2018 U+2019),
//       gershayim (U+05F4) and the angle quotes (U+00AB U+00BB)
//
// The results:
// - structure and inner-name: not this name's value. The caller searches on from next, which is
//   p, so the main loop matches every name inside, at any depth. Both are tried only when an
//   outer name stands (outerAt is 0 or more). A caller with no outer name (a comparison, getenv,
//   a pair, a table cell, a sentence, the value after a typed declaration) passes -1.
// - quoted and run: start and end of the value to mask, text its slice, raw the run before the
//   trim, next where the search goes on (after the closing quote or after the run). A run may be
//   empty: a blank at p, or an opening quote as the last character.
// - none: a run longer than RUN_MAX, or p at or past the end. next is where the read stopped.
//
// Every read is sticky at p. The quoted body is at most MAX_QUOTED and the run at most RUN_MAX + 1
// (RUN_MAX + 2 in a wide run that ends in a surrogate pair), so next is never below p nor past
// p + RUN_MAX + 4. Two parts are not bounded: the run of openers
// of a structure and the blank runs around an inner name's operator. Each of those runs belongs to
// the one lead at p, so a crafted megabyte stays linear. No clock is read here: the callers'
// search loops in rules-keyword.ts count steps and read the clock through ScanLimits (limits.ts).

import { isIdShape } from './exclusions'
import { isPlaceholderNumber, PLACEHOLDER_RE } from './placeholder'
import { isIdName } from './values'

// A quoted value longer than this is not a credential, and its closing quote is not looked for further.
export const MAX_QUOTED = 400
// The bound of a run, so every read is finite. It does not judge what a secret is: 65,536 holds a
// keystore, a kubeconfig or a certificate bundle in base64. A longer run gives none.
export const RUN_MAX = 65536

export type ValueRead =
  | { kind: 'structure' | 'inner-name'; next: number }
  | { kind: 'quoted' | 'run'; start: number; end: number; text: string; raw: string; next: number }
  | { kind: 'none'; next: number }
export type Value = Extract<ValueRead, { kind: 'quoted' | 'run' }>

export type ReadOptions = {
  // The name stands right after ? or &: the run also ends at & and at a # that starts a fragment.
  url: boolean
  // The start of the outer name, or -1 when there is none: then structure and inner-name are not tried.
  outerAt: number
  isSecretName: (n: string) => boolean
  // The end of the read, when the caller keeps only part of the text (a table cell, quotedLimit).
  limit?: number
  // A form body (secret=X&response=Y): a & before name= also ends the run. The assignment caller
  // sets it when the outer name does not start its line. Default false.
  amp?: boolean
  // A run goes on through letters, marks, numbers and symbols of any script (wide-run in the
  // grammar above). Default false: a run ends at its first character outside ASCII.
  wide?: boolean
}

export function readValueAt(text: string, p: number, o: ReadOptions): ValueRead {
  if (o.outerAt >= 0) {
    if (isStructure(text, p)) return { kind: 'structure', next: p }
    if (isInnerName(text, p, o.outerAt, o.isSecretName)) return { kind: 'inner-name', next: p }
  }
  const limit = Math.min(text.length, o.limit ?? text.length)
  if (p >= limit) return { kind: 'none', next: p }
  const c = text[p]!
  const escaped = c === '\\' && (text[p + 1] === '"' || text[p + 1] === "'")
  const closers = escaped ? text[p + 1]! : CLOSERS[c]
  if (closers !== undefined) {
    const from = p + (escaped ? 2 : 1)
    const close = closingQuote(text, from, closers, escaped, limit)
    if (close >= 0) {
      const body = text.slice(from, close)
      return shaped(from, body, body, true, close + (escaped ? 2 : 1))
    }
    return readRun(text, from, o.url, o.amp === true, o.wide === true, limit)
  }
  return readRun(text, p, o.url, o.amp === true, o.wide === true, limit)
}

// The limit of a read whose caller keeps only a quoted value: past it no closing quote can
// stand, so the run that a quote with no closer falls back to is never read in full.
export const quotedLimit = (text: string, p: number): number => Math.min(text.length, p + MAX_QUOTED + 4)

// ---------- structure and inner-name ----------

// Each is sticky at p and reads a name and the blanks around its operator, never a run.
const STRUCTURE_LEAD = /[@(\[{]+(?:(\\?["'`])[A-Za-z_][A-Za-z0-9_.\-]{0,79}\1|[A-Za-z_][A-Za-z0-9_.\-]{0,79})[ \t]*(?:=>|:=|:(?!:)|=(?!=))/y
const QUOTED_INNER = /(\\?["'`])([A-Za-z_][A-Za-z0-9_.\-]{0,39})\1[ \t]*(?:=>|:=|:(?!:)|=(?!=))(?=[ \t]*\S)/y
const BARE_INNER = /([A-Za-z_][A-Za-z0-9_.\-]{0,39})[ \t]*(?:=>|:=|:(?!:)|=(?!=))[ \t]*/y
// An ID pair: a name, its operator, and a token quoted or bare with nothing glued after it. The
// name and the token are then asked the never-mask rule's own two questions.
const ID_PAIR = new RegExp(
  String.raw`([A-Za-z_][A-Za-z0-9_.\-]{0,39})([ \t]*(?:=>|:=|:(?!:)|=(?!=))[ \t]*)(?:(\\?["'` + '`' + String.raw`])([0-9A-Za-z:+/\-]{16,140})\3|([0-9A-Za-z:+/\-]{16,140}))(?=[\s;,)\]}]|$)`,
  'y',
)
// A word of an identifier: letters, then digits only at its end (key2, v2, api).
const ID_WORD = /^[A-Za-z]*\d*$/
// After the operator of a bare inner name, these do not start a value.
const NO_VALUE_START = '&|;#,)]}`\r\n'

const isIdentifierShape = (name: string): boolean => name.split(/[_.\-]/).every((w) => ID_WORD.test(w))

// One or more openers (@ ( [ {), an optional quote (also escaped, and the same quote after the
// name), any identifier name, an operator: {"db":{"password":"X"}}, @{Password="X"}, [{"token": "X"}].
function isStructure(text: string, p: number): boolean {
  STRUCTURE_LEAD.lastIndex = p
  return STRUCTURE_LEAD.test(text)
}

// An inner secret name. Quoted: "password": X after a name, while a quoted random value glued to
// a : or = ("<alnum>"=) stays a value, by the identifier shape and the name test. Bare: token =
// password: X, API_KEY: api_key: X, with a value after its operator on its line. So a value that
// ends in = and has text after it (API_SECRET=<base64>= && npm start) stays a value.
function isInnerName(text: string, p: number, at: number, isSecretName: (n: string) => boolean): boolean {
  QUOTED_INNER.lastIndex = p
  const q = QUOTED_INNER.exec(text)
  if (q !== null) return isIdentifierShape(q[2]!) && isSecretName(q[2]!)
  if (isIdPair(text, p, at)) return true
  BARE_INNER.lastIndex = p
  const m = BARE_INNER.exec(text)
  if (m === null || !isIdentifierShape(m[1]!) || !isSecretName(m[1]!)) return false
  const v = BARE_INNER.lastIndex, c = text[v]
  return c !== undefined && !NO_VALUE_START.includes(c) && !closesOuterQuote(text, v, at)
}

// An ID under an ID name: secret: tag="<ID>"; api_key="X" goes on to api_key, so the ID is not
// read as the outer value. The name is an ID name (isIdName) and the token an ID shape of 16 or
// more characters (isIdShape), the two questions the never-mask rule asks, so there is no list of
// its own. A secret under a neutral name (note="X", value="X") stays the outer value.
function isIdPair(text: string, p: number, at: number): boolean {
  ID_PAIR.lastIndex = p
  const m = ID_PAIR.exec(text)
  if (m === null || !isIdentifierShape(m[1]!) || !isIdName(m[1]!)) return false
  const token = m[4] ?? m[5]!
  if (!isIdShape(token)) return false
  return m[3] === undefined || !closesOuterQuote(text, p + m[1]!.length + m[2]!.length, at)
}

// A quote at q closes a quote that stands right before the outer name at at: "API_SECRET=X=".
function closesOuterQuote(text: string, q: number, at: number): boolean {
  const c = text[q] === '\\' ? text[q + 1] : text[q]
  if (c !== '"' && c !== "'") return false
  return text[at - 1] === c
}

// ---------- quoted ----------

// Each opening quote and the quotes that close it: ASCII, curly, Hebrew gershayim, angle quotes.
const CLOSERS: Record<string, string> = {
  '"': '"',
  "'": "'",
  '`': '`',
  '\u201C': '\u201D\u201C',
  '\u201D': '\u201D',
  '\u2018': '\u2019\u2018',
  '\u2019': '\u2019',
  '\u05F4': '\u05F4',
  '\u00AB': '\u00BB',
  '\u00BB': '\u00AB\u00BB',
}

function closingQuote(text: string, from: number, closers: string, escaped: boolean, limit: number): number {
  const stop = Math.min(limit, from + MAX_QUOTED + 1)
  for (let i = from; i < stop; i++) {
    const c = text[i]!
    if (c === '\n' || c === '\r') return -1
    if (c === '\\') {
      if (escaped && closers.includes(text[i + 1] ?? '')) return i
      i++ // an escaped character, never a closer
    } else if (!escaped && (c === closers || (closers.length > 1 && closers.includes(c)))) return i
  }
  return -1
}

// ---------- run ----------

const isAsciiLetter = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a)
const isQuoteCode = (c: number): boolean => c === 0x22 || c === 0x27 || c === 0x60
// name= or name: right after a comma or a semicolon: the next pair of a list.
const NEXT_PAIR = /[A-Za-z_][A-Za-z0-9_.\-]{0,60}[=:]/y

// A character outside ASCII that continues a wide run, tested in place at lastIndex. PLAIN_AT:
// one that is a letter, a mark or a symbol, anything but a number.
const WIDE_AT = /[\p{L}\p{M}\p{N}\p{S}]/uy
const PLAIN_AT = /[\p{L}\p{M}\p{S}]/uy

// The width in UTF-16 units of the character at i when it continues a wide run: 1, or 2 for a
// surrogate pair. 0 when it ends the run: white space, a control or format character,
// punctuation, a quote, a lone surrogate.
function wideWidth(text: string, i: number): number {
  WIDE_AT.lastIndex = i
  if (!WIDE_AT.test(text)) return 0
  return text.codePointAt(i)! > 0xffff ? 2 : 1
}

// Whether the character c at i ends a run in the eyes of a test that looks one character ahead:
// white space, a control character, or a character outside ASCII. In a wide run, a character
// outside ASCII that continues the run is taken as an ASCII letter is, so it does not end it,
// unless it is a surrogate pair that the limit cuts, which the run does not enter.
function endsAhead(text: string, i: number, c: number, wide: boolean, limit: number): boolean {
  if (c <= 0x20 || c === 0x7f) return true
  if (c < 0x80) return false
  if (!wide) return true
  const w = wideWidth(text, i)
  return w === 0 || i + w > limit
}

// A , or ; ends a run only before white space, a quote, the end of the line or the next name=.
function endsAtSeparator(text: string, i: number, limit: number, wide: boolean): boolean {
  if (i >= limit) return true
  const c = text.charCodeAt(i)
  if (endsAhead(text, i, c, wide, limit) || isQuoteCode(c)) return true
  NEXT_PAIR.lastIndex = i
  return NEXT_PAIR.test(text)
}

// In a form body a & ends a run before the next name= (secret=X&response=Y), never before name:,
// which no form body holds. A & with no name= after it stays in the value (Ab&cd). In a URL any &
// ends the run.
const NEXT_FORM_PAIR = /[A-Za-z_][A-Za-z0-9_.\-]{0,60}=/y
function endsAtAmp(text: string, i: number, limit: number): boolean {
  if (i >= limit) return false
  NEXT_FORM_PAIR.lastIndex = i
  return NEXT_FORM_PAIR.test(text)
}

// In a URL, # starts the fragment when a name= follows it or nothing does (#state=1). A #
// inside a password (?token=Ab3#xyz9) stays in the value.
function endsAtFragment(text: string, i: number, limit: number, wide: boolean): boolean {
  if (i >= limit) return true
  const c = text.charCodeAt(i)
  if (endsAhead(text, i, c, wide, limit)) return true
  NEXT_PAIR.lastIndex = i
  return NEXT_PAIR.test(text)
}

// A quote inside a run ends it only at its end: before white space, a , or ; or the end of the line.
function endsAtQuote(text: string, i: number, limit: number, wide: boolean): boolean {
  if (i >= limit) return true
  const c = text.charCodeAt(i)
  return endsAhead(text, i, c, wide, limit) || c === 0x2c || c === 0x3b
}

// Shield's own placeholder, sticky, its number in group 1: the form of PLACEHOLDER_RE.
const PLACEHOLDER_AT = new RegExp(PLACEHOLDER_RE.source, 'y')

// The end of the well-formed placeholder that starts at the < at lt, or -1 when none starts
// there. Well-formed as placeholdersIn has it: the number is a positive safe integer in its
// canonical digits. The match stops at the first character the pattern does not take, so it
// never reads past the next <.
function placeholderEndAt(text: string, lt: number): number {
  PLACEHOLDER_AT.lastIndex = lt
  const m = PLACEHOLDER_AT.exec(text)
  if (m === null) return -1
  const n = Number(m[1]!)
  return isPlaceholderNumber(n) && String(n) === m[1] ? lt + m[0].length : -1
}

// Whether text from first to end, without the punctuation and closers a run's end trims, is
// letters, marks and symbols outside ASCII only (a word, an emoji, an arrow, a currency sign).
// One pass over a run of at most RUN_MAX + 2 units.
function plainTail(text: string, first: number, end: number): boolean {
  while (end > first && (TRAIL.includes(text[end - 1]!) || OPENER[text[end - 1]!] !== undefined)) end--
  for (let i = first; i < end; i++) {
    if (text.charCodeAt(i) < 0x80) return false
    PLAIN_AT.lastIndex = i
    if (!PLAIN_AT.test(text)) return false
    if (text.codePointAt(i)! > 0xffff) i++
  }
  return true
}

// A value without quotes never ends in a full stop, a colon or a backslash, nor in a closing
// bracket whose opener it does not hold: "X." gives X, "<SECRET:password#1>." keeps its > and
// stays a placeholder.
const TRAIL = '\\.:'
const OPENER: Record<string, string> = { ')': '(', ']': '[', '}': '{', '>': '<' }

// A run of printable ASCII, and in a wide run of the characters outside ASCII that continue it,
// at most RUN_MAX UTF-16 units: a longer one gives none.
function readRun(text: string, p: number, url: boolean, amp: boolean, wide: boolean, limit: number): ValueRead {
  const stop = Math.min(limit, p + RUN_MAX + 1)
  // The last < of the run, and the end of the placeholder that starts there (-2: not read yet).
  // Each < is matched at most once, so the placeholder end costs one pass over the run.
  let lt = -1, ltEnd = -2
  // english: the run took an ASCII letter before its first character outside ASCII, at first
  // (-1 while it has taken none).
  let english = false, first = -1
  let e = p
  for (; e < stop; e++) {
    const c = text.charCodeAt(e)
    if (c <= 0x20 || c === 0x7f) break
    if (c >= 0x80) {
      if (!wide) break
      if (text.charCodeAt(e - 1) === 0x3e && lt >= 0) {
        if (ltEnd === -2) ltEnd = placeholderEndAt(text, lt)
        if (ltEnd === e) break
      }
      const w = wideWidth(text, e)
      if (w === 0 || e + w > limit) break
      if (first < 0) first = e
      e += w - 1
      continue
    }
    if (first < 0 && isAsciiLetter(c)) english = true
    const ahead = wide && (first >= 0 || !english)
    if (c === 0x3c) {
      lt = e
      ltEnd = -2
    } else if (c === 0x2c || c === 0x3b) {
      if (endsAtSeparator(text, e + 1, limit, ahead)) break
    } else if (isQuoteCode(c)) {
      if (endsAtQuote(text, e + 1, limit, ahead)) break
    } else if (c === 0x5c) {
      if ('nrt"\''.includes(text[e + 1] ?? 'n')) break
    } else if (c === 0x26) {
      if (url || (amp && endsAtAmp(text, e + 1, limit))) break
    } else if (url && c === 0x23 && endsAtFragment(text, e + 1, limit, ahead)) break
  }
  // A plain word of another script glued to a run that began in English is not part of it.
  if (english && first >= 0 && plainTail(text, first, e)) return readRun(text, p, url, amp, false, limit)
  if (e - p > RUN_MAX) return { kind: 'none', next: e }
  const raw = text.slice(p, e)
  // The trim takes only punctuation and closers, never an opener, so what the value holds is
  // read once from the whole run.
  const holds: Record<string, boolean> = { '(': raw.includes('('), '[': raw.includes('['), '{': raw.includes('{'), '<': raw.includes('<') }
  let t = e
  for (; t > p; t--) {
    const c = text[t - 1]!, o = OPENER[c]
    if (!TRAIL.includes(c) && (o === undefined || holds[o])) break
  }
  return shaped(p, text.slice(p, t), raw, false, e)
}

// ---------- then ----------

// Markup around a value, stripped in pairs: **X**, `X`, <code>X</code>, ||X||.
const MARK_PAIRS: Array<[string, string]> = [
  ['<code>', '</code>'],
  ['**', '**'],
  ['__', '__'],
  ['||', '||'],
  ['*', '*'],
  ['_', '_'],
  ['`', '`'],
]
const MARK_START = '<*_|`'

// The value in body (which starts at start): white space and markup pairs off both ends, and
// for a value without quotes, round brackets around it: "Password: (X)" gives X.
export function shaped(start: number, body: string, raw: string, quoted: boolean, next: number): Value {
  let s = 0, e = body.length
  while (s < e && body.charCodeAt(s) <= 0x20) s++
  while (e > s && body.charCodeAt(e - 1) <= 0x20) e--
  for (let round = 0; round < 3 && MARK_START.includes(body[s] ?? ' '); round++) {
    const pair = MARK_PAIRS.find(([o, c]) => e - s > o.length + c.length && body.startsWith(o, s) && body.endsWith(c, e))
    if (pair === undefined) break
    s += pair[0].length
    e -= pair[1].length
  }
  if (!quoted && body[s] === '(' && body[e - 1] === ')' && e - s > 2) {
    const inner = body.slice(s + 1, e - 1)
    if (!/[()]/.test(inner)) {
      s++
      e--
      raw = inner
    }
  }
  return { kind: quoted ? 'quoted' : 'run', start: start + s, end: start + e, text: body.slice(s, e), raw, next }
}
