// Shared parts of the slot rules: the value classes, the start boundary of every lead, the
// value tests and the rule builder. The rules themselves are in rules-slot-http.ts,
// rules-slot-cli.ts and rules-slot-netcfg.ts, assembled in rules-slot.ts.
//
// Every value class has an upper bound, so no crafted input holds the scan. A value never
// crosses a line break.

import { LEAD_START } from './edges'
import { NO_STEPS, type Steps } from './limits'
import type { PatternRule } from './types'
import { isExpression, isNameLike } from './values'

// ---------- value classes ----------

// The longest value a slot rule reads.
export const MAX = 4000

// Printable ASCII without white space and without the given characters, as a regex class.
export function cls(without: string): string {
  let out = ''
  for (let c = 0x21; c <= 0x7e; c++) {
    const ch = String.fromCharCode(c)
    if (!without.includes(ch)) out += '\\[]^-'.includes(ch) ? '\\' + ch : ch
  }
  return '[' + out + ']'
}
export const QUOTES = '"\'`'
// Characters a bare value never ends in: "X." and \"X\" give X.
export const TRAIL = '\\.,;:)]}>'

// A bare value runs to white space, a quote or an escape (a backslash before n, r, t or a
// quote), and never ends in a backslash or in punctuation. The run is bounded, and it gives
// back only its trailing characters.
const UNIT = `(?:${cls(QUOTES + '\\')}|\\\\(?![nrt"'\`]))`
export const VAL = `${UNIT}{0,${MAX - 1}}${cls(QUOTES + TRAIL)}`
// A quoted value runs to the same closing quote on its line, spaces and the other quote kind
// included, with no trim. \"X\" inside a JSON string closes at \". An unclosed quote falls back
// to the bare value.
const DQ_ESC = String.raw`(?<=\\")(?:[^"\\\r\n]|\\(?!")){1,${MAX}}(?=\\")`
const DQ = String.raw`(?<=")[^"\r\n]{1,${MAX}}(?=")`
const SQ = String.raw`(?<=')[^'\r\n]{1,${MAX}}(?=')`
export const QVAL = `(?:${DQ_ESC}|${DQ}|${SQ}|${VAL})`
// A header value also stops at a comma, a semicolon, a backslash and <, and never ends in * or ^
// (Markdown bold, the caret before a quote in cmd).
export const HVAL = cls(QUOTES + ',;\\<') + `{0,${MAX - 1}}` + cls(QUOTES + TRAIL + ',;<*^')
// An optional quote, also as \" inside a JSON string.
export const Q = String.raw`(?:\\?["'])?`
// An ANSI color code (SGR) between a name and its separator.
export const ANSI = String.raw`(?:\x1b\[[0-9;]{0,20}m)?`
// Blanks between two words of a command, or a line join: a backslash or a PowerShell
// backtick right before the line break.
export const GAP = String.raw`(?:[ \t]|[\\\x60]\r?\n)`

// ---------- the start of a lead ----------

// Every slot lead has a start of its own in edges.ts: no word character before it, right after an
// escape such as \n, after the hyphen of a removed line in a diff, or after a Hebrew prefix and a
// hyphen: ה-Authorization, ב-curl.
export const LEAD = LEAD_START
// A Latin word glued to a Hebrew prefix with a hyphen.
const HEBREW_HYPHEN = '(?<=[\\u0590-\\u05FF]-)'
// A flag keeps its own start (start of the line, white space or one of " ' ( | ; & =, so
// ה-secret is no flag) and gains the same two cases: an escape before it, a Hebrew prefix.
const ESCAPES = String.raw`(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})|(?<=\x1b\[[0-9;]{0,20}[A-Za-z])`
export const FLAG_START = String.raw`(?:(?<![^\s"'(|;&=])|` + ESCAPES + '|' + HEBREW_HYPHEN + ')'
// The word curl, with the start boundary of every lead.
const CURL = LEAD + String.raw`curl(?:\.exe)?(?![A-Za-z0-9_\-])`
const CURL_WORD = new RegExp(CURL, 'i')
const CURL_AT = new RegExp(CURL, 'iy')

// ---------- value tests ----------

// A pointer to where a secret is kept, not the secret: env:X, file:PATH, op://vault/item
const REFERENCE = /^(?:env|file|fd|op|vault):/i
// The start of code or of a template whose closer the trim took: (Get-Credential), [Convert]::,
// @{...}, $(cat f), and <SECRET>, ${X}, {{ x }} seen as <SECRET, ${X, {{ x
const OPENER = /^(?:[(\[<]|@[({]|\$[({]|\{\{)/
// A template in a value: {password}, %s, #{password}, %(password)s
const TEMPLATE = /^(?:\{[A-Za-z_][\w.\-]{0,60}\}?|%s|#\{[^{}]{0,60}\}?|%\([A-Za-z_]\w{0,60}\)s)$/
// A dotted reference in code: config.cloudflare.apiTokenV2, process.env.CF_API_TOKEN_V2
const CAMEL = '[a-z]{1,40}(?:[A-Z][a-z]{0,40}){0,8}\\d{0,2}'
const DOTTED_CODE = new RegExp(`^${CAMEL}(?:\\.(?:${CAMEL}|[A-Z][A-Z0-9_]{0,60})){1,8}$`)
// A stand-in word: --pass pass, user:xxx
const FILLER = /^(?:pass|pwd|xxx)$/i
// A scheme word alone is never the value.
const SCHEME_WORD = /^(?:bearer|basic|token|digest|apikey|api-key|api-token|splunk|bot|negotiate|ntlm|sso-key|oauth)$/i

// Every slot value: long enough, ASCII, not a variable name, code, a template, a scheme word
// or a reference.
export function plain(v: string, min: number): boolean {
  return v.length >= min && !isNameLike(v) && plainBesideName(v)
}

// From this length a value in a session cookie or an Authorization slot is random, not a code
// name: base64url of 43 characters is words of letters joined by _ about once in 3,000 draws.
export const LONG_RANDOM = 32

// plain for the session cookie and Authorization slots: a value of LONG_RANDOM or more
// characters is not tested as a variable name.
export function plainCredential(v: string, min: number): boolean {
  return v.length >= min && (v.length >= LONG_RANDOM || !isNameLike(v)) && plainBesideName(v)
}

function plainBesideName(v: string): boolean {
  return /^[\x20-\x7e]+$/.test(v) && !FILLER.test(v) && !isExpression(v) && !OPENER.test(v) &&
    !TEMPLATE.test(v) && !DOTTED_CODE.test(v) && !SCHEME_WORD.test(v) && !REFERENCE.test(v)
}

// A word made only of lowercase letters: prose, unless its place proves it is a value.
export const isLowerWord = (v: string): boolean => /^[a-z]+$/.test(v)

// The span of the value: the last capture group of every slot regex.
export function valueSpan(m: RegExpMatchArray): [number, number] {
  const ind = m.indices!
  const s = ind[ind.length - 1]!
  return [s[0], s[1]]
}

// The value stands between two equal quotes.
export function isQuoted(m: RegExpMatchArray, text: string): boolean {
  const [s, e] = valueSpan(m)
  const o = text[s - 1]
  return (o === '"' || o === "'") && text[e] === o
}

// A line break right before i: a real one, or an escaped \n or \r inside a string.
function breakBefore(text: string, i: number): boolean {
  if (i === 0) return true
  const c = text[i - 1]
  return c === '\n' || c === '\r' || (i >= 2 && text[i - 2] === '\\' && (c === 'n' || c === 'r'))
}
const PROMPT_CHAR = /[A-Za-z0-9_.\-()\/:@]/

// Only blanks, or a device prompt that ends in # or > (R1(config)#), stand between the start
// of the line and at. The walks are bounded.
export function startsLine(text: string, at: number): boolean {
  let i = at
  while (i > 0 && at - i < 200 && (text[i - 1] === ' ' || text[i - 1] === '\t')) i--
  if (breakBefore(text, i)) return true
  if (text[i - 1] !== '#' && text[i - 1] !== '>') return false
  let j = i - 1
  while (j > 0 && i - j < 64 && PROMPT_CHAR.test(text[j - 1]!)) j--
  if (j === i - 1) return false
  while (j > 0 && i - j < 260 && (text[j - 1] === ' ' || text[j - 1] === '\t')) j--
  return breakBefore(text, j)
}

// Only blanks stand between at and the end of its line.
export function endsLine(text: string, at: number): boolean {
  let i = at
  while (i < text.length && i - at < 200 && (text[i] === ' ' || text[i] === '\t')) i++
  if (i >= text.length) return true
  const c = text[i]
  return c === '\n' || c === '\r' || (c === '\\' && (text[i + 1] === 'n' || text[i + 1] === 'r'))
}

// After at: the end of the line, another flag, or the end of the command (| ; &).
export function endsCommandOrFlag(text: string, at: number): boolean {
  if (endsLine(text, at)) return true
  let i = at
  while (i < text.length && i - at < 200 && (text[i] === ' ' || text[i] === '\t')) i++
  if (i === at) return false
  const c = text[i]
  return c === '|' || c === ';' || c === '&' || (c === '-' && /[A-Za-z\-]/.test(text[i + 1] ?? ''))
}

// The text of the same line before at, at most n characters back.
export function lineBefore(text: string, at: number, n: number): string {
  const from = Math.max(0, at - n)
  const s = text.slice(from, at)
  const nl = Math.max(s.lastIndexOf('\n'), s.lastIndexOf('\r'))
  return nl < 0 ? s : s.slice(nl + 1)
}

// The part of a line after its last command separator (; | || &&) outside quotes, and whether
// a separator was found.
function commandTail(seg: string): [string, boolean] {
  let q = '', cut = -1
  for (let i = 0; i < seg.length; i++) {
    const c = seg[i]
    if (q) {
      if (c === q) q = ''
    } else if (c === '"' || c === "'") q = c
    else if (c === ';' || c === '|') cut = i + 1
    else if (c === '&' && seg[i + 1] === '&') cut = i + 2
  }
  return cut < 0 ? [seg, false] : [seg.slice(cut), true]
}

// Whether curl stands in the command part of text[start, end): yes, no (a command separator
// ends the search) or more (look at the line before, if it is joined to this one).
function curlIn(text: string, start: number, end: number): 'yes' | 'no' | 'more' {
  const seg = text.slice(start, end)
  if (!/[;|]|&&/.test(seg)) return CURL_WORD.test(seg) ? 'yes' : 'more'
  const [cmd, cut] = commandTail(seg)
  return CURL_WORD.test(cmd) ? 'yes' : cut ? 'no' : 'more'
}

const isJoin = (c: string | undefined): boolean => c === '\\' || c === '`' || c === '^'

// A curl command stands before at: on the same line, or on a line joined to it by \, a backtick
// or the ^ of cmd right before the break, at most reach characters back, and no command
// separator between them: docker run -u 1000:1000 after curl ... && is not curl's.
export function inCurlCommand(text: string, at: number, reach: number): boolean {
  const from = Math.max(0, at - reach)
  if (!CURL_WORD.test(text.slice(from, at))) return false
  let end = at
  for (;;) {
    let start = end
    while (start > from && text[start - 1] !== '\n' && text[start - 1] !== '\r') start--
    const v = curlIn(text, start, end)
    if (v !== 'more') return v === 'yes'
    if (start <= from) return false
    let k = start - 1
    if (text[k] === '\n' && text[k - 1] === '\r') k--
    if (!isJoin(text[k - 1])) return false
    end = k - 1
  }
}

// The same question for many places of one text, asked in increasing order: one walk forward
// over the text, so the cost of all questions together is linear. steps, from a scan with
// limits, counts one step per character walked.
export class CurlCommands {
  private readonly text: string
  private readonly steps: Steps
  private pos = 0
  private quote = ''
  private curl = false
  constructor(text: string, steps: Steps = NO_STEPS) {
    this.text = text
    this.steps = steps
  }

  // Whether a curl command stands before at. at never goes back.
  before(at: number): boolean {
    const t = this.text
    for (; this.pos < at; this.pos++) {
      this.steps.step()
      const i = this.pos, c = t[i]!
      if (c === '\n' || c === '\r') {
        this.quote = ''
        const k = c === '\n' && t[i - 1] === '\r' ? i - 1 : i
        if (!isJoin(t[k - 1]) && !(c === '\r' && t[i + 1] === '\n')) this.curl = false
      } else if (this.quote) {
        if (c === this.quote) this.quote = ''
      } else if (c === '"' || c === "'") this.quote = c
      else if (c === ';' || c === '|' || (c === '&' && t[i + 1] === '&')) this.curl = false
      else if (c === 'c' || c === 'C') {
        CURL_AT.lastIndex = i
        if (CURL_AT.test(t)) this.curl = true
      }
    }
    return this.curl
  }
}

// ---------- the rule builder ----------

export type Accept = (value: string, m: RegExpMatchArray, text: string) => boolean
export type Def = { id: string; type: string; reason: string; keywords: string[]; re: string; flags?: string; accept: Accept }

// The number of capture groups of a regex source.
function groupCount(source: string, flags: string): number {
  return new RegExp(source + '|', flags.replace(/[gyd]/g, '')).exec('')!.length - 1
}

// A slot rule: tier likely, no toast, the slug is the id. The value is the last capture group.
export function slot(d: Def): PatternRule {
  const flags = d.flags ?? 'gid'
  return {
    id: d.id, slug: d.id, type: d.type, tier: 'likely', notify: false, keywords: d.keywords,
    re: new RegExp(d.re, flags), group: groupCount(d.re, flags), reason: d.reason, accept: d.accept,
  }
}
