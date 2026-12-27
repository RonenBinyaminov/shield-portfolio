// My secrets: the reader of a dotenv file (a .dev.vars, a .env), the rule that says when a
// listed value is not a secret, and the gate that says which entries of a listed file are taken.
//
// The reader follows the npm dotenv package where a value would otherwise be lost: \r\n, a lone
// \r and \n end a line, backticks are quotes like single quotes, and a double-quoted value expands
// \n and \r only. Where a double-quoted value has a second reading (\t, \" and \\ taken as
// escapes too), both are given, the package's first.
//
// Pure: no $ call, no clock. Nothing here prints, keeps or throws a value. refusal answers a
// fixed reason, never a part of the value.
import { isIdShape } from './exclusions'
import { HEADER_LAST, NAME_WORDS, secretNameKind } from './names'
import { CERTAIN, findIn, SessionValues } from './pipeline'
import { isIdName, isTemplatePlaceholder, segments } from './values'

export type DotenvEntry = { name: string; value: string; line: number }

// What the reader takes as a name: a letter or _, then letters, digits, _ . and -. The loader
// lists only a name isVariableName takes, and reports the others by their line.
const NAME = /^[A-Za-z_][A-Za-z0-9_.\-]*$/
const ENTRY = /^[ \t]*(?:export[ \t]+)?([^=\s]+)[ \t]*=([\s\S]*)$/
const LINE_BREAK = /\r\n|\r|\n/
const QUOTES = '"\'`'
// The most lines one quoted value may span. Past it the opening line is no entry.
export const QUOTED_LINES_MAX = 200

// The second reading of a double-quoted value. Any other backslash stays as it is.
const ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', '"': '"', '\\': '\\' }

// Where the quoted value closes in s, searching from `from`: the index of the closing quote, -1
// when it does not close in s. In double quotes a backslash takes the next character with it.
function closingQuote(s: string, from: number, quote: string): number {
  for (let i = from; i < s.length; i++) {
    if (quote === '"' && s[i] === '\\') {
      i++
      continue
    }
    if (s[i] === quote) return i
  }
  return -1
}

// A value that is empty or made only of = signs (the tail of a wrapped base64 body) is no value.
export function isEmptyValue(value: string): boolean {
  return /^=*$/.test(value)
}

function read(text: string): { entries: DotenvEntry[]; skipped: number } {
  const body = text.startsWith('\uFEFF') ? text.slice(1) : text
  const lines = body.split(LINE_BREAK)
  const entries: DotenvEntry[] = []
  let skipped = 0
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!
    const trimmed = line.trim()
    if (trimmed === '' || trimmed.startsWith('#')) continue
    const m = ENTRY.exec(line)
    if (m === null || !NAME.test(m[1]!)) {
      if (line.includes('=')) skipped++
      continue
    }
    const name = m[1]!
    const raw = m[2]!
    const rest = raw.replace(/^[ \t]+/, '')
    const quote = rest[0]
    if (quote !== undefined && QUOTES.includes(quote)) {
      // the quoted value, over the lines that follow until its quote closes, each line searched once
      let joined = rest
      let last = i
      let end = closingQuote(joined, 1, quote)
      while (end === -1 && last + 1 < lines.length && last - i + 1 < QUOTED_LINES_MAX) {
        last++
        const from = joined.length
        joined += '\n' + lines[last]!
        end = closingQuote(joined, from, quote)
      }
      // a quote that never closes: this line is no entry, the next line is read as its own
      if (end === -1) {
        skipped++
        continue
      }
      const inner = joined.slice(1, end)
      if (quote === '"') {
        const theirs = inner.replace(/\\n/g, '\n').replace(/\\r/g, '\r')
        const second = inner.replace(/\\(.)/gs, (all, c: string) => ESCAPES[c] ?? all)
        entries.push({ name, value: theirs, line: i + 1 })
        if (second !== theirs) entries.push({ name, value: second, line: i + 1 })
        if (isEmptyValue(theirs)) skipped++
      } else {
        entries.push({ name, value: inner, line: i + 1 })
        if (isEmptyValue(inner)) skipped++
      }
      i = last
      continue
    }
    // no quotes: a # after a blank starts a comment, also right after the = and its blanks
    let value: string
    if (rest.startsWith('#') && rest.length !== raw.length) value = ''
    else {
      const hash = rest.search(/[ \t]#/)
      value = (hash === -1 ? rest : rest.slice(0, hash)).replace(/[ \t]+$/, '')
    }
    entries.push({ name, value, line: i + 1 })
    if (isEmptyValue(value)) skipped++
  }
  return { entries, skipped }
}

// The entries of a dotenv text, in file order. A line takes `NAME=value`, `export NAME=value` and
// blanks around the =. A value in double quotes expands \n and \r, and when its second reading
// (\t, \" and \\ too) differs, that reading follows as a second entry of the same name and line.
// A value in single quotes or backticks is literal. A quoted value may go over at most
// QUOTED_LINES_MAX lines until its quote closes. A value with no quotes ends before a # that
// follows a blank, and its blanks at the end go: `KEY= # note` is empty. Skipped: a blank line, a
// comment line, a line with no =, a name the reader does not take, and a quoted value that never
// closes (the lines after it are read as their own). line is the line the entry starts on, from
// 1. A BOM at the start and CR of a line break are not part of any value.
export function parseDotenv(text: string): DotenvEntry[] {
  return read(text).entries
}

// The lines that hold an = and are not comments, and gave no entry or one whose value is empty or
// made only of = signs.
export function countSkipped(text: string): number {
  return read(text).skipped
}

// A name the loader lists and shows: at most 64 characters, words joined by _ (a leading _ too),
// each word letters followed by at most 2 digits, or 1 to 4 digits, and at most 24 characters. A
// token, a base64 run and a name with . or - are not.
export function isVariableName(name: string): boolean {
  if (name.length === 0 || name.length > 64) return false
  const body = name.startsWith('_') ? name.slice(1) : name
  return body.split('_').every((w) => w.length > 0 && w.length <= 24 && /^(?:[A-Za-z]+\d{0,2}|\d{1,4})$/.test(w))
}

const BOOLEAN = /^(?:true|false|yes|no|on|off)$/i
const NUMBER = /^[+\-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+\-]?\d+)?$/
const SCHEME = /^[A-Za-z][A-Za-z0-9+.\-]*:\/\//
const HOST = /^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$/
const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/
const LONG_RUN = /[A-Za-z0-9_\-]{20,}/

// A URL that holds a secret: a user part (an @ before the first blank), or after its host a run of
// 20 or more letters, digits, _ and - (a webhook's secret in the path, a token in the query).
function urlHoldsSecret(url: string): boolean {
  const after = url.replace(SCHEME, '')
  const blank = after.search(/\s/)
  const span = blank === -1 ? after : after.slice(0, blank)
  if (span.includes('@')) return true
  const hostEnd = span.search(/[/?#]/)
  return hostEnd !== -1 && LONG_RUN.test(span.slice(hostEnd))
}

// The refusals no secret can pass, whatever its name or what it holds: 'a boolean', 'a number',
// 'shorter than 8', 'a placeholder'.
function plainRefusal(value: string): string | undefined {
  if (BOOLEAN.test(value)) return 'a boolean'
  if (NUMBER.test(value)) return 'a number'
  if (value.length < 8) return 'shorter than 8'
  if (isTemplatePlaceholder(value)) return 'a placeholder'
  return undefined
}

// Why a listed value is not taken as a secret, undefined when it is taken. The reasons, in the
// order they are tried: 'a boolean', 'a number', 'shorter than 8', 'a placeholder' (a template or
// a stand-in word), 'an ID or hash' (an ID or hash shape that is never masked), 'a URL with no
// password' (a URL that holds a user part or a long run after its host is taken whole), 'a host
// name' (a DNS name or an IPv4 address), 'an ID name' (a variable whose name ends in a word such
// as ID, URL or HOST).
//
// The name is heard before the shape: under a secret name (secretNameKind of names.ts) 'an ID or
// hash' and 'a host name' do not apply, and 'an ID name' does not apply to a name that holds a
// secret word or an authorization word (NAME_WORDS and HEADER_LAST of names.ts).
export function refusal(name: string, value: string): string | undefined {
  const plain = plainRefusal(value)
  if (plain !== undefined) return plain
  const isSecretName = secretNameKind(name) !== null
  if (!isSecretName && isIdShape(value)) return 'an ID or hash'
  if (SCHEME.test(value)) return urlHoldsSecret(value) ? undefined : 'a URL with no password'
  if (!isSecretName && (HOST.test(value) || IPV4.test(value))) return 'a host name'
  if (isIdName(name) && !NAME_WORDS.test(name) && !HEADER_LAST.test(name)) return 'an ID name'
  return undefined
}

// The reason of an entry of a listed file that is neither named a secret nor shaped like one.
export const NOT_SECRET_NAME = 'its name does not say secret'

// The authorization words that mark a secret as the last word of a name (BASIC_AUTH,
// PROXY_AUTHORIZATION), as they do the last word of a header name. Anywhere else in a name they
// name a setting (CF_AUTH_EMAIL).
const AUTH_LAST = new Set(['auth', 'authorization', 'authentication'])

// A name that says secret: the one answer of names.ts, or an authorization word as its last word.
export function isSecretListName(name: string): boolean {
  if (secretNameKind(name) !== null) return true
  const segs = segments(name)
  return AUTH_LAST.has(segs[segs.length - 1] ?? '')
}

// The longest value the certain check scans. A longer one is not certain.
export const CERTAIN_MAX = 65_536

// Whether the engine's certain-tier rules find a secret anywhere in a value read on its own (a JWT,
// a PEM private key, a key JSON that holds one). Never throws: a value it cannot scan, or one over
// CERTAIN_MAX characters, is not certain.
export function holdsCertainSecret(value: string): boolean {
  try {
    if (value.length > CERTAIN_MAX) return false
    return findIn(value, 'other', CERTAIN, new SessionValues(1)).findings.length > 0
  } catch {
    return false
  }
}

// Why an entry of a listed file is not taken, undefined when it is. Exact match masks a taken
// value everywhere, so a listed file gives a value only when its name says secret
// (isSecretListName) or the certain-tier rules find a secret in it (holdsCertainSecret). A value in
// which a certain rule finds a secret is taken after the plain refusals only (a boolean, a number,
// shorter than 8, a placeholder), whatever its name ends in: a JWT under LOGIN_STATE. Every other
// value goes through refusal() as before, and is refused NOT_SECRET_NAME when its name does not
// say secret. isNamed: the config names it, so it is taken whatever its shape, except a value
// shorter than 8 or a placeholder.
export function listedRefusal(name: string, value: string, isNamed: boolean): string | undefined {
  if (isNamed) {
    if (value.length < 8) return 'shorter than 8'
    if (isTemplatePlaceholder(value)) return 'a placeholder'
    return undefined
  }
  const plain = plainRefusal(value)
  if (plain !== undefined) return plain
  if (holdsCertainSecret(value)) return undefined
  const why = refusal(name, value)
  if (why !== undefined) return why
  return isSecretListName(name) ? undefined : NOT_SECRET_NAME
}
