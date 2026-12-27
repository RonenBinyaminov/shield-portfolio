// Keyword rules: the last and weakest source, tier suspected. A value given to a name that
// marks a password, a secret or a key (`DB_PASSWORD=X`, `"client_secret": "X"`, `vault.key: X`,
// `**Password:** X`, `<password>X</password>`, `| Password | X |`, `if password == "X"`), and a
// password or a token named in a sentence, in English or Hebrew (rules-keyword-say.ts). Ported
// from ASSIGN and the nl rules of spike/measure/rules.js, then widened after review.
//
// A pattern finds a name and its operator, and keyword-value.ts reads the value after it. Every rule
// matches within one line. After a value that was found, or read without quotes, the next
// search starts at its end, so no run of text is read twice and a crafted megabyte stays
// linear. A rejected quoted value is read again from inside: it is at most 400 characters.

import { classCopy, hasUncased, isAscii } from './classes'
import { isIdShape, isPublicByDesign } from './exclusions'
import { Steps, type Limited } from './limits'
import { MAX_QUOTED, quotedLimit, readValueAt, shaped, type ReadOptions, type Value, type ValueRead } from './keyword-value'
import { CLOSE_MARK_SRC, isNoIdName, isPublicKeyWord, isTypoPasswordName, NAME_WORDS, secretNameKind, type NameKind } from './names'
import { isHebrewPasswordWord, nearPasswordWords, sentenceFindings, wordBefore, type Lead, type Mark, type SayRule, type Verdict } from './rules-keyword-say'
import type { Finding } from './types'
import { isExpression, isNameLike, isPathLike, isPlaceholder, isStrong, isTemplatePlaceholder } from './values'

type Found = Omit<Finding, 'value'>
type AssignRule = 'assign-password' | 'assign-secret' | 'assign-key'
type RuleId = AssignRule | SayRule
type Kind = NameKind

const META: Record<RuleId, Pick<Found, 'slug' | 'type' | 'reason'>> = {
  'assign-password': { slug: 'password', type: 'Password', reason: 'the value given to a name that marks a password' },
  'assign-secret': { slug: 'secret', type: 'Secret value', reason: 'the value given to a name that marks a secret, a token or a credential' },
  'assign-key': { slug: 'key', type: 'Key value', reason: 'a long value given to a name that ends in key' },
  'say-password': { slug: 'password', type: 'Password', reason: 'a password given in a sentence' },
  'say-secret': { slug: 'secret', type: 'Secret value', reason: 'a token, a key or a secret given in a sentence' },
  'bare-password': { slug: 'password', type: 'Password', reason: 'a value right after the word password' },
  'typo-password': { slug: 'password', type: 'Password', reason: 'a value given to a misspelled word for password' },
}

// Every rule id of this source, all of tier suspected (finding below). output-rules.ts reads them: a
// function source has no rule list to read its ids from.
export const KEYWORD_RULE_IDS: readonly string[] = Object.keys(META)

// With ctx.limits each match a search loop takes is a step, and the clock is read every
// CHECK_EVERY of them. The value reader (keyword-value.ts) reads no clock: one read is at most
// RUN_MAX + 4 characters.
//
// The gate: a text with no secret word (NAME_WORDS) and no misspelled word for password skips
// the name searches. The misspelled words are found first by one search for pas or ord
// (nearPasswordWords), which is the only new cost on a text with no secret word.
export function keywordFindings(text: string, ctx?: Limited): Found[] {
  const out: Found[] = []
  const ahead = new Ahead(text)
  const steps = new Steps(ctx?.limits, 'keyword')
  const near = nearPasswordWords(text, steps)
  if (near.length > 0 || NAME_WORDS.test(text)) {
    const names = new Names(near.length > 0)
    assignFindings(text, out, ahead, steps, names)
    compareFindings(text, out, ahead, steps, names)
    if (text.includes('<')) elementFindings(text, out, ahead, steps, names)
    if (PAIR_WORDS.test(text)) pairFindings(text, out, ahead, steps, names)
    if (text.includes('|')) tableFindings(text, out, ahead, steps, names)
  }
  const older = new Claimed(out)
  sentenceFindings(text, (lead) => judgeSaid(text, lead, out, ahead, older), steps, near)
  return out
}

// calledAs: the name that is given to the value here. Asked for one in the form of a hash alone, to say whether it can
// be an ID (Finding.isNoId).
function finding(rule: RuleId, v: Value, calledAs: () => string): Found {
  const f: Found = { rule, ...META[rule], tier: 'suspected', start: v.start, end: v.end, notify: false }
  return HASH.test(v.text) && isNoIdFor(calledAs(), v.text.length) ? { ...f, isNoId: true } : f
}

// The form of a hash, which a key that was drawn in hex has as well.
const HASH = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{96}|[0-9a-f]{128})$/i
// git names a signing key by its fingerprint, of 40 (user.signingkey).
const SIGNING_KEY = /signing[ _.-]?key/i, FINGERPRINT = 40
const isNoIdFor = (name: string, length: number): boolean => isNoIdName(name) && !(length === FINGERPRINT && SIGNING_KEY.test(name))

// The next place of a character, remembered, so the tests that look ahead on the line ("a ) later
// on the line") read each part of the text once while the search moves forward.
class Ahead {
  private readonly seen = new Map<string, [from: number, at: number]>()
  private readonly text: string
  constructor(text: string) {
    this.text = text
  }
  next(ch: string, from: number): number {
    const s = this.seen.get(ch)
    if (s !== undefined && s[0] <= from && from <= s[1]) return s[1]
    let at = this.text.indexOf(ch, from)
    if (at < 0) at = this.text.length
    this.seen.set(ch, [from, at])
    return at
  }
  onLine(ch: string, from: number): boolean {
    return this.next(ch, from) < this.next('\n', from)
  }
}

const isBlank = (c: string | undefined): boolean => c === ' ' || c === '\t'

function skipBlank(text: string, p: number): number {
  while (isBlank(text[p])) p++
  return p
}

// ---------- value tests ----------

// How a value was given, which decides its tests. assign: name and operator. dash: a password
// name, then " - " or " -> ". said: a sentence. cell: the next cell of a table row. compare:
// == or .equals(. default: || ?? or, or the last argument of getenv. field: an XML element or a
// key and value pair.
type Form = 'assign' | 'dash' | 'said' | 'cell' | 'compare' | 'default' | 'field'
// uncased: the value holds a letter of a script with no letter case, which stands in for a
// capital where a test asks for one (isHumanPassword). original: the value as typed, set when
// the tests read its class copy (judged), for the tests that ask what the copy cannot say.
type Ctx = { kind: Kind; form: Form; operator: boolean; hebrew: boolean; pass?: boolean; uncased?: boolean; original?: string }

const PRINTABLE = /^[\x20-\x7e]+$/
const URL_START = /^[a-z][a-z0-9+.\-]{1,12}:\/\//i
// A PEM armor line belongs to the structural rules.
const PEM_ARMOR = /-----(?:BEGIN|END)/

// A base64 key can start with / and hold another /, which isPathLike reads as a path. 20 or
// more base64 characters with a digit and both cases, and no . - or _, is base64.
const BASE64_RUN = /^[A-Za-z0-9+/]{20,}={0,2}$/
const isBase64ish = (v: string): boolean => BASE64_RUN.test(v) && /\d/.test(v) && /[a-z]/.test(v) && /[A-Z]/.test(v)
const isPath = (v: string): boolean => isPathLike(v) && !isBase64ish(v)

// Code, not a value, when it stands without quotes.
// camelCase or PascalCase letters (apiToken, userPassword): two linear tests.
const LETTERS = /^[A-Za-z]+$/
const CASE_STEP = /[a-z][A-Z]/
const LEAD = /^[(\[{<@$]{1,2}/
// Words joined by _ - . -> or :: with no digit inside a word, or one word marked as code by a
// leading _ $ or # or a trailing _: Read-Host, CF_API_TOKEN2, this.#token, $this->password, _password.
const JOINED_CHARS = /^[A-Za-z0-9_$#.:\->]+$/
const JOINER = /->|::|[_.\-]+/
// A word with digits only at its end. Digits alone only next to words in capitals: MAX_RETRY_2
// is a constant, summer-2024 may be a password.
const JOINED_PART = /^[$#]?[A-Za-z]+\d*$/
const CONSTANT_PART = /^(?:[A-Z]+\d*|\d+)$/

function isJoinedCode(core: string): boolean {
  if (!JOINED_CHARS.test(core)) return false
  const parts = core.split(JOINER).filter((p) => p.length > 0)
  const constant = parts.some((p) => /[A-Z]/.test(p)) && parts.every((p) => CONSTANT_PART.test(p))
  if (!constant && (parts.length === 0 || !parts.every((p) => JOINED_PART.test(p)))) return false
  // One marked word is code when it starts in lowercase (_password, #token): #Abc12xyz may be a password.
  return parts.length >= 2 || (/^[_$#]|_$/.test(core) && /^[_$#]*[a-z]/.test(core))
}

// An identifier path: self._token, $json.result, this->password, match?.x, Foo::bar.
const ID = String.raw`[$#@]*[A-Za-z_][\w$#]*`
const PATH = String.raw`${ID}(?:(?:\.|->|\?\.|::)${ID})*`
// A call: a path right before ( . A chain: an identifier and then members, closed [...] groups
// and closed (...) calls, at least one of them a bracket: creds[0], data[0][1], $_POST[password],
// Optional[str], string[], lines[i].split(":")[1]. A generic type: List< . A reference type: &str.
const CALL_HEAD = new RegExp(String.raw`^${PATH}\(`)
const CHAIN = new RegExp(String.raw`^${ID}(?:(?:\?\.)?\[[^\[\]]*\]|\([^()]*\)|(?:\.|->|\?\.|::)${ID})*$`)
const isChain = (t: string): boolean => (t.includes('[') || t.includes('(')) && CHAIN.test(t)
// An opener and a quote: a list or the arguments of a call, ["is too short"], ("admin".
const STRUCTURE = /^[\[({]["'`]/
// A weak ETag: W/"...".
const ETAG = /^W\/"/
// The credential scope of an AWS or R2 signature (X-Amz-Credential): an access key ID, a date,
// a region and a service. It holds no secret: the signature does.
const SIGV4_SCOPE = /(?:\/|%2F)aws4_request$/i
const GENERIC_HEAD = /^[A-Za-z_][\w.:]*</
const REF_TYPE = /^&[A-Za-z_]\w*$/
// A command line flag in lowercase: --stdin, --pass, -p.
const FLAG = /^--?[a-z][a-z0-9\-]*$/
// Bind parameters and format fields, with or without quotes: :name @name $1 ? {name} %(name)s.
const BIND = /^(?:[:@][a-z][a-z0-9_]*|\$\d+|\?|\{[A-Za-z_]\w*\}|%\([A-Za-z_]\w*\)s)$/

function isCode(v: Value, ahead: Ahead): boolean {
  const t = v.text
  // A run that stops right after ( or [ is a call or a subscript whose argument is quoted.
  if (/[(\[]$/.test(v.raw)) return true
  const core = '([{<@$'.includes(t[0] ?? ' ') ? t.replace(LEAD, '') : t
  if ((LETTERS.test(core) && CASE_STEP.test(core)) || isJoinedCode(core)) return true
  if (isChain(t) || REF_TYPE.test(t) || FLAG.test(t) || STRUCTURE.test(t) || ETAG.test(t)) return true
  const call = CALL_HEAD.exec(t)
  if (call !== null && ahead.onLine(')', v.start + call[0].length)) return true
  const generic = GENERIC_HEAD.exec(t)
  return generic !== null && ahead.onLine('>', v.start + generic[0].length)
}

// Quoted prose: three or more words of letters and sentence punctuation, one of them a word
// of a sentence. "Password is required", "see the vault for it". "correct horse battery
// staple" holds none and stays a value.
const PROSE_CHARS = /^[A-Za-z][A-Za-z .,!?':;\-]*$/
const PROSE_WORDS = new Set('the a an is are your for to of must not please see enter and or in it this was be'.split(' '))

function isProse(t: string): boolean {
  if (!PROSE_CHARS.test(t)) return false
  const words = t.split(/\s+/)
  return words.length >= 3 && words.some((w) => PROSE_WORDS.has(w.replace(/[^A-Za-z]/g, '').toLowerCase()))
}

// A sentence value that is a file or a host name (backup-2024.tar.gz, srv-01.example.com), the
// spike's test, or a word about encoding or a verdict.
const FILE_OR_HOST = /\.[a-z]{2,4}$/i

// A file or a host name. On a class copy only when the dot and the letters after it are ASCII in
// the original: an extension is ASCII, so digits, a full stop and Hebrew letters are no file name.
function isFileOrHost(t: string, original: string | undefined): boolean {
  const m = FILE_OR_HOST.exec(t)
  return m !== null && (original === undefined || isAscii(original.slice(m.index)))
}

// Quoted prose of any script: a class copy of letters, white space and sentence punctuation (no
// digit) that holds a space. "הזן סיסמה", "שדה חובה". A quoted passphrase of words with no digit
// is the cost.
const isCopiedProse = (t: string): boolean => PROSE_CHARS.test(t) && t.includes(' ')
const SAID_WORDS = /^(?:sha1|sha256|sha512|md5|base64|utf-?8|bcrypt|argon2|scrypt|hashed|encoded|encrypted|expired|wrong|correct|invalid|valid)$/i
// The names of a hash, a cipher or an encoding: a run of the space form that starts with one, in
// any letter case, names the scheme, not a password (Argon2id, PBKDF2WithHmacSHA256, Base64URL).
// The four short stems sha, aes, rsa and utf name one only with a digit after them, at most one -
// or _ between (sha256, aes256, rsa2048, utf-16), so a password such as Shalom2024! stays taken.
// The three stems that end in a digit, argon2, blake2 and chacha20, name one only when no digit
// follows (Argon2id, Blake2b512, ChaCha20Poly1305), so a name and a year (Blake2024) stays taken.
export const SCHEME_START = /^(?:(?:sha|aes|rsa|utf)[-_]?\d|(?:argon2|blake2|chacha20)(?!\d)|md5|base64|base32|base58|bcrypt|scrypt|pbkdf2|hmac|ecdsa|ed25519)/i

// A human password that reads as code. Under a password name: words joined by - or _ with a
// digit, a lowercase and a capital letter (Blue-Sky22). In a sentence: joined by - _ or .,
// with a digit (Dana.Cohen12).
const HUMAN_JOINED = /^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+$/
const HUMAN_JOINED_SAID = /^[A-Za-z0-9]+(?:[-_.][A-Za-z0-9]+)+$/

function isHumanPassword(t: string, ctx: Ctx): boolean {
  if (ctx.kind !== 'password') return false
  if (ctx.form === 'said') return HUMAN_JOINED_SAID.test(t) && /\d/.test(t)
  return HUMAN_JOINED.test(t) && /\d/.test(t) && /[a-z]/.test(t) && (ctx.uncased === true || /[A-Z]/.test(t))
}

// After an unquoted lowercase word: only closers, a , ; or . and a comment, up to the end of the
// line. "DB_PASSWORD=postgres" is a value, "Password: provided separately" is prose.
function quietAfter(text: string, p: number): boolean {
  while (p < text.length && ' \t)]}"\'`'.includes(text[p]!)) p++
  if (text[p] === ',' || text[p] === ';' || text[p] === '.') p = skipBlank(text, p + 1)
  const c = text[p]
  return c === undefined || c === '\n' || c === '\r' || c === '#' || text.startsWith('//', p) || text.startsWith('/*', p) || text.startsWith('--', p)
}

// A key name that holds an object key, a path or a date, not a secret: backups/2026/db.sql.gz,
// user:1234:profile, tenant#12345, 2024-01-01T00:00:00Z.
const OBJECT_SEP = /[A-Za-z0-9][\/:#][A-Za-z0-9]/
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?)?$/

const hasDigitAndLetter = (t: string): boolean => /\d/.test(t) && /[A-Za-z]/.test(t)

// The test of the name's own kind.
function ownOk(v: Value, ctx: Ctx, text: string): boolean {
  const t = v.text
  if (ctx.form === 'default') return isStrong(t) && !/\s/.test(t)
  const sentence = ctx.form === 'dash' || ctx.form === 'cell' || (ctx.form === 'said' && !ctx.operator)
  if (ctx.kind === 'password') {
    if (t.length < 4 || (sentence && !hasDigitAndLetter(t))) return false
    // An unquoted lowercase word: under 6 it is prose ("password: none"), and a longer one is a
    // value only at the end of its line.
    return v.kind === 'quoted' || !/^[a-z]+$/.test(t) || (t.length >= 6 && quietAfter(text, v.end))
  }
  if (ctx.kind === 'secret') {
    if (!isStrong(t) || /\s/.test(t) || /^\d+$/.test(t)) return false
    if (ctx.form === 'cell' && !hasDigitAndLetter(t)) return false
    return !(ctx.form === 'said' && ctx.hebrew && !ctx.operator && t.length < 16)
  }
  // A key: or cache_key: that holds a hex ID, a UUID or an object key names an object.
  return t.length >= 16 && /[A-Za-z]/.test(t) && /\d/.test(t) && !isIdShape(t) && !isObjectKey(t)
}

// An object key holds / : or # between words and no =, or is a date. A base64 key may hold a /.
function isObjectKey(t: string): boolean {
  return ISO_DATE.test(t) || (OBJECT_SEP.test(t) && !t.includes('=') && !isBase64ish(t))
}

// What every keyword value passes: printable ASCII, not a placeholder, an expression, a path, a
// URL, PEM armor, a value public by design, a bind parameter, quoted prose, a name or code.
function plainOk(v: Value, ctx: Ctx, ahead: Ahead): boolean {
  const t = v.text
  if (t.length === 0 || !PRINTABLE.test(t) || PEM_ARMOR.test(t)) return false
  if (isPlaceholder(t) || (v.raw !== t && isTemplatePlaceholder(v.raw)) || isPublicByDesign(t)) return false
  if (isExpression(t) || isPath(t) || URL_START.test(t) || BIND.test(t) || SIGV4_SCOPE.test(t)) return false
  if (v.kind === 'quoted' && (isProse(t) || (ctx.original !== undefined && isCopiedProse(t)))) return false
  if (ctx.form === 'said' && (isFileOrHost(t, ctx.original) || SAID_WORDS.test(t))) return false
  // A bare pass name before a path is a test result: "pass: src/engine/scan.test.ts".
  if (ctx.pass === true && t.includes('/')) return false
  if (isHumanPassword(t, ctx)) return true
  if (isNameLike(t)) return false
  // A run longer than a quoted value can be is no line of code: the code tests stop there.
  return v.kind === 'quoted' || t.length > MAX_QUOTED || !isCode(v, ahead)
}

function valueOk(v: Value, ctx: Ctx, text: string, ahead: Ahead): boolean {
  if (ctx.kind === 'password' && !isAscii(v.text)) {
    // The word for a password itself is a filler, as password is in English: "סיסמה", "הסיסמה".
    // An ID or a hash among the ASCII runs of the value is no password either.
    if (isHebrewPasswordWord(v.text) || holdsIdRun(v.text)) return false
    ctx = { ...ctx, uncased: hasUncased(v.text), original: v.text }
    v = judged(v)
  }
  return ownOk(v, ctx, text) && plainOk(v, ctx, ahead)
}

// A value with a character outside ASCII, as the tests see it: its text and raw run replaced by
// their class copies (classes.ts), with the same start, end and next. The copy has the length of
// the original, so a test that reads the text by offset still holds. It never leaves the judging:
// a finding is built from the original value. One copy when the text is the raw run.
function judged(v: Value): Value {
  const text = classCopy(v.text)
  return { ...v, text, raw: v.raw === v.text ? text : classCopy(v.raw) }
}

// ---------- names ----------

// Words before a bare "key" that make it a secret: "API key: X", "Encryption key: X".
const KEY_OWNERS = 'api secret private access auth signing encryption master license shared global'.split(' ')
const SECRET_KEY_WORDS = new Set(KEY_OWNERS)

// The words by which a line calls a secret, the last ones before a place of it: secret access key, API token. In Hebrew
// a word for a token or a key says as little as it does alone in English.
const SAID = new RegExp(String.raw`(?:(?:secret[ \t]+)?(?:${KEY_OWNERS.join('|')})[ \t]*)?(?:key|token)|secret|סוד|טוקן|מפתח|אסימון`, 'gi')
const SAID_REACH = 120
function saidName(text: string, end: number): string {
  const said = text.slice(Math.max(0, end - SAID_REACH), end).match(SAID)?.pop() ?? 'token'
  return said === 'סוד' ? 'secret' : /^[א-ת]/.test(said) ? 'token' : said.replace(/[ \t]+/g, '_')
}

// The full name of an assignment. at and end: where the one word of it begins and ends that stands before the sign. Before
// a bare Key or Token stand its other words (Secret Access Key: X). Two places give a value no name by which it is a secret for sure. In a link one is only
// counted (url-query-secret), and behind checksum/ Helm writes the hash of a secret.
function fullName(text: string, at: number, end: number, name: string): string {
  const before = text[at - 1]
  if (before === '?' || before === '&' || (before === '/' && /checksum\/$/i.test(text.slice(Math.max(0, at - 9), at)))) return 'token'
  return isBlank(before) && /^(?:key|token)$/i.test(name) ? saidName(text, end) : name
}

type Decision = { rule: AssignRule | 'typo-password'; kind: Kind } | null
const PASSWORD: Decision = { rule: 'assign-password', kind: 'password' }
const SECRET: Decision = { rule: 'assign-secret', kind: 'secret' }
const KEY: Decision = { rule: 'assign-key', kind: 'key' }
// A name with a misspelled password word: read as a password name, under a rule of its own.
const TYPO: Decision = { rule: 'typo-password', kind: 'password' }

const DECISION: Record<Kind, Decision> = { password: PASSWORD, secret: SECRET, key: KEY }

// The rule of a name, remembered per text: the one answer of names.ts (secretNameKind), then,
// when the text holds a misspelled word for password, a name that holds it (isTypoPasswordName).
// null for a name that holds no secret.
class Names {
  private readonly cache = new Map<string, Decision>()
  private readonly typo: boolean
  constructor(typo: boolean) {
    this.typo = typo
  }
  decide(name: string): Decision {
    let d = this.cache.get(name)
    if (d === undefined) {
      const kind = secretNameKind(name)
      d = kind !== null ? DECISION[kind] : this.typo && isTypoPasswordName(name) ? TYPO : null
      this.cache.set(name, d)
    }
    return d
  }
}

// The name as typed, without what an escape glued to its front: \nPASS, %0Akey, an ANSI colour
// sequence, and without underscores of markup around it (__Password:__).
function cleanName(text: string, at: number, name: string): string {
  const before = text[at - 1]
  if (before === '\\' && /^[nrt]/.test(name)) name = name.slice(1)
  else if (before === '%' && /^[0-9A-Fa-f]{2}/.test(name)) name = name.slice(2)
  else if ((before === '[' || before === ';') && /^\d{0,3}m/.test(name) && afterAnsi(text, at)) name = name.replace(/^\d{0,3}m/, '')
  return name.startsWith('_') || name.endsWith('_') ? name.replace(/^_+|_+$/g, '') : name
}

// ESC [ and digits or semicolons right before at.
function afterAnsi(text: string, at: number): boolean {
  let k = at - 1
  const stop = Math.max(0, at - 20)
  while (k > stop && /[\d;]/.test(text[k]!)) k--
  return text[k] === '[' && text[k - 1] === '\u001b'
}

// ---------- assignments ----------

// A name, an optional closing quote, bracket or markup, then : = => := or ?= (group 2), or a
// dash with white space on both sides (group 3). White space alone is no operator, and == or ::
// is not one either. A name right after < is not one: Shield's own <SECRET:slug#n>.
const ASSIGN = new RegExp(
  String.raw`(?<![A-Za-z0-9_.\-<])([A-Za-z0-9_.\-]{1,60})(?![A-Za-z0-9_.\-])(?:\\?["'` +
    '`' +
    String.raw`]|\*\*|\*|<\/(?:b|strong|code)>)?\]?` +
    String.raw`(?:[ \t]*(=>|:=|\?=|:(?!:)|=(?!=))[ \t]*(?:${CLOSE_MARK_SRC}(?=[ \t]))?[ \t]*|[ \t]+(->|-)[ \t]+)`,
  'g',
)

// A YAML tag before the value. !!str gives the value after it, any other tag (!vault |, !Ref)
// hides the value.
const YAML_TAG = /!!?[A-Za-z]+(?=[ \t\r\n]|$)/y

function afterYamlTag(text: string, p: number): number {
  if (text[p] !== '!') return p
  YAML_TAG.lastIndex = p
  const m = YAML_TAG.exec(text)
  if (m === null) return p
  return m[0] === '!!str' ? skipBlank(text, p + m[0].length) : -1
}

// A value read, or null for structure, inner-name and none: the caller goes on from r.next.
const valueOf = (r: ValueRead): Value | null => (r.kind === 'quoted' || r.kind === 'run' ? r : null)
// The options of a read with no outer name: structure and inner-name are not tried.
// One function for every read with no outer name, not one built per read.
const noSecretName = (): boolean => false
const noOuter = (url: boolean, limit?: number, amp = false, wide = false): ReadOptions => ({ url, outerAt: -1, isSecretName: noSecretName, limit, amp, wide })

// Version 7's search is the frame and the wide read is an addition. A read with wide gives wide;
// narrow is version 7's read of the same place (the read without wide) when it differs, or null.
// The caller judges wide first. When wide is refused it judges narrow as version 7 does, and in
// both cases it goes on from narrow's next, so every name and lead version 7 reads is read too.
type Pair = { wide: ValueRead; narrow: ValueRead | null }

// The two reads of p under o. With no wide, or at a place before mark.far (unless always), only
// version 7's read. A wide read that took no character outside ASCII is version 7's read too.
function readPair(text: string, p: number, o: ReadOptions, mark: Mark | null, always = false): Pair {
  if (o.wide !== true || (!always && mark !== null && p < mark.far)) return { wide: readValueAt(text, p, o.wide === true ? { ...o, wide: false } : o), narrow: null }
  const wide = readValueAt(text, p, o)
  let outside = false
  for (let i = p; i < wide.next; i++) {
    if (text.charCodeAt(i) >= 0x80) {
      outside = true
      break
    }
  }
  if (!outside) return { wide, narrow: null }
  const narrow = readValueAt(text, p, { ...o, wide: false })
  if (sameRead(wide, narrow)) return { wide, narrow: null }
  if (mark !== null && wide.next > mark.far) mark.far = wide.next
  return { wide, narrow }
}

function sameRead(a: ValueRead, b: ValueRead): boolean {
  if (a.kind !== b.kind || a.next !== b.next) return false
  return a.kind === 'quoted' || a.kind === 'run' ? a.start === (b as Value).start && a.end === (b as Value).end : true
}

// A name that starts its line: nothing before it on the line but white space, optionally one of
// export, set, declare, local, readonly and white space, or $env:. Such a line is a config or
// environment line and holds one value, so a & in it never ends the value. The look back is
// bounded: a longer lead is no line start.
const LINE_LEAD = /^[ \t]*(?:(?:export|set|declare|local|readonly)[ \t]+|\$env:)?$/
const LINE_LEAD_MAX = 24
function startsLine(text: string, at: number): boolean {
  let k = at
  while (k > 0 && at - k <= LINE_LEAD_MAX && text[k - 1] !== '\n' && text[k - 1] !== '\r') k--
  if (k > 0 && text[k - 1] !== '\n' && text[k - 1] !== '\r') return false
  return LINE_LEAD.test(text.slice(k, at))
}

function assignFindings(text: string, out: Found[], ahead: Ahead, steps: Steps, names: Names): void {
  const isSecretName = (n: string): boolean => names.decide(n) !== null
  const mark: Mark = { far: -1 }
  ASSIGN.lastIndex = 0
  for (let m = ASSIGN.exec(text); m !== null; m = ASSIGN.exec(text)) {
    steps.step()
    const at = m.index
    const name = cleanName(text, at, m[1]!)
    let d = name === '' ? null : names.decide(name)
    // A bare "key" after a word and a space reads that word: "Public key: X" is public,
    // "API key: X" is a secret with no ID test.
    if (d !== null && name.length === 3 && isBlank(text[at - 1]) && name.toLowerCase() === 'key') {
      const w = wordBefore(text, at)
      if (isPublicKeyWord(w)) d = null
      else if (SECRET_KEY_WORDS.has(w)) d = SECRET
    }
    if (d === null) continue
    const op = m[2], dash = m[3] !== undefined
    if (dash && d.kind !== 'password') continue
    // PASS: in capitals before white space is a test verdict: "--- PASS: TestScan (0.00s)".
    if (name === 'PASS' && op === ':' && isBlank(text[text.indexOf(':', at + m[1]!.length) + 1])) continue
    const p = afterYamlTag(text, ASSIGN.lastIndex)
    if (p < 0) continue
    const url = text[at - 1] === '?' || text[at - 1] === '&'
    // A form body: the outer name does not start its line (secret=X&response=Y).
    const amp = !url && !startsLine(text, at)
    // A password value is read on through letters, marks, numbers and symbols of any script.
    const wide = d.kind === 'password'
    // pass feeds the test-result check of a bare pass, which user/pass: admin/X is not.
    const ctx: Ctx = { kind: d.kind, form: dash ? 'dash' : 'assign', operator: true, hebrew: false, pass: name.length === 4 && text[at - 1] !== '/' && name.toLowerCase() === 'pass' }
    const end = at + m[1]!.length, calledAs = (): string => fullName(text, at, end, name)
    const pair = readPair(text, p, { url, outerAt: at, isSecretName, amp, wide }, mark)
    let read = pair.wide
    if (pair.narrow !== null) {
      // The wide value first. Found or refused, the search goes on as version 7's does.
      const wv = valueOf(read)
      if (wv !== null && valueOk(wv, ctx, text, ahead)) {
        out.push(finding(d.rule, wv, calledAs))
        ASSIGN.lastIndex = pair.narrow.next
        continue
      }
      read = pair.narrow
    }
    const v = valueOf(read)
    // Not this name's value (a structure or an inner name: the main loop matches the names
    // inside), or a run longer than RUN_MAX.
    if (v === null) {
      ASSIGN.lastIndex = read.next
      continue
    }
    if (valueOk(v, ctx, text, ahead)) {
      out.push(finding(d.rule, v, calledAs))
      ASSIGN.lastIndex = v.next
      continue
    }
    if (v.kind === 'quoted') continue
    // A rejected value and then =: a declaration with a type, "password: str = X". The value
    // after the = belongs to the same name.
    const q = skipBlank(text, v.next)
    if (text[q] === '=' && text[q + 1] !== '=') {
      const r = skipBlank(text, q + 1)
      const second = readPair(text, r, noOuter(url, undefined, amp, wide), mark)
      let wr = second.wide
      if (second.narrow !== null) {
        const ww = valueOf(wr)
        if (ww !== null && valueOk(ww, ctx, text, ahead)) {
          out.push(finding(d.rule, ww, calledAs))
          ASSIGN.lastIndex = Math.max(second.narrow.next, r)
          continue
        }
        wr = second.narrow
      }
      const w = valueOf(wr)
      const ok = w !== null && valueOk(w, ctx, text, ahead)
      if (ok) out.push(finding(d.rule, w, calledAs))
      ASSIGN.lastIndex = w !== null && w.kind === 'quoted' && !ok ? r : Math.max(wr.next, r)
      continue
    }
    ASSIGN.lastIndex = v.next
  }
  ASSIGN.lastIndex = 0
}

// ---------- comparisons and defaults ----------

// == === != !== or .equals( (a comparison), or || ?? or "or" (a default), each before a quoted
// value. The search starts at the operator, and the name is read back from it: it may sit in a
// call's quotes, os.environ.get("DB_PASSWORD") or "X".
const COMPARE_OP = /===?|!==?|\|\||\?\?|(?<=[ \t])or(?=[ \t])|\.equals\(/g
// getenv("DB_PASSWORD", "X"): a quoted name, then a quoted last argument.
const GETENV = /\(["']([A-Za-z_][A-Za-z0-9_.\-]{0,60})["'][ \t]*,[ \t]*(?=["'])/g
const NAME_CHAR = /[A-Za-z0-9_.\-]/
const MAX_NAME = 60

// The name that ends at e, or '' when there is none or it is longer than a name can be.
function nameBefore(text: string, e: number): string {
  let s = e
  while (s > 0 && e - s <= MAX_NAME && NAME_CHAR.test(text[s - 1]!)) s--
  if (s === e || e - s > MAX_NAME || !/[A-Za-z_]/.test(text[s]!)) return ''
  return text.slice(s, e)
}

function compareFindings(text: string, out: Found[], ahead: Ahead, steps: Steps, names: Names): void {
  COMPARE_OP.lastIndex = 0
  for (let m = COMPARE_OP.exec(text); m !== null; m = COMPARE_OP.exec(text)) {
    steps.step()
    const op = m[0], equals = op === '.equals('
    const at = equals ? COMPARE_OP.lastIndex : skipBlank(text, COMPARE_OP.lastIndex)
    if (!'"\'`'.includes(text[at] ?? 'x')) continue
    let e = m.index
    if (!equals) while (e > 0 && isBlank(text[e - 1])) e--
    if (text[e - 1] === ')') e -= '"\'`'.includes(text[e - 2] ?? 'x') ? 2 : 1
    const name = nameBefore(text, e)
    const d = name === '' ? null : names.decide(name)
    if (d === null || d.kind === 'key') continue
    const form: Form = op === '||' || op === '??' || op === 'or' ? 'default' : 'compare'
    const v = valueOf(readValueAt(text, at, noOuter(false, quotedLimit(text, at))))
    if (v !== null && v.kind === 'quoted' && valueOk(v, { kind: d.kind, form, operator: true, hebrew: false }, text, ahead)) out.push(finding(d.rule, v, () => name))
  }
  COMPARE_OP.lastIndex = 0
  GETENV.lastIndex = 0
  for (let m = GETENV.exec(text); m !== null; m = GETENV.exec(text)) {
    steps.step()
    const name = m[1]!, d = names.decide(name)
    if (d === null || d.kind === 'key') continue
    const r = readValueAt(text, GETENV.lastIndex, noOuter(false, quotedLimit(text, GETENV.lastIndex)))
    const v = valueOf(r)
    const last = text[skipBlank(text, r.next)] === ')'
    if (v !== null && v.kind === 'quoted' && last && valueOk(v, { kind: d.kind, form: 'default', operator: true, hebrew: false }, text, ahead)) out.push(finding(d.rule, v, () => name))
  }
  GETENV.lastIndex = 0
}

// ---------- name and value in two fields of one line ----------

// <password>X</password>, in any letter case.
const ELEMENT = /<([A-Za-z][A-Za-z0-9_.\-]{0,60})>([^<\n]{1,400})<\/\1>/gi

function elementFindings(text: string, out: Found[], ahead: Ahead, steps: Steps, names: Names): void {
  ELEMENT.lastIndex = 0
  for (let m = ELEMENT.exec(text); m !== null; m = ELEMENT.exec(text)) {
    steps.step()
    const name = m[1]!, d = names.decide(name)
    if (d === null) continue
    const from = m.index + name.length + 2
    const v = shaped(from, m[2]!, m[2]!, true, from + m[2]!.length)
    if (valueOk(v, { kind: d.kind, form: 'field', operator: true, hebrew: false }, text, ahead)) out.push(finding(d.rule, v, () => name))
  }
  ELEMENT.lastIndex = 0
}

// key, name or id with a quoted secret name, or a Terraform variable, then within 200
// characters on the line value, text or default with its quoted value:
// <add key="Password" value="X" />, [{"name":"DB_PASSWORD","value":"X"}], variable "db_password" { default = "X" }.
const PAIR = /(?<![A-Za-z0-9_\-])(?:(?:key|name|id)["']?[ \t]*[:=][ \t]*|variable[ \t]+)(["'])([A-Za-z0-9_.\-]{1,60})\1/gi
const PAIR_VALUE = /(?<![A-Za-z0-9_\-])(?:value|text|default)["']?[ \t]*[:=][ \t]*(?=["'])/i
const PAIR_REACH = 200
const PAIR_WORDS = /value|text|default/i
// Behind one of these the value may belong to the next name: {"name":"API_KEY"},{"name":"COMMIT","value":"X"}.
const PAIR_END = /[}>]/

function pairFindings(text: string, out: Found[], ahead: Ahead, steps: Steps, names: Names): void {
  PAIR.lastIndex = 0
  for (let m = PAIR.exec(text); m !== null; m = PAIR.exec(text)) {
    steps.step()
    const name = m[2]!, d = names.decide(name)
    if (d === null) continue
    const from = PAIR.lastIndex
    let window = text.slice(from, from + PAIR_REACH)
    const br = window.search(/[\r\n]/)
    if (br >= 0) window = window.slice(0, br)
    const f = PAIR_VALUE.exec(window)
    if (f === null) continue
    const vp = from + f.index + f[0].length, calledAs = (): string => (PAIR_END.test(text.slice(from, vp)) ? 'token' : name)
    const v = valueOf(readValueAt(text, vp, noOuter(false, quotedLimit(text, vp))))
    if (v !== null && v.kind === 'quoted' && valueOk(v, { kind: d.kind, form: 'field', operator: true, hebrew: false }, text, ahead)) out.push(finding(d.rule, v, calledAs))
  }
  PAIR.lastIndex = 0
}

// ---------- table rows ----------

// A row of a Markdown table. A cell that holds only a password or secret name makes the next
// cell its value: | Password | X |. A header row above data rows is out of scope.
const TABLE_ROW = /^[ \t]*\|[^\n]*/gm
const CELL_NAME = /^[A-Za-z][A-Za-z0-9 _.\-]{0,40}$/
// What stands between two rows of one table: the end of the line, and the lines that a terminal draws (+-----+-----+).
// Beside the name of a secret stands its ID, its hash or its owner as well, so the head of the column has to say that
// it is the value.
const ROW_GAP = /^\n(?:[ \t]*\+[-=+ \t]*\r?\n)*$/
const VALUE_HEAD = /^values?$/i

function unmark(s: string): string {
  const v = shaped(0, s, s, true, s.length)
  return v.text
}

// The value of a cell read by r, when it fills the rest of its cell, judged and recorded. Whether
// it was found.
function cellValue(text: string, r: ValueRead, cellEnd: number, ctx: Ctx, ahead: Ahead, out: Found[], rule: AssignRule | 'typo-password', calledAs: () => string): boolean {
  const v = valueOf(r)
  if (v === null || text.slice(v.next, cellEnd).trim() !== '' || !valueOk(v, ctx, text, ahead)) return false
  out.push(finding(rule, v, calledAs))
  return true
}

function tableFindings(text: string, out: Found[], ahead: Ahead, steps: Steps, names: Names): void {
  const mark: Mark = { far: -1 }
  // the first row of the table, and where the last one ended
  let head = '', last = -1
  TABLE_ROW.lastIndex = 0
  for (let m = TABLE_ROW.exec(text); m !== null; m = TABLE_ROW.exec(text)) {
    steps.step()
    const row = m[0], base = m.index
    if (last < 0 || !ROW_GAP.test(text.slice(last, base))) head = row
    last = base + row.length
    const pipes: number[] = []
    for (let i = row.indexOf('|'); i >= 0; i = row.indexOf('|', i + 1)) {
      steps.step()
      pipes.push(i)
    }
    for (let k = 0; k + 1 < pipes.length; k++) {
      steps.step()
      const name = unmark(row.slice(pipes[k]! + 1, pipes[k + 1]!))
      if (!CELL_NAME.test(name)) continue
      const d = names.decide(name.replace(/ +/g, '_'))
      if (d === null || d.kind === 'key') continue
      const cellEnd = base + (pipes[k + 2] ?? row.length)
      const ctx: Ctx = { kind: d.kind, form: 'cell', operator: false, hebrew: false }
      const over = head, calledAs = (): string => (VALUE_HEAD.test(unmark(over.split('|')[k + 2] ?? '')) ? name.replace(/ +/g, '_') : 'token')
      const pair = readPair(text, skipBlank(text, base + pipes[k + 1]! + 1), noOuter(false, cellEnd, false, d.kind === 'password'), mark)
      if (pair.narrow !== null && cellValue(text, pair.wide, cellEnd, ctx, ahead, out, d.rule, calledAs)) continue
      cellValue(text, pair.narrow ?? pair.wide, cellEnd, ctx, ahead, out, d.rule, calledAs)
    }
  }
  TABLE_ROW.lastIndex = 0
}

// ---------- sentences ----------

// A password is read wide, and version 7's read of the same place counts when the wide value is
// refused (readPair). lead.mark is the mark of the lead's search loop, lead.always reads wide also
// inside its run (the walk's word put aside). next is version 7's.
function judgeSaid(text: string, lead: Lead, out: Found[], ahead: Ahead, older: Claimed): Verdict {
  const kind: Kind = lead.rule === 'say-secret' ? 'secret' : 'password'
  const pair = readPair(text, lead.at, noOuter(false, undefined, false, kind === 'password'), lead.mark ?? null, lead.always === true)
  let r = pair.wide
  if (pair.narrow !== null) {
    const wv = valueOf(r)
    if (wv !== null && saidOk(text, lead, kind, wv, out, ahead, older)) return { found: true, next: pair.narrow.next, quoted: wv.kind === 'quoted', start: wv.start }
    r = pair.narrow
  }
  const v = valueOf(r)
  const found = v !== null && saidOk(text, lead, kind, v, out, ahead, older)
  return { found, next: r.next, quoted: v !== null && v.kind === 'quoted', start: found ? v.start : -1 }
}

// The value of a sentence judged, and recorded when found. The rules of version 5 come last: a
// value an older rule found keeps the older rule's id.
function saidOk(text: string, lead: Lead, kind: Kind, v: Value, out: Found[], ahead: Ahead, older: Claimed): boolean {
  const found = lead.bare === true ? bareOk(v, ahead) : valueOk(v, { kind, form: 'said', operator: lead.operator, hebrew: lead.hebrew }, text, ahead)
  const newer = lead.rule === 'bare-password' || lead.rule === 'typo-password'
  if (found && !(newer && older.overlaps(v.start, v.end))) out.push(finding(lead.rule, v, () => (kind === 'password' ? kind : saidName(text, v.start))))
  return found
}

// The space form's own tests. With no quotes or operator around it, a word after "password" is
// most often prose ("password PBKDF2-SHA256 hashed", "password 2FA-enabled accounts"), so an
// unquoted run is taken only when it reads as a password by itself:
// - it holds only ASCII letters, digits and the signs ! @ # $ % ^ & * + ~ ? (a hyphen, _ . : /
//   a backslash, = < > a comma, a bracket, a brace, a quote or a backtick refuses it: the run is
//   a compound word, a version, a setting or structure the reader walked into),
// - it is 8 or more characters with a letter and a digit,
// - it holds one of the signs ! @ # $ % ^ & * ~ (a + may stand in it but is no such sign, as in
//   12+chars), or a lowercase and a capital letter, or it is 10 or more characters with 3 or more
//   digits and a lowercase letter (a ticket number in capitals and digits is none).
// A value with a character outside ASCII is judged by its class copy (classes.ts), which may
// also hold / ' , and . (a password typed on the Hebrew layout), and is never the Hebrew word for
// a password itself, nor an ID with letters of another script glued after it.
// A trailing . : ; or , is never in the value: the reader trims . and : and ends the run before
// a , or ; that white space follows, so "the new password X." gives X.
// A quoted value: one run with no white space, 8 or more characters, a letter, a digit or a sign
// before the last character (so "Welcome!" is a word).
// Both: not an ID or a hash (password <32 hex> names a hash), not a run that starts with the name
// of a hash, a cipher or an encoding (SCHEME_START), and the tests every keyword value passes,
// read as a password named in a sentence, so a file or a host name and an encoding word stay out.
// A product name with a digit and both letter cases (Office365, Windows11) is still taken: the
// accepted cost of the mixed case clause.
const BARE_RUN = /^[A-Za-z0-9!@#$%^&*+~?]+$/
const BARE_RUN_COPY = /^[A-Za-z0-9!@#$%^&*+~?\/',.]+$/
const BARE_RUN_SIGN = /[!@#$%^&*~]/
const BARE_SIGN = /[\d!@#$%^&*+=~]/
const BARE_CTX: Ctx = { kind: 'password', form: 'said', operator: false, hebrew: false }

function bareOk(v: Value, ahead: Ahead): boolean {
  let ctx = BARE_CTX
  if (!isAscii(v.text)) {
    // The word for a password itself, and an ID or a hash with letters of another script glued
    // to it (password <32 hex><Hebrew word>!): version 7 reads the ID alone and refuses it.
    if (isHebrewPasswordWord(v.text) || holdsIdRun(v.text)) return false
    ctx = { ...BARE_CTX, uncased: hasUncased(v.text), original: v.text }
    v = judged(v)
  }
  const t = v.text
  if (t.length < 8 || !/[A-Za-z]/.test(t) || isIdShape(t) || SCHEME_START.test(t)) return false
  if (v.kind === 'run' ? !bareRunOk(t, ctx.original !== undefined) : /\s/.test(t) || !BARE_SIGN.test(t.slice(0, -1))) return false
  return plainOk(v, ctx, ahead)
}

// Whether one of the ASCII runs of t is an ID shape (isIdShape): t split at every character that
// is not an ASCII letter, digit or hyphen, hyphens trimmed off both ends of each piece. Only a
// piece of 16 units or more is asked: the IDs meant are 16, 32, 40, 64 and 96 hex, a UUID and a
// Ray ID, and a short hash of 7 to 12 hex is also what 7 digits in a row of a password look like.
// A value shorter than 17 units is not split.
const ID_PIECE_MIN = 16
const ID_RUN_MIN = 17
const ID_RUN = /[A-Za-z0-9-]+/g
function holdsIdRun(t: string): boolean {
  if (t.length < ID_RUN_MIN) return false
  ID_RUN.lastIndex = 0
  for (let m = ID_RUN.exec(t); m !== null; m = ID_RUN.exec(t)) {
    // The hyphens off both ends, by two index loops: each character is read once.
    const run = m[0]
    let s = 0, e = run.length
    while (s < e && run.charCodeAt(s) === 0x2d) s++
    while (e > s && run.charCodeAt(e - 1) === 0x2d) e--
    if (e - s >= ID_PIECE_MIN && isIdShape(run.slice(s, e))) {
      ID_RUN.lastIndex = 0
      return true
    }
  }
  return false
}

// copied: t is a class copy. A password typed on another keyboard layout holds / ' , or . where
// a letter key gives one, so a copy may hold those four too.
function bareRunOk(t: string, copied: boolean): boolean {
  if (!(copied ? BARE_RUN_COPY : BARE_RUN).test(t) || !/\d/.test(t)) return false
  if (BARE_RUN_SIGN.test(t) || (/[a-z]/.test(t) && /[A-Z]/.test(t))) return true
  return t.length >= 10 && t.replace(/\D/g, '').length >= 3 && /[a-z]/.test(t)
}

// The spans of the findings made before the first lead of the space form or of a misspelled
// word: every older rule's finding. Read once, at the first question, then sorted by start, with
// the furthest end up to each place, so each question is a binary search. A finding of the
// space form or of a misspelled word is not added: an overlap between the two new rules is left
// to the overlap resolver of scan.ts.
class Claimed {
  private readonly out: readonly Found[]
  private starts: number[] | null = null
  private reach: number[] = []
  constructor(out: readonly Found[]) {
    this.out = out
  }
  overlaps(start: number, end: number): boolean {
    if (this.starts === null) {
      const spans = this.out.map((f) => [f.start, f.end] as const).sort((a, b) => a[0] - b[0])
      this.starts = spans.map((s) => s[0])
      let far = -1
      this.reach = spans.map((s) => (far = Math.max(far, s[1])))
    }
    // The last span that starts before end, and the furthest end of it and every span before it.
    let lo = 0, hi = this.starts.length
    while (lo < hi) {
      const mid = (lo + hi) >> 1
      if (this.starts[mid]! < end) lo = mid + 1
      else hi = mid
    }
    return lo > 0 && this.reach[lo - 1]! > start
  }
}
