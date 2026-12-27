// Slot rules of HTTP: the value of an Authorization header or of a secret-named header in
// every form it is written in (a header line, a hashtable, a call with a name and a value, a
// HAR entry, a transform rule, a rule expression, a server directive, a table), the token
// after Bearer, the password of a URL, a session cookie and a secret-named URL parameter.

import { isPublicByDesign } from './exclusions'
import { Steps, type Limited } from './limits'
import { HEADER_LAST, isSessionCookieName, QUERY_ONLY, secretNameKind } from './names'
import { ANSI, cls, CurlCommands, HVAL, LEAD, MAX, plain, plainCredential, Q, QUOTES, slot, TRAIL } from './rules-slot-base'
import type { Candidate, PatternRule } from './types'
import { isCountName, isIdName, isPathLike, isPlaceholder, isPublicKeyName, isStrong } from './values'

// ---------- headers ----------

// What stands between a header name and its value. Order matters: the longer forms first.
const BETWEEN = '(?:' + [
  // HAR: {"name": "X-Auth-Key", "value": "X"}
  String.raw`"[ \t]*,[ \t]*"value"[ \t]*:[ \t]*"`,
  // a transform rule: {"X-Origin-Auth":{"operation":"set","value":"X"}}
  String.raw`"[ \t]*:[ \t]*\{[ \t]*"operation"[ \t]*:[ \t]*"set"[ \t]*,[ \t]*"value"[ \t]*:[ \t]*"`,
  // a rule expression or a Worker: headers["NAME"][0] ne "X", headers.get("NAME") !== "X", also with the
  // backslashes that Markdown writes before the brackets and the star, twice each in JSON
  String.raw`\\?["']\\{0,2}[\])][ \t]*(?:\\{0,2}\[\\{0,2}[0*]\\{0,2}\][ \t]*)?(?:(?:eq|ne)[ \t]+|[=!]==?[ \t]*)\\?["']`,
  // a call with a name and a value: $headers.Add("NAME", "X"), setRequestHeader("NAME", "X")
  String.raw`["'][ \t]*,[ \t]*["']`,
  // a header line, a hashtable, a dict: NAME: X, "NAME": "X", "NAME" = "X". = needs a quote or
  // a blank before it, so a cookie pair NAME=X is left to the cookie rule.
  ANSI + String.raw`(?:\\?["'])?[ \t]*:[ \t]*` + Q,
  String.raw`(?:\\?["']|[ \t])[ \t]*=[ \t]*` + Q,
  // a tab, or a table cell border
  String.raw`[ \t]*[\t|][ \t]*`,
].join('|') + ')'

// An optional scheme: any one token followed by blanks, when a second token follows. The
// credential is the second token. token= or key= right after a scheme is skipped.
const SCHEME = String.raw`(?:(?<scheme>[A-Za-z][A-Za-z0-9_\-]{1,30})[ \t]+(?:(?:token|key)=\\?["']?)?)?`

// A name before the header names, not a URL parameter: a name right after ? or & belongs to url-query-secret.
const HB = LEAD + '(?<![?&])'

// key=value after a scheme is a parameter (AWS4 Credential=, Digest username=), not a credential.
// Only when a character other than = follows the run of =: a value that ends in = or == is
// padded base64.
const PARAM = /^[A-Za-z][\w\-]{0,30}=[^=]/
// Base64 with its padding: whole groups of four, ending in = or ==.
const PADDED_B64 = /^[A-Za-z0-9+/]+={1,2}$/
const B64_CHARS = /^[A-Za-z0-9+/]+={0,2}$/

// After Basic, a value of base64 characters needs a digit, or a capital and a lowercase letter,
// or its padding. The capital stands after the first character, so a capitalized word stays a
// word: "Basic authentication", "Basic Authentication" and "Basic realm" give nothing.
function basicOk(v: string): boolean {
  if (/\d/.test(v)) return true
  if (!B64_CHARS.test(v)) return false
  return (/.[A-Z]/.test(v) && /[a-z]/.test(v)) || (v.length % 4 === 0 && PADDED_B64.test(v))
}

// A header value: 20 or more characters (8 after Basic) with a letter and a digit, no template
// mark. After Basic, base64 needs no digit (basicOk): base64 of user:password often has none.
// credential: an Authorization slot, where a long value is not tested as a variable name.
function judgeHeader(v: string, m: RegExpMatchArray, credential: boolean): boolean {
  const basic = /^basic$/i.test(m.groups?.scheme ?? '')
  const digitOk = basic ? basicOk(v) : /\d/.test(v)
  const min = basic ? 8 : 20
  return (credential ? plainCredential(v, min) : plain(v, min)) && /[A-Za-z]/.test(v) && digitOk && !/[<>{}$%]/.test(v) && !PARAM.test(v)
}
const headerValue = (v: string, m: RegExpMatchArray): boolean => judgeHeader(v, m, false)
const authValue = (v: string, m: RegExpMatchArray): boolean => judgeHeader(v, m, true)

// Secret header names: hyphenated words whose last word marks a secret (HEADER_LAST of names.ts:
// X-Auth-Key, CF-Access-Client-Secret, cf-aig-authorization, Ocp-Apim-Subscription-Key,
// PRIVATE-TOKEN), two vendor names, and the single words Authentication and apikey.
const HEADER_NAME = String.raw`(?<name>(?:[A-Za-z][A-Za-z0-9]{0,30}-){1,8}${HEADER_LAST.source}|x-chkp-sid|x-jfrog-art-api|authentication|apikey)(?![A-Za-z0-9_\-])`
// A key whose word before it names something that is not a secret: X-Idempotency-Key, X-Cache-Key.
const NOT_SECRET_KEY = /^(?:idempotency|cache|sort|partition|public|rotation|websocket)$/

function secretHeaderName(name: string): boolean {
  if (/^(?:proxy-)?authorization$/i.test(name)) return false // auth-header owns these
  const words = name.toLowerCase().split(/[-_]/)
  return !(words[words.length - 1] === 'key' && NOT_SECRET_KEY.test(words[words.length - 2] ?? ''))
}

// nginx proxy_set_header, Apache RequestHeader set, HAProxy set-header: the directive, the name, blanks, the value.
const DIRECTIVE = String.raw`(?<![A-Za-z0-9_\-])(?:proxy_set_header|RequestHeader[ \t]+(?:set|append|add|merge)|(?:set|add)-header)[ \t]+`
const DIRECTIVE_KEYS = ['proxy_set_header', 'requestheader', 'set-header', 'add-header']

const AUTH = { id: 'auth-header', type: 'Authorization header value', reason: 'the value of an Authorization header' }
const SECRET = { id: 'header-secret', type: 'Secret header value', reason: 'the value of a header whose name marks a secret, such as X-Auth-Key' }
const SECRET_KEYS = ['key', 'token', 'secret', 'auth', 'pass', 'credential', 'bearer', 'psk', 'sas', 'sid', 'api']
const secretAccept = (v: string, m: RegExpMatchArray): boolean => secretHeaderName(m.groups?.name ?? '') && headerValue(v, m)

export const HTTP_RULES: PatternRule[] = [
  slot({ ...AUTH, keywords: ['authorization'], re: HB + '(?:proxy-)?authorization' + BETWEEN + SCHEME + '(' + HVAL + ')', accept: authValue }),
  // Authorization=X with nothing before the =: a compact PowerShell hashtable, a keyword argument,
  // an env line. The cookie rule keeps a cookie pair: its name is never Authorization alone.
  slot({ ...AUTH, keywords: ['authorization'], re: HB + 'authorization=' + Q + SCHEME + '(' + HVAL + ')', accept: authValue }),
  slot({ ...AUTH, keywords: DIRECTIVE_KEYS, re: DIRECTIVE + '(?:proxy-)?authorization[ \\t]+' + Q + SCHEME + '(' + HVAL + ')', accept: authValue }),
  slot({ ...SECRET, keywords: SECRET_KEYS, re: HB + HEADER_NAME + BETWEEN + SCHEME + '(' + HVAL + ')', accept: secretAccept }),
  slot({ ...SECRET, keywords: DIRECTIVE_KEYS, re: DIRECTIVE + HEADER_NAME + '[ \\t]+' + Q + SCHEME + '(' + HVAL + ')', accept: secretAccept }),
  slot({
    id: 'bearer-bare', type: 'Bearer token', reason: 'the token after the word Bearer', keywords: ['bearer'],
    re: LEAD + String.raw`bearer[ \t]+(` + HVAL + ')', accept: headerValue,
  }),
]

// ---------- URL userinfo ----------

// Not a password: the user name again, a stand-in word, or a template.
const PW_FILLER = /^(?:pass|password|passwd|pwd|secret|xxx|changeme|example|x-oauth-basic)$/i
const PW_TEMPLATE = /^(?:\{[^{}]{0,60}\}|%s|#\{[^{}]{0,60}\}|%\([A-Za-z_]\w{0,60}\)s|<[^<>]{0,60}>|\$[A-Z_][A-Z0-9_]{0,60})$/
// A port then a query or parameters (host:443?u=a@b, srv:1433;user=sa): not a password.
const PORT_QUERY = /^\d{1,5}[?#;]/

const URL_LEAD = LEAD + String.raw`[a-z][a-z0-9+.\-]{1,20}://`
// The user may hold @ and \ (smtp://user@example.com:X@host, http://corp\ronen:X@proxy), not ? # or /.
const URL_USER = cls(QUOTES + ':/?#<>') + '{0,80}'
const URL = { id: 'url-userinfo', type: 'Password in a URL', reason: 'the password part of a URL', keywords: ['://'] }
// A character of the password, also a sign with the backslash that Markdown writes before it, two in JSON. Without
// these backslashes the value is judged.
const URL_PW = '(?:' + cls(QUOTES + '/<>\\') + String.raw`|\\{1,2}[^A-Za-z0-9\s"'\x60/<>\\])`
const bare = (v: string): string => v.replaceAll('\\', '')

export const URL_RULES: PatternRule[] = [
  slot({
    ...URL,
    // The password runs to the last @ before the host: a pasted connection string often holds an unencoded @.
    re: URL_LEAD + '(?<user>' + URL_USER + '):(' + URL_PW + String.raw`{1,200})\\{0,2}@(?=[A-Za-z0-9\[])`,
    accept: (raw, m) => {
      const v = bare(raw)
      return plain(v, 1) && v.toLowerCase() !== (m.groups?.user ?? '').toLowerCase() && !PW_FILLER.test(v) && !PW_TEMPLATE.test(v) && !PORT_QUERY.test(v)
    },
  }),
  // A key in the user place: https://KEY@host, https://KEY:@host, https://KEY:x-oauth-basic@host
  slot({
    ...URL,
    re: URL_LEAD + '(' + cls(QUOTES + ':/?#@<>\\') + String.raw`{20,200})(?::(?:x-oauth-basic)?)?\\{0,2}@(?=[A-Za-z0-9\[])`,
    accept: (v) => plain(v, 20) && /[A-Za-z]/.test(v) && /\d/.test(v) && isStrong(v),
  }),
]

// ---------- cookies and URL parameters ----------

// A cookie line: Cookie:, Set-Cookie:, curl --cookie, and curl -b when the value holds =. A
// quote right after = opens a quoted cookie value, any other quote ends the line's value.
const COOKIE_LINE = new RegExp(
  LEAD + String.raw`(?:(?:set-)?cookie["']?` + ANSI + String.raw`[ \t]*[:=]|(?<flag>(?<![^\s"'^])(?:--cookie|-b)(?=[ \t=])))[ \t=]*\^?["']?` +
  String.raw`((?:[^\n\r"'^]|(?<==)"[^"\r\n]{0,${MAX}}"|(?<==)'[^'\r\n]{0,${MAX}}'|\^(?!["']|\r?\n)){4,${MAX}})`,
  'gid',
)
// A name then = then a value, quoted or bare. A name right after ? or & is a URL parameter on
// the same line (curl -b sid=X https://h/?token=Y): url-query-secret owns it.
const COOKIE_PAIR = new RegExp(String.raw`(?<![A-Za-z0-9_.\-?&])([A-Za-z0-9_.\-]{1,60})=(?:"([^"]{1,${MAX}})"|'([^']{1,${MAX}})'|(` + cls(QUOTES + ',;\\') + `{1,${MAX}}))`, 'g')
// A cookie as a name and a value: System.Net.Cookie("NAME", "X", ...) and HAR {"name": "NAME", "value": "X"}.
const COOKIE_CALL = new RegExp(
  String.raw`(?:System\.Net\.Cookie\([ \t]*["']|\{[ \t]*"name"[ \t]*:[ \t]*")([A-Za-z0-9_.\-]{1,60})["'][ \t]*,[ \t]*(?:"value"[ \t]*:[ \t]*)?["']([^"'\s]{1,${MAX}})["']`,
  'gd',
)
// Python: cookies = {"NAME": "X", ...}
const COOKIE_DICT = new RegExp(String.raw`(?<![A-Za-z0-9_])cookies[ \t]*=[ \t]*\{([^}\n]{1,${MAX}})`, 'gid')
const DICT_PAIR = /["']([A-Za-z0-9_.\-]{1,60})["'][ \t]*:[ \t]*["']([^"'\s]{1,4000})["']/g
// Cloudflare bot and routing cookies and analytics cookies: state, not credentials.
const COOKIE_PUBLIC = /^(?:__cf_bm|_cfuvid|__cflb|__cfruid|__cfseq|cf_chl_\w+|__cfwaitingroom|_ga\w*|_gid)$/i
// A session or credential cookie: isSessionCookieName of names.ts, and a few compound names.
const COOKIE_NAMED = /^(?:\.AspNetCore\.Cookies|wordpress_logged_in_\w*|li_at|SimpleSAML\w*)$/i

function cookieName(name: string): boolean {
  if (COOKIE_PUBLIC.test(name)) return false
  return COOKIE_NAMED.test(name) || isSessionCookieName(name)
}

// The end of a value without the trailing characters a sentence or markup adds. A loop, no regex.
function trimEnd(v: string, chars: string): string {
  let e = v.length
  while (e > 0 && chars.includes(v[e - 1]!)) e--
  return v.slice(0, e)
}

const QUERY = new RegExp(String.raw`[?&]([A-Za-z0-9_.\-\[\]%]{1,60})=(` + cls(QUOTES + '&#<>\\?') + `{6,${MAX}})`, 'g')
// A URL parameter that holds a secret: a name of kind password or secret (the one answer, which
// already ran the ID, count and public key tests), the bare key, or a name that holds a secret
// only as a URL parameter. Any other name of kind key (item_key, sentry_key, r2_key) is no slot:
// its value is an ID, a path or a code as often, and the keyword rule reads it, as on base.
function isSecretParamName(name: string): boolean {
  if (QUERY_PUBLIC.test(name)) return false
  const kind = secretNameKind(name)
  if (kind === 'password' || kind === 'secret' || (kind === 'key' && BARE_KEY.test(name))) return true
  return QUERY_ONLY.test(name) && !isIdName(name) && !isCountName(name) && !isPublicKeyName(name)
}
const BARE_KEY = /^key$/i

// Public by design: the access key ID and scope of a signed URL, pagination tokens, a method name.
const QUERY_PUBLIC = /^(?:x-amz-credential|x-goog-credential)$|(?:page_token|pagetoken|nexttoken|continuation_token|sync_token|_method)$/i
// A scheme word URL-encoded before the value: header_Authorization=Splunk%20X. A + stands for a
// blank only in an Authorization value: base64 holds + too.
const QUERY_SCHEME = /^[A-Za-z][A-Za-z0-9_\-]{1,30}%20(?=.)/
const QUERY_SCHEME_PLUS = /^[A-Za-z][A-Za-z0-9_\-]{1,30}\+(?=.)/
// Digits only, a date, or one lowercase word: not a credential.
const QUERY_PLAIN = /^(?:\d+|\d{4}-\d{2}-\d{2}(?:[T ][\d:.]{1,20}Z?)?|[a-z]+)$/

const COOKIE = { type: 'Session cookie', reason: 'the value of a cookie whose name marks a session or a credential' }
const PARAM_META = { type: 'Secret URL parameter', reason: 'the value of a URL parameter whose name marks a secret' }

// The rule ids cookieAndQueryFindings gives, both of tier likely (candidate below). output-rules.ts
// reads them: a function source has no rule list to read its ids from.
export const COOKIE_QUERY_RULE_IDS = ['cookie-session', 'url-query-secret'] as const

function candidate(rule: (typeof COOKIE_QUERY_RULE_IDS)[number], meta: { type: string; reason: string }, start: number, end: number): Candidate {
  return { rule, slug: rule, type: meta.type, tier: 'likely', start, end, reason: meta.reason, notify: false }
}

const valueOk = (v: string, min: number): boolean => !isPlaceholder(v) && !isPublicByDesign(v) && plain(v, min)

// A name with its percent escapes decoded. A name with a broken escape stays as it is, without
// the cost of a thrown error.
function decoded(name: string): string {
  if (!name.includes('%')) return name
  if (!/^(?:[^%]|%[0-9A-Fa-f]{2})*$/.test(name)) return name
  try {
    return decodeURIComponent(name)
  } catch {
    return name
  }
}

// names: the verdict of each cookie name, once per text.
function cookie(out: Candidate[], names: Map<string, boolean>, name: string, raw: string, start: number): void {
  const v = trimEnd(raw, '^')
  let ok = names.get(name)
  if (ok === undefined) {
    ok = cookieName(name)
    names.set(name, ok)
  }
  if (!ok || isPlaceholder(v) || isPublicByDesign(v) || !plainCredential(v, 8) || !isStrong(v)) return
  out.push(candidate('cookie-session', COOKIE, start, start + v.length))
}

// With ctx.limits each match and each character the curl walk passes is a step, and the clock
// is read every CHECK_EVERY of them.
export function cookieAndQueryFindings(text: string, ctx?: Limited): Candidate[] {
  const out: Candidate[] = []
  const steps = new Steps(ctx?.limits, 'cookie-query')
  const curl = new CurlCommands(text, steps)
  const cookieNames = new Map<string, boolean>()
  for (const m of text.matchAll(COOKIE_LINE)) {
    steps.step()
    const value = m[m.length - 1]!, base = m.indices![m.length - 1]![0]
    // curl -b: only on a curl line, and only with a = (a value without = is a cookie file).
    if (m.groups?.flag === '-b' && (!value.includes('=') || !curl.before(m.index!))) continue
    for (const p of value.matchAll(COOKIE_PAIR)) {
      steps.step()
      const v = p[2] ?? p[3] ?? p[4]!
      const quoted = p[4] === undefined
      cookie(out, cookieNames, p[1]!, v, base + p.index! + p[1]!.length + 1 + (quoted ? 1 : 0))
    }
  }
  for (const m of text.matchAll(COOKIE_CALL)) {
    steps.step()
    cookie(out, cookieNames, m[1]!, m[2]!, m.indices![2]![0])
  }
  for (const m of text.matchAll(COOKIE_DICT)) {
    steps.step()
    const base = m.indices![1]![0]
    for (const p of m[1]!.matchAll(DICT_PAIR)) {
      steps.step()
      cookie(out, cookieNames, p[1]!, p[2]!, base + p.index! + p[0].length - p[2]!.length - 1)
    }
  }
  // The verdict of each parameter name, once: a crafted megabyte repeats one name 90,000 times.
  const names = new Map<string, boolean>()
  for (const m of text.matchAll(QUERY)) {
    steps.step()
    const name = decoded(m[1]!).replace(/^header_/i, '')
    let secret = names.get(name)
    if (secret === undefined) {
      secret = isSecretParamName(name)
      names.set(name, secret)
    }
    if (!secret) continue
    const raw = m[2]!
    // A scheme word and its blank with nothing after: Bearer%20 before a placeholder or a <.
    if (/^[A-Za-z][A-Za-z0-9_\-]{1,30}(?:%20|\+)$/.test(raw)) continue
    const scheme = QUERY_SCHEME.exec(raw) ?? (/authorization/i.test(name) ? QUERY_SCHEME_PLUS.exec(raw) : null)
    const lead = scheme?.[0].length ?? 0
    const whole = raw.slice(lead), v = trimEnd(whole, TRAIL.slice(1))
    // The placeholder test also sees the value before the trim: ${TOKEN} must not become ${TOKEN.
    if (isPlaceholder(whole) || !valueOk(v, 6) || isPathLike(v) || QUERY_PLAIN.test(v)) continue
    const s = m.index! + m[0].length - raw.length + lead
    out.push(candidate('url-query-secret', PARAM_META, s, s + v.length))
  }
  return out
}

