// What a candidate value is not. A slot rule finds X in `password: X` or
// `--token X`, and these tests decide whether X is a real value or a
// placeholder, a variable name, a code expression, a file path or a weak word.
// Ported from spike/measure/rules.js, measured on about 9,700 real messages, then
// tightened after review so a real password with a common symbol stays a value.
// Every test here is pure and never prints or stores the value it is given.

// Filler words that stand in for a value in docs, templates and prose. The spike's two
// word lists: stand-in words, and prose words caught in a slot ("the password is not set").
// The state words (enabled, unchanged, default) name a setting's state, never its value.
const FILLER_WORD =
  /^(?:true|false|null|none|nil|undefined|empty|n\/a|na|tbd|todo|redacted|masked|hidden|removed|secret|password|passwd|token|key|apikey|changeme|changeit|example|sample|dummy|test|testing|foo|bar|baz|placeholder|value|string|here|yours?|required|optional|number|text|abc|abcd|abc123|123|1234|12345|123456|the|a|an|is|not|was|in|on|for|of|to|and|or|it|that|this|with|from|wrong|incorrect|invalid|missing|expired|set|stored|saved|needed|correct|valid|there|enabled|disabled|allowed|denied|unchanged|changed|complete|default|medium)$/i

// Each pattern must match the WHOLE value.
const TEMPLATE: RegExp[] = [
  /^\$\{\{[^{}]*\}\}$/, // ${{ secrets.X }}
  /^\$\{[^{}]*\}$/, // ${VAR}
  /^\$env:[A-Za-z_][A-Za-z0-9_]*$/, // $env:NAME
  /^%[A-Za-z_][A-Za-z0-9_]*%$/, // %NAME%
  /^<[^<>]*>$/, // <your-password>, and Shield's own <SECRET:slug#n>
  /^\{\{[^{}]*\}\}$/, // {{ template }}
  /^\[[^\[\]]*\]$/, // [token]
  /^\$[A-Z_][A-Z0-9_]*$/, // $NAME in capitals
  /^(.)\1{2,}$/s, // one character repeated: *** xxxxxxxx
  // a run of filler marks: x * bullet . - _ # ?
  /^[xX*\u2022.\-_#?]{3,}$/,
  /^your[A-Za-z_\-]*$/i, // your-api-key, YOUR_TOKEN_HERE (no digit)
  /^my[_\-]?(?:secret|token|key|password|pass)[A-Za-z_\-]*$/i, // mypassword (no digit)
]

// True only when the whole value is a template or filler, never a real value. This decides
// whether a value may go on the owner's list of known secrets.
export function isTemplatePlaceholder(v: string): boolean {
  return FILLER_WORD.test(v) || TEMPLATE.some((re) => re.test(v))
}

// A reference to an environment or secrets store, written as code: process.env.X,
// os.environ.X, import.meta.env.X, secrets.X, env.X, vars.X
// A word between asterisks: ***REMOVED***, *hidden*. A redaction mark, not a value.
const STARRED_WORD = /^\*+[A-Za-z_\-]+\*+$/

const ENV_REFERENCE = /^(?:process\.env|os\.environ|import\.meta\.env|secrets|env|vars)(?:\.[A-Za-z_][A-Za-z0-9_]*)+$/

// A template, a bare $name in any case ($token, $cfToken), an environment reference, or a
// truncated display: a value that holds three dots in a row or an ellipsis, such as a token
// printed as its head, an ellipsis and its tail. Such a value is not a usable credential.
// isTemplatePlaceholder does not include the truncated display, so the known-secrets list
// still accepts it.
export function isPlaceholder(v: string): boolean {
  return (
    isTemplatePlaceholder(v) ||
    /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) ||
    ENV_REFERENCE.test(v) ||
    v.includes('...') ||
    v.includes('\u2026') ||
    STARRED_WORD.test(v)
  )
}

// A variable name, not its value: CF_API_Token3, CLOUDFLARE_API_TOKEN. Words joined by _,
// each word letters plus at most 2 digits. Removed the false positives where he names a
// token instead of pasting it.
export function isNameLike(v: string): boolean {
  return (
    v.length <= 48 &&
    /^[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z][A-Za-z0-9]*)+$/.test(v) &&
    v.split('_').every((p) => /^[A-Za-z]+\d{0,2}$/.test(p))
  )
}

// Code, not a value. A lone symbol inside a password is not enough: an opener needs its
// closer, and a call needs a name right before ( and a ) at the end.
export function isExpression(v: string): boolean {
  if (v.startsWith('[') && v.includes(']')) return true // [System.Environment]::...
  if (v.startsWith('(') && v.includes(')')) return true // (Get-Content f)
  if (v.startsWith('$(')) return true // $(cat f)
  if (/^@[({"']/.test(v)) return true // @(...) @{...} @"..." @'...'
  if (v.includes('::') || v.includes('=>')) return true
  return /^[A-Za-z0-9_.:\-]+\(/.test(v) && v.endsWith(')') // getToken(), os.getenv("X")
}

const KEY_FILE_EXT = '(?:pem|key|crt|cer|json|txt|env|ya?ml|toml|conf|cfg|ini|p12|pfx|ppk|pub)'
const KEY_FILE = new RegExp(`^[\\w.\\-]+\\.${KEY_FILE_EXT}$`, 'i')
const KEY_FILE_IN_DIR = new RegExp(`^(?:[\\w.\\-]+[\\\\/])+[\\w.\\-]+\\.${KEY_FILE_EXT}$`, 'i')

// A file path or a key file name, not the key: C:\ ~/ ./ /dir/ \\server\ , name.pem,
// keys/origin.pem
export function isPathLike(v: string): boolean {
  return (
    /^(?:[A-Za-z]:[\\/]|~[\\/]|\.{1,2}[\\/]|\\\\[\w.\-]+\\|[\\/](?:[\w.\-]+[\\/]))/.test(v) ||
    KEY_FILE.test(v) ||
    KEY_FILE_IN_DIR.test(v)
  )
}

// 8 or more characters with a digit, mixed case or a symbol, and not an IPv4 address or range.
export function isStrong(v: string): boolean {
  return (
    v.length >= 8 &&
    (/\d/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v)) || /[^A-Za-z0-9]/.test(v)) &&
    !/^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d+)?$/.test(v)
  )
}

// An identifier split into lowercase word segments: on _ - . and on a camelCase step
// from a lowercase letter or a digit to a capital. secretId is [secret, id],
// sha256Hash is [sha256, hash], CF_API_ACCOUNT_ID is [cf, api, account, id].
export function segments(id: string): string[] {
  return id
    .replace(/([a-z0-9])(?=[A-Z])/g, '$1_')
    .split(/[_\-.]+/)
    .filter((s) => s.length > 0)
    .map((s) => s.toLowerCase())
}

// LLM token counts, not secrets: max_tokens, input_tokens, tokens_used, tokenizer.
// Plural tokens next to a count word is a count. Singular token is a count only next to
// an unambiguous count word: input_token or cached_token can name a credential.
const PLURAL_BEFORE =
  'max|min|input|output|total|prompt|completion|cached|cache|thinking|budget|num|context|used|remaining|reasoning|new|ratelimit'
const PLURAL_AFTER = 'used|count|limit|budget|per|in|out|total|usage|reset|remaining'
const SINGULAR_BEFORE = 'max|min|num'
const SINGULAR_AFTER = 'count|limit|budget|usage|used'
const word = (alt: string): RegExp => new RegExp(`^(?:${alt})$`)
const P_BEFORE = word(PLURAL_BEFORE)
const P_AFTER = word(PLURAL_AFTER)
const S_BEFORE = word(SINGULAR_BEFORE)
const S_AFTER = word(SINGULAR_AFTER)
const JOINED = new RegExp(`^(?:(?:${PLURAL_BEFORE})tokens|tokens(?:${PLURAL_AFTER}))$`)

export function isCountName(id: string): boolean {
  const s = segments(id)
  if (s.length === 1 && s[0] === 'tokens') return true
  for (let i = 0; i < s.length; i++) {
    const w = s[i] ?? ''
    if (/tokeni[sz]/.test(w) || JOINED.test(w)) return true
    const next = s[i + 1]
    if (next === undefined) continue
    if (next === 'tokens' && P_BEFORE.test(w)) return true
    if (w === 'tokens' && P_AFTER.test(next)) return true
    if (next === 'token' && S_BEFORE.test(w)) return true
    if (w === 'token' && S_AFTER.test(next)) return true
  }
  return false
}

// Last words that say "this names a thing, not a secret value". "valid" and "invalid" from
// the spike list are left out: password_valid is a password slot, not an ID name.
const ID_WORDS = new Set(
  (
    'id ids uuid guid name names file files filename path dir url uri endpoint type types length len size count ' +
    'ttl expiry expires expiration expire expired version alias algorithm alg policy prefix suffix format header ' +
    'headers field param params label enabled disabled required hash digest fingerprint thumbprint etag sha ray tag ' +
    'tags zone account scope scopes mode status state kind stdin prompt hint regex pattern rule rules list limit ' +
    'rate description ref reference vault store manager rotation lifetime age min max error errors exists present ' +
    'source location binding bindings var vars variable arn at'
  ).split(' '),
)

export function isIdName(id: string): boolean {
  const s = segments(id)
  const last = s[s.length - 1]
  return last !== undefined && ID_WORDS.has(last)
}

// The name of a public key: public_key, site_key, sitekey, pubkey, publishable_key,
// TURNSTILE_SITE_KEY, publicKey. Port of the spike's PUBLIC_ID, judged by word segments,
// so republic_key_id is not one. The public pair must END the name: SITE_KEY_SECRET and
// public_key_password name something else.
const PUBLIC_WORD = /^(?:public|pub|publishable|site)$/
const PUBLIC_JOINED = /^(?:public|pub|publishable|site)key$/

export function isPublicKeyName(id: string): boolean {
  const s = segments(id)
  const last = s[s.length - 1] ?? ''
  const before = s[s.length - 2] ?? ''
  return PUBLIC_JOINED.test(last) || (last === 'key' && PUBLIC_WORD.test(before))
}
