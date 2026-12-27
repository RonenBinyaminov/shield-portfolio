// What a secret name is: the one answer every rule asks (finding I1 of plan 1 came from five
// private lists that drifted apart). secretNameKind judges a whole identifier on its word
// segments (segments() of values.ts), so dbPass, db_pass and DB-PASS read alike. The context
// extras below are names that mark a secret only in one place (a URL parameter, a cookie, the
// last word of a header name). They stay per place, but they live here, beside the one answer.
// Every test here is pure and never sees a value.

import { isCountName, isIdName, isPublicKeyName, segments } from './values'

export type NameKind = 'password' | 'secret' | 'key'

// ---------- the one answer ----------

// The word lists of the one answer. The regexes below and HEADER_LAST are built from them.
// Password words found anywhere in a name, and short ones only as a whole word (or before a digit).
const PASSWORD_ANYWHERE = ['password', 'passwd', 'passphrase', 'passcode']
const PASSWORD_WORDS = ['pwd', 'pass', 'pw']
// Secret words found anywhere in a name, the words before key that make a secret of it, and two
// short words taken only as a whole word (psk) or as the last word (sas).
const SECRET_ANYWHERE = ['secret', 'token', 'credential', 'bearer']
const SECRET_KEY_PARTS = ['api', 'access', 'private', 'auth', 'account', 'signing', 'encryption', 'master', 'license', 'pre_?shared', 'session', 'client', 'service']
const SECRET_WORDS = ['psk', 'sas']

// Judged on the segments joined by _ (norm).
const PASSWORD_NAME = new RegExp(`${PASSWORD_ANYWHERE.join('|')}|(?:^|_)(?:${PASSWORD_WORDS.join('|')})(?:$|_|\\d)|pwd$`)
const SECRET_NAME = new RegExp(
  `${SECRET_ANYWHERE.join('|')}|(?:${SECRET_KEY_PARTS.join('|')})_?key|(?:^|_)psk(?:$|_)|(?:^|_)sas$`,
)
const KEY_NAME = /(?:^|_)key$/

// A password word followed in the same name by one of these names a setting, not a password:
// passwordless, password_authentication, password_reset.
const PASSWORD_SEGMENT = /^(?:password|passwd|passphrase|passcode|pwd|pass|pw)(.*)$/
const SETTING_WORDS = new Set(
  'authentication auth login reset complexity strength recovery policy length age history expiry expiration less required enabled prompt manager field hint'.split(' '),
)

function isPasswordSetting(segs: string[]): boolean {
  const i = segs.findIndex((s) => PASSWORD_SEGMENT.test(s))
  if (i < 0) return false
  return SETTING_WORDS.has(PASSWORD_SEGMENT.exec(segs[i]!)![1]!) || segs.slice(i + 1).some((s) => SETTING_WORDS.has(s))
}

// Words before a bare "key" that make it public: "the public key is X", "the host key is X",
// sort_key, cacheKey.
const PUBLIC_KEY_WORDS = new Set(
  'public site host cache object sort primary foreign partition registry idempotency shortcut hot'.split(' '),
)

export function isPublicKeyWord(word: string): boolean {
  return PUBLIC_KEY_WORDS.has(word)
}

// The kind of secret a name marks, or null for a name that holds none: an ID name (token_id,
// password_file), a public key name, a token count (max_tokens), a password setting, a key of a
// public word (sort_key, cacheKey).
//
// The name is segmented once here, and the word tests read those segments. The kind is decided
// first, so a name that holds no secret word costs no other test.
export function secretNameKind(id: string): NameKind | null {
  if (!NAME_WORDS.test(id)) return null
  const segs = segments(id), norm = segs.join('_')
  let kind: NameKind | null = null
  if (PASSWORD_NAME.test(norm) && !isPasswordSetting(segs)) kind = 'password'
  else if (SECRET_NAME.test(norm)) kind = 'secret'
  else if (KEY_NAME.test(norm) && !isPublicKeyWord(segs[segs.length - 2] ?? '')) kind = 'key'
  if (kind === null) return null
  // The tests of values.ts read the segments of what they are given: the last word alone (an ID
  // name), the last two words (a public key name), or every word (a count name). Each is given
  // those words already split, so none of them reads the camelCase name again.
  const last = segs[segs.length - 1]!, lastTwo = segs.length > 1 ? segs[segs.length - 2] + '_' + last : last
  // A public key name ends in key (public_key, sitekey): any other name skips that test.
  if (isIdName(last) || (last.endsWith('key') && isPublicKeyName(lastTwo))) return null
  return kind === 'secret' && isCountName(norm) ? null : kind
}

// Every name secretNameKind takes holds one of these words. A text without any holds no secret
// name, and the assignment rules do not search it.
export const NAME_WORDS = /pass|pw|secret|token|key|credential|bearer|psk|sas/i

// ---------- a name before a hash ----------

// Names that stand before what is no secret as well: one that says so (public, hashed), one of another thing of the
// secret (its salt, its SHA-256, its owner), and a list, which may be one of IDs (secrets, api_keys).
const NOT_ITSELF = /(?:^|_)(?:public|publishable|hashed)(?:_|$)|(?:^|_)(?:salt|nonce|iv|sha\d+|md5|checksum|commit|by|owner|user)$|(?:secret|token|key|credential)s$/
// And where no word for a password or a secret stands in the name:
// - A word for a token or a key alone. A web page shows a token of its own to everybody (data-cf-beacon).
// - The ID of a pair: R2 and S3 call it access_key, OAuth client_key.
// - The token of a place in a list (nextPageToken), of a request (ClientToken), of a device, of a page or its form
//   (site_token, csrf_token) and of a record of DNS.
const PLACE = 'page next prev previous continuation cursor sync resume start starting sequence'
const REQUEST = 'request client idempotency change lock cache device push'
const PAGE = 'site beacon analytics project csrf xsrf verification verify challenge ownership'
const MAY_BE_ID = new RegExp(`^(?:token|key|credential)(?:_|\\d|$)|(?:^|_)(?:access|client)_?key|(?:^|_)(?:${`${PLACE} ${REQUEST} ${PAGE}`.replace(/ /g, '|')})_?token`)

// Whether nothing but a secret stands behind a name that marks one, so that a value in the form of a hash is none there.
export function isNoIdName(id: string): boolean {
  const norm = segments(id).join('_')
  return !NOT_ITSELF.test(norm) && (norm.includes('secret') || PASSWORD_NAME.test(norm) || !MAY_BE_ID.test(norm))
}

// ---------- a word for a secret ----------

// The letters that stand in front of a Hebrew word: and, in, the, as, to, from, that.
export const PREFIX = 'ובהכלמש'

// The words that say that a secret may stand near them, in any letter case: those of the names above, login and pin, the
// words one edit from password, and the Hebrew ones, those of the sentence rules (rules-keyword-say.ts) and the word for
// a code. A long word counts wherever it stands. A short one is a part of too many others (keyboard, monkey, upward,
// opinion, disaster), so it counts as a word or as a word of a name alone: api_key, apiKey, KEY1. By these words the
// lines are found that the local model reads (model-lines.ts).
const LONG_WORDS = ['pass', 'pwd', ...SECRET_ANYWHERE, 'psk', 'login', `(?:${SECRET_KEY_PARTS.join('|')})key`]
// The words one edit from password that do not hold pass. A dot is any letter.
const NEAR_PASSWORD = ['ssword', 'pa.?sword', 'pas.s?word', 'psasword', 'paswsord']
const HEBREW_LONG = 'סיסמ|ססמ|פסוורד|פאסוורד|טוק[ןנ]|מפתח|אסימו[ןנ]'
// A short one stands behind two letters of PREFIX at most: the three letters looked back over are its own.
const HEBREW_SHORT = `(?:פין|סוד|קוד)(?![א-ת])(?<=(?<![א-ת])[${PREFIX}]{0,2}[א-ת]{3})`

const inAnyCase = (word: string): string => word.replace(/[a-z]/g, (c) => `[${c}${c.toUpperCase()}]`).replace(/\./g, '[A-Za-z]')
// A word written small, with a capital, or in capitals, that no letter goes on with. In front of a capital one a word of
// the name ends.
const asWord = (word: string, more = ''): string =>
  `(?<![A-Za-z])${word}${more}(?![a-z])|${word.charAt(0).toUpperCase()}${word.slice(1)}${more}(?![a-z])|(?<![A-Z])${(word + more).toUpperCase()}(?![A-Z])`

// No word but a name ends in pw (adminpw).
const ENGLISH = [...[...LONG_WORDS, ...NEAR_PASSWORD].map(inAnyCase), asWord('key', 's?'), asWord('pin'), asWord('sas'), '[Pp]w(?![a-z])', 'PW(?![A-Za-z])'].join('|')
// The first letter is looked at first, by alphabet: ten times faster on a Hebrew text.
export const SECRET_HINT = new RegExp(`(?=[A-Za-z])(?:${ENGLISH})|(?=[סטמאפק])(?:${HEBREW_LONG}|${HEBREW_SHORT})`)

// ---------- a misspelled password word ----------

const PASSWORD = 'password'
const LETTERS_ONLY = /^[A-Za-z]+$/

// One edit from password, compared without letter case: one letter missing, one added, one
// replaced, or two neighbours swapped. Not password itself and not passwords, which the rules
// already read. Letters only.
export function isNearPassword(word: string): boolean {
  if (word.length < 7 || word.length > 9 || !LETTERS_ONLY.test(word)) return false
  const w = word.toLowerCase()
  if (w === PASSWORD || w === PASSWORD + 's') return false
  if (w.length === 8) {
    let i = 0
    while (i < w.length && w[i] === PASSWORD[i]) i++
    // One letter replaced, or two neighbours swapped: the rest is equal.
    if (w.slice(i + 1) === PASSWORD.slice(i + 1)) return true
    return w[i] === PASSWORD[i + 1] && w[i + 1] === PASSWORD[i] && w.slice(i + 2) === PASSWORD.slice(i + 2)
  }
  // One letter missing (7) or one added (9): the longer word without one letter is the shorter.
  const [short, long] = w.length === 7 ? [w, PASSWORD] : [PASSWORD, w]
  let i = 0
  while (i < short.length && short[i] === long[i]) i++
  return short.slice(i) === long.slice(i + 1)
}

// The letters of a name segment and the digits after them: pasword2.
const SEGMENT_PARTS = /^([a-z]+)(\d*)$/

// A name with a misspelled password word that is a password name once the word is spelled right:
// pasword, db_pasword, wifiPasswrod. pasword_reset is a setting, as password_reset is. Beside
// secretNameKind, never inside it: the one answer stays as it is. Only the first misspelled part
// of a name is spelled right: a second one stays as typed.
export function isTypoPasswordName(id: string): boolean {
  const segs = segments(id)
  const i = segs.findIndex((s) => isNearPassword(SEGMENT_PARTS.exec(s)?.[1] ?? ''))
  if (i < 0) return false
  const spelled = segs.map((s, k) => (k === i ? PASSWORD + SEGMENT_PARTS.exec(s)![2] : s))
  return secretNameKind(spelled.join('_')) === 'password'
}

// ---------- context extras ----------

// A name that takes a weak value on a command line: a password word without the setting test
// (--password-reset X still gives X), or a psk, a phrase a person chose (--psk X, setx WIFI_PSK X).
const PSK_LAST = /psk$/
export function hasPasswordWord(id: string): boolean {
  const norm = segments(id).join('_')
  return PASSWORD_NAME.test(norm) || PSK_LAST.test(norm)
}

// The last words of an environment variable name that setx always took (CACHE_KEY, DB_PASS).
const LAST_WORDS = ['token', 'secret', 'password', 'passwd', 'passphrase', 'pwd', 'pass', 'key', 'apikey', 'credentials?']
// Words of the authorization family: a secret as a header's last word, a URL parameter or a
// cookie word, but an ordinary setting name in an assignment (auth: github).
const AUTH_WORDS = ['authorization', 'authentication', 'auth']

// The last word of a header name that marks a secret: X-Auth-Key, CF-Access-Client-Secret,
// cf-aig-authorization, PRIVATE-TOKEN, X-DB-Password, X-Wifi-Psk. Built from the word lists of the
// one answer, every word that can end a header name (key and apikey for the key words, a plural
// credentials), minus HEADER_PROSE. Its source goes into the header pattern, under the i flag.
// pass, pwd and pw are ordinary English as the last word of a hyphenated name (first-pass,
// by-pass, two-pass): the keyword rule reads those, at tier suspected.
const HEADER_PROSE = new Set(['pass', 'pwd', 'pw'])
const HEADER_WORDS = [...PASSWORD_ANYWHERE, ...PASSWORD_WORDS, ...SECRET_ANYWHERE, ...SECRET_WORDS, 'key', 'apikey']
  .filter((w) => !HEADER_PROSE.has(w))
  .map((w) => (w === 'credential' ? 'credentials?' : w))
export const HEADER_LAST = new RegExp(`(?:${[...AUTH_WORDS, ...HEADER_WORDS].join('|')})`, 'i')

// A name whose last word is a secret word: CF_API_TOKEN, CACHE_KEY. The one answer drops a name
// whose word before key is a public word, a command line (setx NAME X) takes it as it always did.
export const SECRET_LAST_WORD = new RegExp(`(?:^|_)(?:${LAST_WORDS.join('|')})$`, 'i')

// Names that hold a secret only as a URL parameter: a signature, a one-time code, a session, a
// JWT and the authorization family. A parameter name glues its words (newpwd, userpassword), so a
// password word inside a word counts here. sas is a secret name everywhere: secretNameKind has it.
export const QUERY_ONLY = /signature|^sig$|^code$|^otp$|^session|jwt|^auth(?:$|[_\-.])|authorization|passw|pwd/i

// Words of a cookie name that hold a session or a credential. A cookie reads token, secret, key
// and apikey as words anywhere in its name (key_value, token_id). The cookie test does not ask
// secretNameKind: a name and value list ({"name":"DB_PASSWORD","value":"X"}) is a cookie to the
// HAR form, and the keyword pair rule owns it.
export const COOKIE_ONLY: ReadonlySet<string> = new Set([
  ...'session sess sid ssid sessid sessionid phpsessid jsessionid aspxauth jwt csrf csrftoken xsrf clearance remember identity sso oauth oauth2 saml'.split(' '),
  ...AUTH_WORDS,
  'token', 'secret', 'key', 'apikey',
])

// A cookie name that holds a session or a credential: a word of it (split on _ - . and
// camelCase, segments of values.ts) is a cookie word.
export function isSessionCookieName(name: string): boolean {
  return segments(name).some((w) => COOKIE_ONLY.has(w))
}

// ---------- markup ----------

// Markup that closes a label, between a name and its operator or right after it:
// **Password:** X, **הסיסמה**: X, <b>Password:</b> X.
export const CLOSE_MARK_SRC = String.raw`(?:\*\*|__|\*|_|` + '`' + String.raw`|<\/(?:b|strong|code)>)`
