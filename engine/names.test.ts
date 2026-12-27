import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { KnownValues } from './known'
import { COOKIE_ONLY, HEADER_LAST, isNearPassword, isNoIdName, isTypoPasswordName, NAME_WORDS, QUERY_ONLY, SECRET_HINT, secretNameKind, type NameKind } from './names'
import { HE_LEAD } from './rules-keyword-say'
import { fake } from './samples'
import { scan, type ScanContext } from './scan'
import { segments } from './values'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
// Whether a finding of the text spans exactly the value. Only the boolean is compared.
const found = (t: string, v: string, rule?: string): boolean => {
  const at = t.indexOf(v)
  return scan(t, CTX).some((f) => f.start === at && f.end === at + v.length && (rule === undefined || f.rule === rule))
}
const touched = (t: string, v: string): boolean => {
  const at = t.indexOf(v)
  return scan(t, CTX).some((f) => f.start < at + v.length && f.end > at)
}

// ---------- the one answer ----------

const KINDS: ReadonlyArray<[string, NameKind | null]> = [
  // passwords
  ['DB_PASSWORD', 'password'], ['password', 'password'], ['passwd', 'password'], ['passphrase', 'password'],
  ['passcode', 'password'], ['pwd', 'password'], ['pass', 'password'], ['db_pass', 'password'], ['dbPass', 'password'],
  ['adminPassword', 'password'], ['user-pw', 'password'], ['SMTP_PASS', 'password'], ['ROOT_PWD', 'password'],
  ['pass2', 'password'],
  // secrets
  ['client_secret', 'secret'], ['CF_API_TOKEN2', 'secret'], ['api_token', 'secret'], ['access_token', 'secret'],
  ['refresh_token', 'secret'], ['GITHUB_TOKEN', 'secret'], ['apiKey', 'secret'], ['api_key', 'secret'],
  ['access_key', 'secret'], ['private_key', 'secret'], ['privateKey', 'secret'], ['signing_key', 'secret'],
  ['encryption_key', 'secret'], ['master_key', 'secret'], ['license_key', 'secret'], ['pre_shared_key', 'secret'],
  ['credential', 'secret'], ['credentials', 'secret'], ['bearer', 'secret'], ['session_key', 'secret'], ['sas', 'secret'], ['PSK', 'secret'], ['wifi_psk', 'secret'],
  ['client_key', 'secret'], ['service_key', 'secret'], ['secretKey', 'secret'], ['AWS_SECRET_ACCESS_KEY', 'secret'],
  ['x_auth_key', 'secret'],
  // keys
  ['key', 'key'], ['ssh_key', 'key'], ['deploy_key', 'key'], ['vault.key', 'key'], ['STRIPE_KEY', 'key'], ['sshKey', 'key'],
  // not a secret name
  ['token_id', null], ['max_tokens', null], ['input_tokens', null], ['public_key', null], ['publishable_key', null],
  ['site_key', null], ['TURNSTILE_SITE_KEY', null], ['password_file', null], ['password_reset', null], ['passwordless', null],
  ['password_length', null], ['cache_key', null], ['cacheKey', null], ['sort_key', null], ['secret_name', null], ['key_id', null],
  ['zone_id', null], ['account_id', null], ['username', null], ['auth', null], ['authorization', null], ['session', null],
  ['signature', null], ['jwt', null],
]

test('secretNameKind: the kind of each name, by its word segments', () => {
  expect(KINDS.length >= 60).toBe(true)
  for (const [name, kind] of KINDS) expect([name, secretNameKind(name)]).toEqual([name, kind])
})

test('isNearPassword: one edit from password, and nothing else', () => {
  const near = ['pasword', 'passwrod', 'passowrd', 'passworn', 'passwordd', 'pssword', 'apssword', 'PASWORD', 'Passwrod', 'passwor', 'passwort']
  const far = ['password', 'Password', 'passwords', 'passwd', 'passcode', 'passphrase', 'pass', 'word', 'passport', 'pasaword1', 'pas-word', '']
  expect(near.map(isNearPassword)).toEqual(near.map(() => true))
  expect(far.map(isNearPassword)).toEqual(far.map(() => false))
})

test('isTypoPasswordName: a misspelled password word reads as the name spelled right', () => {
  const yes = ['pasword', 'db_pasword', 'wifiPasswrod', 'Passowrd', 'DB_PASWORD', 'pasword2']
  const no = ['password', 'db_password', 'pasword_reset', 'pasword_file', 'passport', 'username', 'db_passwords']
  expect(yes.map(isTypoPasswordName)).toEqual(yes.map(() => true))
  expect(no.map(isTypoPasswordName)).toEqual(no.map(() => false))
})

// ---------- a name before a hash ----------

const words = (...lines: string[]): string[] => lines.join(' ').split(' ')
// Names that the rules take for those of a secret. Behind the first ones nothing else stands.
const NO_ID = words(
  'secret client_secret clientSecret CF_ACCESS_CLIENT_SECRET client_secret_2 SECRET_KEY SECRET_KEY_BASE SIGNING_SECRET webhook_secret secret_access_key secretAccessKey AWS_SECRET_ACCESS_KEY',
  'api_key apiKey APIKEY X-API-Key API_KEY_PROD auth_key private_key ENCRYPTION_KEY RAILS_MASTER_KEY license_key pre_shared_key session_key service_key account_key signing_key psk WPA_PSK bearer',
  'api_token CF_API_TOKEN2 access_token refreshToken TWILIO_AUTH_TOKEN GITHUB_TOKEN session_token bot_token PAGE_ACCESS_TOKEN NEXT_AUTH_TOKEN',
  'password DB_PASSWORD dbPass pwd passphrase passwords pasword',
  // a secret or a password that belongs to what may be an ID
  'token_secret OAUTH_TOKEN_SECRET csrf_secret page_token_secret key_password keyPassword access_key_password',
)
// Behind these an ID, a hash or what everybody may see stands as well.
const MAY_BE_ID = words(
  // alone, or a list
  'token Token token2 token_value tokenA key credential secrets client_secrets api_keys access_tokens credentials',
  // the ID of a pair
  'access_key accessKey AWS_ACCESS_KEY S3_ACCESS_KEY client_key clientKey',
  // a place in a list, a request, a device
  'next_page_token nextPageToken NextToken page_token prev_token previousToken continuationToken cursor_token sync_token resumeToken start_token StartingToken nextSequenceToken',
  'client_token ClientRequestToken request_token idempotency_token ChangeToken LockToken cache_token device_token deviceToken push_token',
  // a page of the web, its form, a record of DNS
  'site_token siteToken beacon_token WEB_ANALYTICS_TOKEN project_token csrf_token csrfToken xsrf-token verification_token verify_token challenge_token ownership_token',
  // what says so itself, and another thing of the secret
  'NEXT_PUBLIC_API_KEY publicApiKey publishable_api_key hashed_token hashedPassword password_salt SECRET_SALT token_nonce secret_iv token_user api_key_sha256 secret_md5 password_sha1 secret_checksum api_key_owner token_created_by first_pass_commit',
)

test('isNoIdName: the names of a secret that stand before no ID and no hash', () => {
  for (const name of [...NO_ID, ...MAY_BE_ID]) expect([name, secretNameKind(name) !== null || isTypoPasswordName(name)]).toEqual([name, true])
  for (const name of NO_ID) expect([name, isNoIdName(name)]).toEqual([name, true])
  for (const name of MAY_BE_ID) expect([name, isNoIdName(name)]).toEqual([name, false])
})

// ---------- a word for a secret ----------

const isHint = (word: string): boolean => SECRET_HINT.test(word)

test('SECRET_HINT: every name of a secret, in any letter case and as a word of a longer name', () => {
  for (const [name, kind] of KINDS) if (kind !== null) expect([name, isHint(name)]).toEqual([name, true])
  const yes = [
    'Password:', 'passwords', 'DB_PASS', 'userpwd', 'adminpw', 'dbPw', 'USER_PW', 'PW', 'clientSecret', 'secrets', 'tokens', 'refreshToken', 'Bearer', 'psk1', 'SAS', 'sasUrl', 'azureSas',
    'login', 'Login', '/login.php', 'key', 'keys', 'Keys', 'KEY_1', 'APIKEY', 'apikey', 'APIKey', 'AWSKey', 'api-key', 'API key', 'accesskeys', 'privateKeyFile', 'pin', 'PIN', 'user_pin', 'cardPin', 'pin2',
  ]
  for (const word of yes) expect([word, isHint(word)]).toEqual([word, true])
})

test('SECRET_HINT: a short word inside another word is none', () => {
  const no = [
    'keyboard', 'KEYBOARD', 'monkey', 'Monkey', 'MONKEYS', 'turkey', 'keynote', 'hotkey', 'upward', 'pwned', 'PWA', 'pinned', 'Pinned', 'spin', 'SPINNER', 'opinion', 'ping', 'disaster', 'Kansas', 'SASS', 'sassy',
    'word', 'user', 'admin', 'keep', 'code', 'signature', '',
  ]
  for (const word of no) expect([word, isHint(word)]).toEqual([word, false])
})

test('SECRET_HINT: every word that is one edit from password', () => {
  const letters = 'abcdefghijklmnopqrstuvwxyz', word = 'password', near = new Set<string>()
  for (let i = 0; i <= word.length; i++) {
    const head = word.slice(0, i), tail = word.slice(i)
    near.add(head + tail.slice(1)).add(head + tail.charAt(1) + tail.charAt(0) + tail.slice(2))
    for (const c of letters) near.add(head + c + tail).add(head + c + tail.slice(1))
  }
  const all = [...near].filter(isNearPassword)
  expect(all.length > 300).toBe(true)
  expect(all.filter((w) => ![w, w.toUpperCase(), `db_${w}`, `wifi${w[0]!.toUpperCase()}${w.slice(1)}`].every(isHint))).toEqual([])
})

test('SECRET_HINT: the Hebrew words of the sentence rules and the word for a code, also with letters in front, and no longer word', () => {
  // each word of the rules, and of one with two endings both
  const words = [...HE_LEAD.source.matchAll(/([א-ת]+)(?:\[([א-ת]+)\])?/g)].flatMap(([, stem, ends]) => (ends === undefined ? [stem!] : [...ends].map((c) => stem + c)))
  expect(words.length >= 10).toBe(true)
  for (const word of [...words, 'קוד', 'סיסמאות', 'סיסמתי', 'טוקנים', 'אסימונים', 'מפתחות']) {
    for (const text of [word, `ה${word}`, `וב${word}:`, `את ${word} שלי`]) expect([text, isHint(text)]).toEqual([text, true])
  }
  for (const word of ['קודם', 'נקודה', 'יסוד', 'מסודר', 'ספינה', 'אופיינה', 'סודה', 'שלום']) expect([word, isHint(word)]).toEqual([word, false])
})

test('NAME_WORDS: every name secretNameKind takes holds one of its words', () => {
  for (const [name, kind] of KINDS) if (kind !== null) expect([name, NAME_WORDS.test(name)]).toEqual([name, true])
})

// ---------- the anti-drift test ----------

// The names the anti-drift test plants: every kind, and every way of writing a name.
const SHARED_NAMES: readonly string[] = KINDS.filter(([, k]) => k !== null).map(([n]) => n)

// owners: the rule ids that count as the place's own. A finding of another rule (the keyword
// rule reads most of these forms too) does not count, so the test fails when a place stops
// asking the one answer.
type Place = { id: string; owners: readonly string[]; build: (name: string, v: string) => string; skips: ReadonlyMap<string, string> }
const kebab = (name: string): string => segments(name).join('-')
const title = (name: string): string => segments(name).map((s) => s[0]!.toUpperCase() + s.slice(1)).join('-')
const snake = (name: string): string => segments(name).join('_').toUpperCase()
const ASSIGN_RULES = ['assign-password', 'assign-secret', 'assign-key']
const KEY_IN_URL = 'a name of kind key other than the bare key is no URL slot (as on base): the keyword rule assign-key reads it'
const HEADER_PROSE = 'pass, pwd and pw are ordinary English as a header last word (first-pass, by-pass): the keyword rule reads it'
const HEADER_DIGIT = 'a digit glued to the last word is no header name the header rule takes: the keyword rule reads it'

const PLACES: readonly Place[] = [
  { id: 'assignment', owners: ASSIGN_RULES, build: (n, v) => `${n}=${v}`, skips: new Map() },
  {
    id: 'flag',
    owners: ['cli-flag', 'cli-positional'],
    build: (n, v) => `mytool deploy --${kebab(n)} ${v}`,
    // The flag rules read a flag by their own words (FLAG_WORD, KEY_FLAG of rules-slot-cli.ts), a
    // structure, not a name list: these flags are not leads there, and the merge does not widen them.
    // The keyword rule finds none of them in this form either.
    skips: new Map([
      ['passcode', 'the flag rules have no passcode word: --passcode is not a lead'],
      ['user-pw', 'the flag rules have no pw word: --user-pw is not a lead'],
      ['pass2', 'a digit glued to the secret word (--pass2) ends no flag the rules read'],
      ['CF_API_TOKEN2', 'a digit glued to the secret word (--cf-api-token2) ends no flag the rules read'],
      ['credential', 'the flag rules have no credential word: --credential names a profile or a file as often'],
      ['credentials', 'the flag rules have no credential word: --credentials names a profile or a file as often'],
      ['sas', 'the flag rules have no bare sas flag (--sas-token is one, by its token word)'],
      ['session_key', 'session is not a word the key flags list (--session-key is not a lead)'],
      ['client_key', 'client is not a word the key flags list (--client-key names a key file as often)'],
      ['service_key', 'service is not a word the key flags list (--service-key is not a lead)'],
      ['ssh_key', 'a generic key flag (--ssh-key ~/.ssh/id_rsa) takes a file more often than a key'],
      ['deploy_key', 'a generic key flag (--deploy-key) takes a file or a name more often than a key'],
      ['vault.key', 'a generic key flag (--vault-key) takes a file or a name more often than a key'],
      ['STRIPE_KEY', 'a generic key flag (--stripe-key) is not one of the key flags the rules list'],
      ['sshKey', 'a generic key flag (--ssh-key ~/.ssh/id_rsa) takes a file more often than a key'],
    ]),
  },
  {
    id: 'URL parameter',
    owners: ['url-query-secret'],
    build: (n, v) => `curl "https://api.example.com/v1/items?limit=10&${n}=${v}"`,
    skips: new Map([
      ['ssh_key', KEY_IN_URL], ['deploy_key', KEY_IN_URL], ['vault.key', KEY_IN_URL], ['STRIPE_KEY', KEY_IN_URL], ['sshKey', KEY_IN_URL],
    ]),
  },
  {
    id: 'header',
    owners: ['header-secret', 'auth-header'],
    build: (n, v) => `curl -H "X-${title(n)}: ${v}" https://api.example.com`,
    skips: new Map([
      ['pass', HEADER_PROSE], ['pwd', HEADER_PROSE], ['db_pass', HEADER_PROSE], ['dbPass', HEADER_PROSE], ['SMTP_PASS', HEADER_PROSE],
      ['ROOT_PWD', HEADER_PROSE], ['user-pw', HEADER_PROSE], ['pass2', HEADER_DIGIT], ['CF_API_TOKEN2', HEADER_DIGIT],
    ]),
  },
  {
    id: 'setx',
    owners: ['cli-positional'],
    build: (n, v) => `setx ${snake(n)} ${v}`,
    skips: new Map([['bearer', 'setx BEARER V reads as the word Bearer and a token: the bearer rule (bearer-bare) owns the value']]),
  },
]

// Whether a finding of one of the place's own rules holds the value.
const owned = (place: Place, t: string, v: string): boolean => scan(t, CTX).some((f) => f.value === v && place.owners.includes(f.rule))

test('a secret name is found in every place it can stand, by the place\'s own rule', () => {
  for (const name of SHARED_NAMES) for (const place of PLACES) {
    if (place.skips.has(name)) continue
    const v = fake.alnum(32)
    expect([name, place.id, owned(place, place.build(name, v), v)]).toEqual([name, place.id, true])
  }
})

// A skip stands only while the place's own rules really miss the name: a place that grows to read
// it fails here, and its skip is removed. Another rule may find it, its reason says which.
test('every skip of the anti-drift test is still a miss of the place\'s own rules', () => {
  for (const place of PLACES) for (const name of place.skips.keys()) {
    const v = fake.alnum(32)
    expect([name, place.id, owned(place, place.build(name, v), v)]).toEqual([name, place.id, false])
  }
})

test('every skip of the anti-drift test names a planted name and gives its reason', () => {
  for (const place of PLACES) for (const [name, reason] of place.skips) {
    const planted = SHARED_NAMES.includes(name)
    expect([place.id, name, planted, planted && reason.length > 0]).toEqual([place.id, name, true, true])
  }
})

// ---------- the context extras ----------

test('QUERY_ONLY: names that hold a secret only as a URL parameter', () => {
  for (const [name, want] of [
    ['signature', true], ['sig', true], ['code', true], ['otp', true], ['session', true], ['sessionid', true], ['jwt', true],
    ['auth', true], ['auth_header', true], ['authorization', true], ['newpwd', true], ['userpassword', true],
    ['zipcode', false], ['author', false], ['signal', false], ['page', false],
  ] as const) expect([name, QUERY_ONLY.test(name)]).toEqual([name, want])
})

test('COOKIE_ONLY and HEADER_LAST hold the words of their place', () => {
  for (const w of ['sid', 'sessionid', 'jsessionid', 'phpsessid', 'csrf', 'sso', 'token', 'key']) expect([w, COOKIE_ONLY.has(w)]).toEqual([w, true])
  expect(HEADER_LAST.test('Token')).toBe(true)
  const last = new RegExp(`^${HEADER_LAST.source}$`, HEADER_LAST.flags)
  for (const [w, want] of [
    ['Key', true], ['Token', true], ['Authorization', true], ['Credentials', true], ['Password', true], ['Passcode', true],
    ['Psk', true], ['Bearer', true], ['Sas', true], ['Pass', false], ['Pwd', false], ['Pw', false], ['Id', false], ['Email', false],
  ] as const) {
    expect([w, last.test(w)]).toEqual([w, want])
  }
})

// ---------- rows: what must now be found, what must stay found, what must stay clean ----------

// rule: the rule that must own the finding, when the row is about which rule owns it.
type Row = [id: string, build: (v: string) => string, value: () => string, want: boolean, rule?: string]
const a32 = (): string => fake.alnum(32)
const h32 = (): string => fake.hex(32)

const NOW_FOUND: readonly Row[] = [
  // A password segment in a URL parameter (?db_pass=): the one answer. The keyword rule found it
  // before, the URL parameter rule (tier likely) owns it now.
  ['URL parameter db_pass', (v) => `https://h.example.com/login?user=ronen&db_pass=${v}`, a32, true, 'url-query-secret'],
  // setx of a name that holds a secret word before its last word.
  ['setx GITHUB_TOKEN_PROD', (v) => `setx GITHUB_TOKEN_PROD ${v}`, a32, true, 'cli-positional'],
  // setx of a psk takes a weak value (6 characters, not strong by isStrong), as the flags always did.
  ['setx WIFI_PSK weak value', (v) => `setx WIFI_PSK ${v}`, () => fake.alnum(6), true, 'cli-positional'],
]

const STAY_FOUND: readonly Row[] = [
  ['URL parameter token', (v) => `https://h.example.com/?token=${v}`, a32, true],
  ['URL parameter glued newpwd', (v) => `https://h.example.com/?newpwd=${v}`, a32, true],
  ['URL parameter signature', (v) => `https://h.example.com/f?sv=2022&signature=${v}`, a32, true],
  ['cookie token_id (a cookie reads token as a word)', (v) => `Cookie: token_id=${v}`, a32, true],
  ['cookie sid', (v) => `Cookie: sid=${v}`, a32, true],
  ['cookie password (the keyword rule)', (v) => `Cookie: theme=dark; password=${v}`, a32, true],
  ['a name and value list stays a keyword finding', (v) => `[{"name":"DB_PASSWORD","value":"${v}"}]`, a32, true],
  ['header X-Auth-Key', (v) => `curl -H "X-Auth-Key: ${v}" https://h.example.com`, h32, true],
  ['setx CACHE_KEY (ends in key)', (v) => `setx CACHE_KEY ${v}`, a32, true],
  // A weak value (6 characters): the flag's password word, without the setting test, lets it in.
  ['flag --password-reset takes a weak value', (v) => `mytool --password-reset ${v}`, () => fake.alnum(6), true, 'cli-flag'],
  ['assignment psk', (v) => `psk = ${v}`, a32, true],
]

const STAY_CLEAN: readonly Row[] = [
  ['URL parameter code_challenge', (v) => `https://h.example.com/authorize?code_challenge=${v}`, a32, false],
  ['URL parameter object_key with an ID', (v) => `https://h.example.com/?object_key=${v}`, h32, false],
  ['URL parameter zone_id', (v) => `https://h.example.com/?zone_id=${v}`, h32, false],
  ['cookie password_id with an ID', (v) => `Cookie: password_id=${v}`, h32, false],
  ['cookie __cf_bm', (v) => `Cookie: __cf_bm=${v}`, a32, false],
  ['header X-Idempotency-Key', (v) => `curl -H "X-Idempotency-Key: ${v}" https://h.example.com`, a32, false],
  ['assignment token_id', (v) => `token_id=${v}`, h32, false],
  ['assignment max_tokens', (v) => `max_tokens=${v}`, () => fake.digits(8), false],
  ['assignment password_reset', (v) => `password_reset=${v}`, a32, false],
  ['setx MAX_TOKENS', (v) => `setx MAX_TOKENS ${v}`, () => fake.digits(9), false],
]

test('rows: what must now be found, what must stay found, what must stay clean', () => {
  for (const [id, build, value, want, rule] of [...NOW_FOUND, ...STAY_FOUND, ...STAY_CLEAN]) {
    for (let i = 0; i < 10; i++) {
      const v = value(), t = build(v)
      expect([id, want ? found(t, v, rule) : touched(t, v)]).toEqual([id, want])
    }
  }
})

// ---------- fix round 1: rows of both directions, 20 draws each ----------

const letters = (n: string): string => n.replace(/[^A-Za-z]/g, '')
// Lowercase and capital letters only, from samples.ts, never a token shape.
const lower = (n: number): string => {
  let s = ''
  while (s.length < n) s += letters(fake.alnum(32)).toLowerCase()
  return s.slice(0, n)
}
const issue = (): string => lower(4).toUpperCase() + '-' + fake.digits(4)
const objectPath = (): string => lower(7) + '/' + fake.digits(4) + '/' + lower(6) + '.pdf'
const slug = (): string => lower(5) + '-' + lower(4) + '-' + lower(6)

const FIX_ROWS: readonly Row[] = [
  // 1. A URL parameter of the key kind is no slot: these stay clean, as on base.
  ['?item_key=<UUID> clean', (v) => `GET https://api.example.com/v1/items?item_key=${v}&expand=1`, () => fake.uuid(), false],
  ['?sentry_key=<32 hex> clean', (v) => `POST https://o1.ingest.example.io/api/42/envelope/?sentry_key=${v}&sentry_version=7`, h32, false],
  ['?kv_key=<32 hex> clean', (v) => `curl "https://api.example.com/kv?kv_key=${v}"`, h32, false],
  ['?storage_key=<40 hex> clean', (v) => `https://cdn.example.com/get?storage_key=${v}`, () => fake.hex(40), false],
  ['?content_key=<64 hex> clean', (v) => `https://cdn.example.com/blob?content_key=${v}`, () => fake.hex(64), false],
  ['?currentIssueKey=<issue code> clean', (v) => `https://jira.example.com/rest/api/2/issue/picker?currentIssueKey=${v}&showSubTasks=true`, issue, false],
  ['?r2_key=<object path> clean', (v) => `https://app.example.com/preview?r2_key=${v}`, objectPath, false],
  ['?flagKey=<slug> clean', (v) => `https://app.example.com/flags?flagKey=${v}`, slug, false],
  // 1. The password and secret kinds and the bare key stay URL slots.
  ['?key= url-query-secret', (v) => `https://h.example.com/?key=${v}`, a32, true, 'url-query-secret'],
  ['?db_pass= url-query-secret', (v) => `https://h.example.com/?db_pass=${v}`, a32, true, 'url-query-secret'],
  ['?client_key= url-query-secret', (v) => `https://h.example.com/?client_key=${v}`, a32, true, 'url-query-secret'],
  ['?private_key= url-query-secret', (v) => `https://h.example.com/?private_key=${v}`, a32, true, 'url-query-secret'],
  ['?license_key= url-query-secret', (v) => `https://h.example.com/?license_key=${v}`, a32, true, 'url-query-secret'],
  // 1. A key-kind name in a URL is read by the keyword rule, as on base.
  ['?ssh_key=<32 alnum> assign-key', (v) => `https://h.example.com/?ssh_key=${v}`, a32, true, 'assign-key'],
  // 2. pass, pwd and pw as a header last word are prose: the keyword rule, as on base.
  ['first-pass: <32 hex> assign-password', (v) => `first-pass: ${v}`, h32, true, 'assign-password'],
  ['by-pass: <UUID> assign-password', (v) => `by-pass: ${v}`, () => fake.uuid(), true, 'assign-password'],
  ['by-pass: <URL> clean', (v) => `by-pass: ${v}`, () => 'https://example.com/' + lower(1), false],
  ['X-DB-Password header-secret', (v) => `curl -H "X-DB-Password: ${v}" https://h.example.com`, a32, true, 'header-secret'],
  ['X-DB-Pass assign-password', (v) => `curl -H "X-DB-Pass: ${v}" https://h.example.com`, a32, true, 'assign-password'],
  // 3. The last words the one answer adds, in a form only the header rule reads.
  ['proxy_set_header X-Passcode', (v) => `proxy_set_header X-Passcode ${v};`, a32, true, 'header-secret'],
  ['proxy_set_header X-Wifi-Psk', (v) => `proxy_set_header X-Wifi-Psk ${v};`, a32, true, 'header-secret'],
  ['proxy_set_header X-Bearer', (v) => `proxy_set_header X-Bearer ${v};`, a32, true, 'header-secret'],
  ['proxy_set_header X-Sas', (v) => `proxy_set_header X-Sas ${v};`, a32, true, 'header-secret'],
]

test('fix round 1 rows: URL key kind, header prose words, header last words from one list', () => {
  for (const [id, build, value, want, rule] of FIX_ROWS) {
    for (let i = 0; i < 20; i++) {
      const v = value(), t = build(v)
      expect([id, want ? found(t, v, rule) : touched(t, v)]).toEqual([id, want])
    }
  }
})

// The seam: a name two places both claim. A cookie pair and a URL parameter on one curl line,
// each found once, by its own rule.
test('seam: a cookie pair and a URL parameter on one line are found apart', () => {
  for (let i = 0; i < 10; i++) {
    const c = fake.alnum(32), q = fake.alnum(32)
    const t = `curl -b "session_token=${c}" "https://h.example.com/api?access_token=${q}"`
    const f = scan(t, CTX)
    const rule = (v: string): string => f.find((x) => x.value === v)?.rule ?? 'none'
    expect([f.length, rule(c), rule(q)]).toEqual([2, 'cookie-session', 'url-query-secret'])
  }
})

// A megabyte URL of URL parameters with distinct names: each name is judged once, by the one
// answer and the URL parameter extras, and one in 20 holds a secret.
test('a megabyte URL of distinct parameter names scans under 1,500 ms', { timeoutMs: 30_000 }, () => {
  const parts: string[] = ['https://h.example.com/api?a=1']
  let size = parts[0]!.length
  const v = fake.alnum(24)
  for (let i = 0; size < 1_000_000; i++) {
    const part = `&n${i}_${i % 20 === 0 ? 'signature' : 'page'}=${v}`
    parts.push(part)
    size += part.length
  }
  const text = parts.join('').slice(0, 1_000_000)
  let threw = false
  const cal = calibrate(), t0 = Date.now()
  try {
    scan(text, CTX)
  } catch {
    threw = true
  }
  expect([threw, within(Date.now() - t0, 1500, cal)]).toEqual([false, true])
})

// ---------- Turnstile test keys (https://developers.cloudflare.com/turnstile/troubleshooting/testing/) ----------

test('Turnstile test keys, 24 and 35 characters, give no finding in any place', () => {
  const zeros = (n: number): string => '0'.repeat(n)
  const keys = [
    ...['AA', 'AB', 'BB', 'FF'].flatMap((end) => ['1', '2', '3'].map((d) => d + 'x' + zeros(20) + end)),
    ...['1', '2', '3'].map((d) => d + 'x' + zeros(31) + 'AA'),
  ]
  for (const k of keys) {
    for (const t of [`TURNSTILE_SECRET_KEY=${k}`, `secret: ${k}`, `sitekey: "${k}"`, `https://challenges.cloudflare.com/turnstile/v0/siteverify?secret=${k}&response=XXXX.DUMMY.TOKEN.XXXX`]) {
      expect([k.length, touched(t, k)]).toEqual([k.length, false])
    }
  }
})
