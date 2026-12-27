import { expect, test } from 'claude-code/testing'
import { comboText } from './gen/combos'
import { drawn } from './gen/drawn'
import { seeded } from './gen/megabytes'
import { calibrate, within } from './gen/timing'
import { isPublicByDesign } from './exclusions'
import { KnownValues } from './known'
import { secretNameKind } from './names'
import { keywordFindings, SCHEME_START } from './rules-keyword'
import { fake, inSyntaxes } from './samples'
import { scan, type ScanContext } from './scan'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
// Every hit row is drawn this many times: fake.password() holds one of four symbols at random,
// so a miss on one symbol fails every run and not one run in four.
const DRAWS = 40
const BS = '\\'
const ESC = '\u001b'
const LQ = '\u201C', RQ = '\u201D', GERSHAYIM = '\u05F4', ELLIPSIS = '\u2026'
type Hit = { text: string; value: string }
type Row<T> = [label: string, make: () => T]

// A draw that starts with the name of a hash, a cipher or an encoding (rare: md5, or sha and a
// digit) is drawn again: the space form rightly refuses it since the fix wave.
const pw = (): string => {
  for (;;) {
    const v = fake.password()
    if (!SCHEME_START.test(v)) return v
  }
}
const a40 = () => fake.alnum(40)
const a32 = () => fake.alnum(32)
// A draw that is public by design is drawn again: fake.alnum(24) starts with 0x4 about once in
// 240,000 draws, the shape of a Turnstile site key, which is rightly never a finding.
const at = (text: (v: string) => string, make: () => string) => (): Hit => {
  let value = make()
  while (isPublicByDesign(value)) value = make()
  return { text: text(value), value }
}
// Letters only, both cases: an alnum draw with its digits turned into letters.
const word = (n: number) => fake.alnum(n).replace(/[0-9]/g, 'q')
// Human passwords that read as code: two words and two digits joined by - or by a dot.
const dashed = () => word(4) + '-' + word(3) + fake.digits(2)
const dotted = () => word(4) + '.' + word(5) + fake.digits(2)
// Values with a symbol the fake password never holds.
const dollarThenSymbol = () => '$' + fake.alnum(6) + '!' + fake.alnum(5)
const opener = (o: string, middle: boolean) => () => (middle ? fake.alnum(4) + o + fake.alnum(6) : o + fake.alnum(10))
// One row for every entry of inSyntaxes(name, value).
const syntaxRows = (name: string, make: () => string): Array<Row<Hit>> =>
  inSyntaxes(name, '').map((_, i): Row<Hit> => [`${name} syntax ${i}`, at((v) => inSyntaxes(name, v)[i]!, make)])

const META: Record<string, [slug: string, type: string]> = {
  'assign-password': ['password', 'Password'],
  'assign-secret': ['secret', 'Secret value'],
  'assign-key': ['key', 'Key value'],
  'say-password': ['password', 'Password'],
  'say-secret': ['secret', 'Secret value'],
  'bare-password': ['password', 'Password'],
  'typo-password': ['password', 'Password'],
}
const IDS = Object.keys(META)

// What a failure shows: rule ids, spans, lengths and booleans, never a value.
function expectHit(id: string, label: string, h: Hit): void {
  const f = scan(h.text, CTX)
  expect({
    id, label,
    rules: f.map((x) => x.rule),
    lengths: f.map((x) => x.value.length),
    exact: f[0]?.value === h.value,
    meta: f.map((x) => [x.slug, x.type, x.tier, x.notify]),
    clean: f.every((x) => !x.type.includes(x.value) && !x.reason.includes(x.value) && !x.slug.includes(x.value)),
  }).toEqual({ id, label, rules: [id], lengths: [h.value.length], exact: true, meta: [[...META[id]!, 'suspected', false]], clean: true })
}
function expectNone(id: string, label: string, t: string): void {
  const f = scan(t, CTX)
  expect({ id, label, rules: f.map((x) => x.rule), spans: f.map((x) => [x.start, x.end]) }).toEqual({ id, label, rules: [], spans: [] })
}

// Code after a secret name (review I5): calls, members, subscripts, types, bind parameters.
const CODE_LINES = [
  'password = bcrypt.hashpw(pw, salt)', 'password = hash(password, salt)', 'token = jwt.encode(payload, key)',
  'token = get_token(client_id, client_secret)', 'secret = hmac.new(key, msg, sha256)', 'api_key = config.get(section, option)',
  'private_key = load_pem_private_key(data, None)', 'password = decrypt(enc, key)', 'token = sign(payload, secret, { expiresIn: 60 })',
  'access_token = client.fetch_token(url, code)', 'signing_key = derive_key(master, salt, 32)', 'password: getpass.getpass(prompt, stream)',
  'token = cache.get(key, default)', 'password = values.get(1, None)', 'const token = sign(payload, key);', 'password = crypt($1, gen_salt($2))',
  'password = self._password', 'token=self._token', 'api_key = cls._api_key', 'apiKey: this._apiKey,', 'token: this.#token,',
  'password = _password', 'password = $this->password;', 'password = self.__password', 'token = __token__',
  'password = creds[0]', 'password = sys.argv[1]', 'token = match[1];', 'token = tokens[i]', 'password = data[0][1]',
  'token = $json.result[0].token', 'password = $_POST[password];', 'token = parts[1]', 'token = match?.[1]', 'token = arr[arr.length-1]',
  'password = lines[i].split(":")[1]',
  'password: Optional[str] = None', 'api_key: Optional[str]', 'passwords: string[]', 'apiKeys: string[];', 'password: Promise<string>',
  'token: Map<string, string>', 'password: &str,', 'api_key: Option<String>,', 'password: Vec<u8>,',
  'password = :password', 'password = @password', 'SET password = :new_password1 WHERE id = :id', 'password={password}',
  'password="{password}"', 'password: %(db_pass)s',
]

const ROWS: Record<string, { hit: Array<Row<Hit>>; miss: Array<Row<string>> }> = {
  'assign-password': {
    hit: [
      ...syntaxRows('DB_PASSWORD', pw),
      ['quoted camelCase word is a value', () => ({ text: 'password: "userPassword"', value: 'userPassword' })],
      ['connection string', at((v) => `Server=db;Database=app;User Id=u;Password=${v};`, pw)],
      ['PHP array', at((v) => `'password' => '${v}',`, pw)],
      ['escaped JSON', at((v) => `"{${BS}"password${BS}":${BS}"${v}${BS}"}"`, pw)],
      ['dotted name and a full stop after the value', at((v) => `spring.datasource.password=${v}.`, pw)],
      ['unclosed quote', at((v) => `password: "${v}`, pw)],
      ['$ then a symbol after the name', at((v) => `password=${v}`, dollarThenSymbol)],
      ['$ then a symbol after the name, quoted', at((v) => `password: "${v}"`, dollarThenSymbol)],
      ...['(', '[', '<', '{'].flatMap((o): Array<Row<Hit>> => [
        [`unclosed ${o} first`, at((v) => `password=${v}`, opener(o, false))],
        [`unclosed ${o} inside`, at((v) => `password=${v}`, opener(o, true))],
        [`unclosed ${o} first, quoted`, at((v) => `password: '${v}'`, opener(o, false))],
      ]),
      ['starts with @', at((v) => `password=${v}`, () => '@' + fake.alnum(10))],
      ['an unquoted lowercase word of 6', () => ({ text: 'password=abcdef', value: 'abcdef' })],
      ['an unquoted lowercase word at the end of its line', () => ({ text: 'DB_PASSWORD=postgres', value: 'postgres' })],
      ['a quoted passphrase without a sentence word', () => ({ text: 'password: "correct horse battery staple"', value: 'correct horse battery staple' })],
      // C2: markup, a dash, a table row
      ['bold label, colon inside', at((v) => `**Password:** ${v}`, pw)],
      ['bold label, colon outside', at((v) => `**Password**: ${v}`, pw)],
      ['bold label and a code span', at((v) => `**Password:** \`${v}\``, pw)],
      ['underscore bold label', at((v) => `__Password:__ ${v}`, pw)],
      ['italic label', at((v) => `*Password:* ${v}`, pw)],
      ['code span label', at((v) => `\`password\`: ${v}`, pw)],
      ['list item with a bold label', at((v) => `- **password**: ${v}`, pw)],
      ['HTML bold label', at((v) => `<b>Password:</b> ${v}`, pw)],
      ['HTML strong label', at((v) => `<strong>Password</strong>: ${v}`, pw)],
      ['a dash after the name', at((v) => `Password - ${v}`, pw)],
      ['an arrow after the name', at((v) => `password -> ${v}`, pw)],
      ['a value in code tags', at((v) => `Password: <code>${v}</code>`, pw)],
      ['a bold value', at((v) => `Password: **${v}**`, pw)],
      ['an italic value', at((v) => `Password: *${v}*`, pw)],
      ['an underscore value', at((v) => `Password: _${v}_`, pw)],
      ['a spoiler value', at((v) => `Password: ||${v}||`, pw)],
      ['a table row', at((v) => `| Password | ${v} |`, pw)],
      ['a table row with a code span', at((v) => `| password | \`${v}\` |`, pw)],
      // I3, I4: separators, quotes and dots
      ['a comma inside the value', at((v) => `password=${v}`, () => fake.alnum(5) + ',' + fake.alnum(6))],
      ['a list of pairs', at((v) => `user=u,password=${v},role=admin`, pw)],
      ['three dots after the value', at((v) => `password: ${v}...`, pw)],
      ['an ellipsis after the value', at((v) => `password: ${v}${ELLIPSIS}`, pw)],
      ['curly quotes', at((v) => `password: ${LQ}${v}${RQ}`, pw)],
      ['round brackets', at((v) => `Password: (${v})`, pw)],
      // I6: declarations, comparisons, defaults
      ['a typed declaration', at((v) => `password: str = "${v}"`, pw)],
      ['an Optional declaration', at((v) => `password: Optional[str] = "${v}"`, pw)],
      ['a TypeScript declaration', at((v) => `const password: string = "${v}"`, pw)],
      ['a comparison', at((v) => `if (password == "${v}") {`, () => fake.alnum(10))],
      ['a comparison with !=', at((v) => `if password != "${v}":`, pw)],
      ['equals()', at((v) => `if (password.equals("${v}")) {`, pw)],
      ['a getenv default', at((v) => `db = os.getenv("DB_PASSWORD", "${v}")`, pw)],
      ['an or default', at((v) => `pw = os.environ.get("DB_PASSWORD") or "${v}"`, pw)],
      ['a || default', at((v) => `const pw = process.env.DB_PASSWORD || "${v}"`, pw)],
      ['a ?? default', at((v) => `const pw = process.env.DB_PASSWORD ?? "${v}"`, pw)],
      // I7: a name right after an escape
      ['PASS after \\n in a JSON string', at((v) => `"env": "USER=u${BS}nPASS=${v}${BS}n"`, pw)],
      ['PW after \\n', at((v) => `"env": "USER=u${BS}nPW=${v}${BS}n"`, pw)],
      ['pass after \\t', at((v) => `user: u${BS}tpass: ${v}`, pw)],
      ['pass after %0A', at((v) => `a=1%0Apass=${v} `, pw)],
      ['pass after an ANSI colour', at((v) => `${ESC}[1mpass: ${v}${ESC}[0m`, pw)],
      // I10: name and value in two fields of one line
      ['an XML element', at((v) => `<password>${v}</password>`, pw)],
      ['an XML element in PascalCase', at((v) => `<Password>${v}</Password>`, pw)],
      ['web.config add key', at((v) => `<add key="Password" value="${v}" />`, pw)],
      ['a property element', at((v) => `<property name="password" value="${v}"/>`, pw)],
      ['a name and value list', at((v) => `[{"name":"DB_PASSWORD","value":"${v}"}]`, pw)],
      ['a Terraform default', at((v) => `variable "db_password" { default = "${v}" }`, pw)],
      ['an HTML input', at((v) => `<input type="password" name="password" value="${v}">`, pw)],
      // 12: minor items
      ['camelCase dbPass', at((v) => `{"dbPass": "${v}"}`, pw)],
      ['camelCase adminPw', at((v) => `{"adminPw": "${v}"}`, pw)],
      ['passcode', at((v) => `passcode: ${v}`, pw)],
      ['a human password joined by -', at((v) => `Password: ${v}`, dashed)],
      ['a YAML !!str tag', at((v) => `password: !!str ${v}`, pw)],
    ],
    miss: [
      ['placeholder in angle brackets', () => 'password=<your-password>'],
      ['$ variable', () => 'password: $DB_PASS'],
      ['whole $name', () => 'password=$dbPass'],
      ['whole $name, quoted', () => 'password: "$dbPass"'],
      ['closed <...>', () => 'password=<db-password>'],
      ['a call', () => "password = Get-Secret('x')"],
      ['a call with no argument', () => 'password = getpass()'],
      ['a subscript', () => 'password = os.environ["DB_PASSWORD"]'],
      ["Shield's own placeholder", () => 'password=<SECRET:password#1>'],
      ["Shield's own placeholder, quoted", () => 'DB_PASSWORD="<SECRET:password#2>"'],
      ["Shield's own placeholder before a full stop", () => 'the db password=<SECRET:password#1>.'],
      ["Shield's own placeholder alone", () => 'use <SECRET:cloudflare-api-token#1> for it'],
      ["Shield's own placeholder in bold", () => 'the password is **<SECRET:password#1>**'],
      ['a variable before a full stop', () => 'password: ${DB_PASS}.'],
      ['a call in parentheses', () => 'password = (Get-Secret -Name db)'],
      ['camelCase identifiers in code', () => 'const cfg = { token: apiToken, password: userPassword }'],
      ['member access in code', () => 'password: this.password,'],
      ['words joined by - in code', () => 'password = Read-Host'],
      ['an unquoted lowercase word under 6', () => 'password=abcd'],
      ['a path', () => 'password_file: /run/secrets/db'],
      ['a name that ends in an ID word', () => `password_hash: ${fake.alnum(20)}`],
      ['prose: enable password authentication (keyword source)', () => 'enable password authentication'],
      ['prose: password reset', () => 'password reset link sent'],
      ['a value on the next line', () => `password:\n  ${fake.alnum(12)}`],
      ...CODE_LINES.map((line, i): Row<string> => [`code line ${i}`, () => line]),
      // C2: a table row with a word
      ['a table row of a setting', () => '| Password | required |'],
      // I8, item 10: prose, settings, test results, quoted prose
      ['prose after a colon', () => 'check the password: against the policy'],
      ['prose after a label', () => 'Password: provided separately'],
      ['a state word', () => 'Password: unchanged'],
      ['a state word under a pass name', () => 'first_pass: complete'],
      ['passwordless', () => 'passwordless: enabled'],
      ['password_authentication', () => 'password_authentication: disabled'],
      ['password_complexity', () => 'password_complexity: medium'],
      ['password_login', () => 'password_login: enabled'],
      ['password_reset', () => 'password_reset: allowed'],
      ['a Go test verdict', () => '--- PASS: TestScan/sub_case#01 (0.00s)'],
      ['a test verdict', () => 'PASS: tests/unit/test_auth.py'],
      ['a passed file', () => 'pass: src/engine/scan.test.ts'],
      ['a count of passes', () => 'pass: 12/12'],
      ['quoted prose', () => '{"password": "Password is required"}'],
      ['quoted prose with a question mark', () => '"forgot_password": "Forgot your password?"'],
      ['quoted prose under a password name', () => 'password: "see the vault for it"'],
      // I7: a count or a public key after an escape
      ['a count after \\n', () => `"a": "x${BS}ntokens=abc12345"`],
      ['a public key after \\n', () => `"a": "x${BS}npublic_key=${fake.b64(43)}="`],
      // 12: code that looks like a human password, YAML tags, a redaction
      ['capitals joined by _', () => 'password: MAX_RETRY_2'],
      ['a dotted path with a digit', () => 'password = config.db_pass1'],
      ['a YAML vault tag', () => 'password: !vault |'],
      ['a redaction mark', () => 'password: ***REMOVED***'],
    ],
  },
  'assign-secret': {
    hit: [
      ...syntaxRows('CLIENT_SECRET', a32),
      ['client_secret of 64 hex', at((v) => `client_secret = ${v}`, () => fake.hex(64))],
      ['WireGuard private key', at((v) => `[Interface]\nPrivateKey = ${v}`, () => fake.b64(43) + '=')],
      ['a base64 key that starts with / and holds another /', at((v) => `PrivateKey = ${v}`, () => '/' + fake.alnum(20) + '/' + fake.alnum(21) + '=')],
      ['cloudflared credentials file', at((v) => `{"AccountTag":"${fake.hex(32)}","TunnelSecret":"${v}","TunnelID":"${fake.uuid()}"}`, () => fake.b64(43) + '=')],
      // A hyphen inside: a random base64url run can look like a name (Abc_Def_Ghi), 1 draw in 2,000.
      ['quoted token in YAML', at((v) => `  access_token: '${v}'`, () => fake.b64url(20) + '-' + fake.alnum(19))],
      ['a bold token label', at((v) => `**API Token:** ${v}`, a40)],
      ['a bold key label', at((v) => `**API key**: ${v}`, a40)],
      ['API key of 32 hex', at((v) => `API key: ${v}`, () => fake.hex(32))],
      ['Encryption key of 64 hex', at((v) => `Encryption key: ${v}`, () => fake.hex(64))],
      ['a table row of a token', at((v) => `| API Token | ${v} |`, a40)],
      ['PSK after \\n', at((v) => `"env": "USER=u${BS}nPSK=${v}${BS}n"`, () => fake.alnum(24))],
      ['a || default of a token', at((v) => `const t = process.env.API_TOKEN || "${v}"`, a32)],
      ['an XML element of a token', at((v) => `<apiToken>${v}</apiToken>`, a32)],
    ],
    miss: [
      ['a count of LLM tokens', () => 'max_tokens=1000000'],
      ['names of secrets', () => 'secrets: CF_API_TOKEN2, CF_API_Token3'],
      ['an expression', () => "$env:X_TOKEN = [Environment]::GetEnvironmentVariable('X')"],
      ['an ID name', () => `"token_id": "${fake.hex(32)}"`],
      ['digits only', () => 'api_token=12345678901234'],
      ['a weak value', () => 'secret: abcdefg'],
      ['white space in the value', () => 'client_secret: "see the vault for it"'],
      ['a URL', () => 'token_endpoint_auth: https://login.example.com/oauth2/token'],
      ['the token type', () => 'token_type: Bearer'],
      ['a public key typed with a space', () => `Public key: ${fake.b64(43)}=`],
      ['a public key with =', () => `public key = ${fake.b64(43)}=`],
      ['a peer public key', () => `Peer public key: ${fake.b64(43)}=`],
      ['a server public key', () => `server public key: ${fake.b64(43)}=`],
    ],
  },
  'assign-key': {
    hit: [
      // A letter first: 24 alphanumerics that start with 0x4 are a Turnstile site key, public by design.
      ['key with 24 alphanumerics', at((v) => `key: ${v}`, () => 'k' + fake.alnum(23))],
      ['a name that ends in _key', at((v) => `SSH_KEY=${v}`, () => fake.alnum(30))],
      ['a name that ends in .key', at((v) => `vault.key = "${v}"`, () => fake.alnum(20))],
      ['camelCase sshKey', at((v) => `{"sshKey": "${v}"}`, () => fake.alnum(30))],
      ['camelCase hmacKey', at((v) => `{"hmacKey": "${v}"}`, () => fake.alnum(30))],
      ['KEY after \\n', at((v) => `"env": "USER=u${BS}nKEY=${v}${BS}n"`, () => 'k' + fake.alnum(23))],
      ['key after %0A', at((v) => `a=1%0Akey=${v}`, () => 'k' + fake.alnum(23))],
      ['key after an ANSI colour', at((v) => `${ESC}[32mkey: ${v}${ESC}[0m`, () => 'k' + fake.alnum(23))],
    ],
    miss: [
      ['public key', () => `public_key: ${fake.b64(44)}`],
      ['publishable key', () => `publishable_key: ${fake.alnum(30)}`],
      ['key file', () => 'key_file: ./server.key'],
      ['sort key', () => 'sort_key: name'],
      ['primary key', () => 'primary_key: user_id'],
      ['32 hex is an ID', () => `key: ${fake.hex(32)}`],
      ['site key', () => `sitekey: ${fake.alnum(24)}`],
      ['white space is not an assignment', () => `key ${fake.hex(37)}`],
      ['short', () => `key: ${fake.alnum(12)}`],
      ['a path with a digit', () => 'ssh_key = /usr/local/etc/ssh/key01'],
      ['no digit', () => 'cache_key: userprofilesettingsdata'],
      ['a UUID', () => `key: ${fake.uuid()}`],
      // I1: hashes with their algorithm, public words before a bare key
      ['a sha256 hash', () => `key: sha256:${fake.hex(64)}`],
      ['a sha256 hash under cache_key', () => `cache_key: sha256:${fake.hex(64)}`],
      ['an SSH host key fingerprint', () => `host key: SHA256:${fake.b64(43)}`],
      ['a public key typed with a space', () => `Public key: ${'k' + fake.alnum(30)}`],
      ['a site key typed with a space', () => `Site Key: ${'k' + fake.alnum(23)}`],
      // I8: object keys
      ['an R2 object key', () => '"key": "backups/2026-12-01/db.sql.gz"'],
      ['an r2 key with a space', () => 'r2 key: uploads/user-1234/avatar.png'],
      ['a cache key path', () => 'cache_key: example.com/assets/app.3f2a1b.js'],
      ['a date as a key', () => '"key": "2024-01-01T00:00:00Z"'],
      ['a KV key with colons', () => '"key": "user:1234:profile:settings"'],
      ['an idempotency key', () => `Idempotency-Key: ${fake.base32(26)}`],
      ['a partition key', () => 'partition_key: tenant#12345#user#67890'],
      // 12: camelCase names of public words
      ['camelCase sortKey', () => `{"sortKey": "${fake.alnum(24)}"}`],
      ['camelCase cacheKey', () => `{"cacheKey": "${fake.alnum(24)}"}`],
      ['camelCase primaryKey', () => `{"primaryKey": "${fake.alnum(24)}"}`],
    ],
  },
  'say-password': {
    hit: [
      ['English sentence', at((v) => `the password is ${v} for the lab`, pw)],
      ['Hebrew sentence', at((v) => `הסיסמה היא ${v} תנסה שוב`, pw)],
      ['Hebrew with a colon', at((v) => `סיסמה: ${v}`, pw)],
      ['English with a colon', at((v) => `my password is: ${v}`, pw)],
      ['English, changed to', at((v) => `I changed the password to ${v}.`, pw)],
      ['Hebrew with words between', at((v) => `הסיסמה החדשה של root היא ${v}`, pw)],
      ['Hebrew, quoted', at((v) => `הסיסמא: "${v}"`, pw)],
      ['Hebrew glued to the value end', at((v) => `הסיסמה היא ${v}תודה`, pw)],
      // C1, English
      ['for the lab', at((v) => `the password for the lab is ${v}`, pw)],
      ['for admin', at((v) => `the password for admin is ${v}`, pw)],
      ['to the VPN', at((v) => `the password to the VPN is ${v}`, pw)],
      ['root password on the server', at((v) => `the root password on the server is ${v}`, pw)],
      ['is now', at((v) => `the password is now ${v}`, pw)],
      ['is still', at((v) => `the password is still ${v}`, pw)],
      ['is just', at((v) => `the password is just ${v}`, pw)],
      ['was changed to', at((v) => `the password was changed to ${v}`, pw)],
      ['has been set to', at((v) => `the password has been set to ${v}`, pw)],
      ['is set to', at((v) => `the password is set to ${v}`, pw)],
      ['with password', at((v) => `log in with password ${v}`, pw)],
      ['using the password', at((v) => `connect using the password ${v}`, pw)],
      // C1, Hebrew
      ['changed to, ל-', at((v) => `שיניתי את הסיסמה ל-${v}`, pw)],
      ['changed to, ל and a space', at((v) => `שיניתי את הסיסמה ל ${v}`, pw)],
      ['changed to, ל glued', at((v) => `שיניתי את הסיסמה ל${v}`, pw)],
      ['was changed to, ל-', at((v) => `הסיסמה שונתה ל-${v}`, pw)],
      ['change to, ל:', at((v) => `תשנה את הסיסמה ל: ${v}`, pw)],
      ['was', at((v) => `הסיסמה הייתה ${v}`, pw)],
      ['will be', at((v) => `הסיסמה תהיה ${v}`, pw)],
      ['the current', at((v) => `הסיסמה הנוכחית היא ${v}`, pw)],
      ['the old', at((v) => `הסיסמה הישנה היתה ${v}`, pw)],
      ['now', at((v) => `הסיסמה עכשיו היא ${v}`, pw)],
      ['at the moment', at((v) => `הסיסמה כרגע ${v}`, pw)],
      ['there', at((v) => `הסיסמה שם היא ${v}`, pw)],
      ['ב-prod', at((v) => `הסיסמה ב-prod היא ${v}`, pw)],
      ['of the user admin', at((v) => `הסיסמה של המשתמש admin היא ${v}`, pw)],
      ['for the user admin', at((v) => `הסיסמה למשתמש admin היא ${v}`, pw)],
      ['the construct with a colon', at((v) => `סיסמת admin: ${v}`, pw)],
      ['the construct with a verb', at((v) => `סיסמת המנהל היא ${v}`, pw)],
      ['ל and a space before the owner', at((v) => `הסיסמה ל VPN היא ${v}`, pw)],
      ['ה-password', at((v) => `ה-password הוא ${v}`, pw)],
      ['password and a Hebrew word', at((v) => `password שלי הוא ${v}`, pw)],
      ['a bold Hebrew label', at((v) => `**הסיסמה:** ${v}`, pw)],
      // I3, I4, M3
      ['a comma inside the value', at((v) => `the password is ${v}`, () => fake.alnum(5) + ',' + fake.alnum(6))],
      ['three dots after the value', at((v) => `the password is ${v}...`, pw)],
      ['Hebrew, three dots after the value', at((v) => `הסיסמה היא ${v}...`, pw)],
      ['curly quotes', at((v) => `the password is ${LQ}${v}${RQ}`, pw)],
      ['Hebrew, curly quotes', at((v) => `הסיסמה היא ${LQ}${v}${RQ}`, pw)],
      ['Hebrew, gershayim', at((v) => `הסיסמה היא ${GERSHAYIM}${v}${GERSHAYIM}`, pw)],
      ['a bold value', at((v) => `the password is **${v}**`, pw)],
      ['Hebrew, a bold value', at((v) => `הסיסמה היא **${v}**`, pw)],
      // 12: human passwords that read as code
      ['joined by -', at((v) => `the password is ${v}`, dashed)],
      ['joined by a dot', at((v) => `the password is ${v}`, dotted)],
    ],
    miss: [
      ['prose: the password is wrong', () => 'the password is wrong'],
      ['English, no digit', () => 'my password is abcdefgh'],
      ['English, digits only', () => 'the password is 12345678'],
      ['pass to', () => 'pass to node22'],
      ['pin to', () => 'pin to v1.2.3a'],
      ['Hebrew token sentence', () => 'הטוקן של CF_API_Token3 פג'],
      ['Hebrew, the user name', () => 'הסיסמה של admin12ab'],
      ['Hebrew, no ASCII value', () => 'סיסמה חזקה עם 12 תווים'],
      ['Hebrew, digits only', () => 'הסיסמה היא 12345678'],
      ['the --password option (keyword source)', () => 'the --password option'],
      // C1: to someone, without a change word
      ['sent to a name', () => 'I sent the password to dana22'],
      ['sent to an address', () => 'send the password to user1@example.com'],
      ['to a host', () => 'the password to srv-01.example.com expired'],
      // I8: file and host names, encoding words
      ['a long host name', () => 'the password to app-01.customer.example.co.il was reset'],
      ['a file name', () => 'the password was backup-2024.tar.gz protected'],
      ['Hebrew, a host name', () => 'הסיסמה web01a.prod.example.com לא עובדת'],
      ['an encoding word', () => 'the password is sha256 hashed'],
      ['base64', () => 'password is base64 encoded'],
      ['utf8', () => 'password is utf8'],
      ['Hebrew, an encoding word', () => 'הסיסמה היא sha256 של המחרוזת'],
    ],
  },
  'say-secret': {
    hit: [
      ['the token is', at((v) => `the token is ${v}`, a40)],
      ['the API key is', at((v) => `the API key is ${v}`, a40)],
      ['the client secret is', at((v) => `the client secret is ${v}`, a32)],
      ['the global api key is 37 hex', at((v) => `the global api key is ${v}`, () => fake.hex(37))],
      ['with a qualifier and an adverb', at((v) => `the token for the API is now ${v}`, a40)],
      ['Hebrew token', at((v) => `הטוקן הוא ${v}`, a40)],
      ['Hebrew token with a colon', at((v) => `הטוקן: ${v}`, a40)],
      ['ה-token', at((v) => `ה-token הוא ${v}`, a40)],
      ['Hebrew key', at((v) => `המפתח הוא ${v}`, a40)],
      ['ה-API key', at((v) => `ה-API key הוא ${v}`, a40)],
      ['Hebrew secret with a colon', at((v) => `הסוד: ${v}`, a32)],
      ['token of the customer', at((v) => `token של הלקוח: ${v}`, a40)],
    ],
    miss: [
      ['a public key', () => `the public key is ${fake.b64(43)}=`],
      ['a state', () => 'the token is expired'],
      ['Hebrew, short without an operator', () => `הטוקן הוא ${fake.alnum(12)}`],
    ],
  },
  'bare-password': {
    hit: [
      ['password and a space', at((v) => `password ${v}`, pw)],
      ['in a line', at((v) => `the new password ${v} works now`, pw)],
      ['a capital', at((v) => `Password ${v}`, pw)],
      ['a tab and spaces', at((v) => `password\t  ${v}`, pw)],
      ['quoted', at((v) => `password "${v}"`, pw)],
      ['passwd', at((v) => `passwd ${v}`, pw)],
      ['passphrase', at((v) => `passphrase ${v}`, pw)],
      ['passcode', at((v) => `passcode ${v}`, pw)],
      ['pwd', at((v) => `pwd ${v}`, pw)],
      ['PW', at((v) => `PW ${v}`, pw)],
      ['after a full stop', at((v) => `it failed. password ${v}`, pw)],
    ],
    miss: [
      ['32 hex', () => `password ${fake.hex(32)}`],
      ['a UUID', () => `password ${fake.uuid()}`],
      ['64 hex', () => `password ${fake.hex(64)}`],
      ['the word glued to a name', () => `db-password ${pw()}`],
      ['the word inside a word', () => `mypassword ${pw()}`],
      ['pass', () => `pass ${pw()}`],
      ['pin', () => `pin ${pw()}`],
      ['a sign only at the end', () => 'password Welcomes!'],
      ['no digit and no sign', () => 'password abcdefghij'],
      // The ruling on the fuzz blocker: an unquoted run with a quote, a backtick or a brace is structure.
      ...['"', "'", '`', '{', '}'].map((c): Row<string> => [`unquoted with ${c}`, () => `password ${fake.alnum(5)}${c}${fake.alnum(5)}`]),
    ],
  },
  'typo-password': {
    hit: [
      ['a space', at((v) => `passworn ${v}`, pw)],
      ['a colon', at((v) => `pasword: ${v}`, pw)],
      ['equals', at((v) => `passwrod=${v}`, pw)],
      ['a sentence', at((v) => `the passowrd is ${v}`, pw)],
      ['with', at((v) => `log in with pasword ${v}`, pw)],
      ['using the', at((v) => `connect using the pssword ${v}`, pw)],
      ['in a name', at((v) => `db_pasword=${v}`, pw)],
      ['in a camelCase name', at((v) => `wifiPasswrod: ${v}`, pw)],
      ['a capital', at((v) => `Pasword: ${v}`, pw)],
      ['in JSON', at((v) => `{"pasword": "${v}"}`, pw)],
    ],
    miss: [
      ['a space then 32 hex', () => `passworn ${fake.hex(32)}`],
      ['a setting name', () => `pasword_reset: ${fake.alnum(12)}`],
      ['prose after the word', () => 'pasword reset link sent'],
      ['two edits away', () => `passport ${pw()}`],
      ['the word on the line before', () => `pasword\n${pw()}`],
    ],
  },
}

// Prose that a slot rule of Task 8 still masks (netcfg-enable and cli-flag). This task must
// not edit rules-slot.ts, so these rows check the keyword source alone.
const SLOT_PROSE = new Set(['prose: enable password authentication (keyword source)', 'the --password option (keyword source)'])

// Cloudflare IDs and hashes are never secrets.
const IDS_NOT_SECRETS: Array<Row<string>> = [
  ['zone_id', () => `zone_id: ${fake.hex(32)}`],
  ['account_id', () => `account_id: ${fake.hex(32)}`],
  ['account ID in JSON', () => `{"account_id": "${fake.hex(32)}", "zone_id": "${fake.hex(32)}"}`],
]

test('the rule ids are exactly the brief list, and every id has rows to find and rows to miss', () => {
  expect(Object.keys(ROWS).sort()).toEqual([...IDS].sort())
  expect(IDS.filter((id) => (ROWS[id]?.hit.length ?? 0) === 0 || (ROWS[id]?.miss.length ?? 0) === 0)).toEqual([])
})
test('every hit row is found with its rule id and its exact value, in every one of 40 draws', { timeoutMs: 30_000 }, () => {
  for (const id of IDS) for (const [label, make] of ROWS[id]!.hit) for (let i = 0; i < DRAWS; i++) expectHit(id, label, make())
})
test('every near miss gives no finding at all', { timeoutMs: 30_000 }, () => {
  for (const id of IDS) {
    for (const [label, make] of ROWS[id]!.miss) {
      if (SLOT_PROSE.has(label)) continue
      for (let i = 0; i < DRAWS; i++) expectNone(id, label, make())
    }
  }
})
test('prose that a slot rule still masks gives no keyword finding', () => {
  for (const id of IDS) {
    for (const [label, make] of ROWS[id]!.miss) {
      if (!SLOT_PROSE.has(label)) continue
      const t = make()
      expect({ label, rules: keywordFindings(t).map((x) => x.rule), fromScan: scan(t, CTX).filter((x) => IDS.includes(x.rule)).length }).toEqual({ label, rules: [], fromScan: 0 })
    }
  }
})
test('Cloudflare account and zone IDs give no finding', () => {
  for (const [label, make] of IDS_NOT_SECRETS) expectNone('ids', label, make())
})
test('the TunnelSecret is the only finding of a credentials file: AccountTag and TunnelID stay out', () => {
  for (let i = 0; i < DRAWS; i++) {
    const tag = fake.hex(32), secret = fake.b64(43) + '=', id = fake.uuid()
    const t = `{"AccountTag":"${tag}","TunnelSecret":"${secret}","TunnelID":"${id}"}`
    const f = scan(t, CTX), s = t.indexOf(secret)
    const outside = (needle: string) => f.every((x) => x.end <= t.indexOf(needle) || x.start >= t.indexOf(needle) + needle.length)
    expect({ spans: f.map((x) => [x.rule, x.start, x.end]), tagOut: outside(tag), idOut: outside(id) })
      .toEqual({ spans: [['assign-secret', s, s + secret.length]], tagOut: true, idOut: true })
  }
})
test('every keyword finding is suspected, asks for no toast and carries its own slug and type', () => {
  for (const id of IDS) {
    for (const [label, make] of ROWS[id]!.hit) {
      for (const x of keywordFindings(make().text)) {
        expect({ label, rule: x.rule, meta: [x.slug, x.type, x.tier, x.notify], reason: x.reason.length > 0 })
          .toEqual({ label, rule: id, meta: [...META[id]!, 'suspected', false], reason: true })
      }
    }
  }
})

// ---------- a value in the form of a hash ----------

// v: the value. id: an ID that stands beside it.
type Hashed = Array<[string, (v: string, id: string) => string]>
const HASHES = [32, 40, 64, 96, 128]
const table = (...rows: string[][]): string => rows.map((r) => `| ${r.join(' | ')} |`).join('\n')
const RULED = '\n+-----+-----+\n'
// Where the words in front of the value say that it is a secret.
const NO_ID: Hashed = [
  ['an answer of an API', (v, id) => `{"client_id":"${id}.access","client_secret":"${v}","name":"ci"}`],
  ['JSON in a string', (v) => JSON.stringify({ text: JSON.stringify({ client_secret: v }) })],
  ['a file of rclone', (v, id) => `access_key_id = ${id}\nsecret_access_key = ${v}\n`],
  ['variables', (v, id) => `AWS_ACCESS_KEY_ID=${id}\nexport AWS_SECRET_ACCESS_KEY="${v}"`],
  ['a variable of PowerShell', (v) => `$env:SIGNING_SECRET = '${v}'`],
  ['YAML', (v, id) => `  account_id: ${id}\n  api_key: ${v}`],
  ['a label of three words', (v, id) => `Access Key ID: ${id}\nSecret Access Key: ${v}`],
  ['a label with a token', (v) => `API Token: ${v}`],
  ['a label in bold', (v) => `**API key:** ${v}`],
  ['a label in Hebrew', (v) => `סיסמה: ${v}`],
  ['code', (v) => `const clientSecret = '${v}'`],
  ['a default in code', (v) => `process.env.API_KEY || "${v}"`],
  ['getenv', (v) => `os.getenv("API_SECRET", "${v}")`],
  ['a comparison', (v) => `if (clientSecret === "${v}") {`],
  ['an element', (v) => `<ClientSecret>${v}</ClientSecret>`],
  ['a name and its value', (v) => `<add key="ClientSecret" value="${v}" />`],
  ['a variable of Terraform', (v) => `variable "client_secret" { default = "${v}" }`],
  ['a table of values', (v, id) => table(['Name', 'Value'], ['---', '---'], ['client_id', id], ['client_secret', v])],
  ['a table of values of a terminal', (v) => [table(['Name', 'Value']), table(['api_secret', v])].join(RULED)],
  ['a table of values behind an empty line', (v) => `\n${table(['Name', '**Value**', 'Since'], ['---', '---', '---'], ['API secret', v, '2026'])}`],
  ['a sentence', (v) => `the client secret is ${v}`],
  ['a sentence on a key', (v) => `Your API key is ${v}`],
  ['a sentence with three words', (v) => `the secret access key is ${v}`],
  ['a sentence on a password', (v) => `the password is ${v}`],
  ['a sentence in Hebrew', (v) => `הסוד הוא ${v}`],
  ['a misspelled password', (v) => `pasword: ${v}`],
]
// Where an ID or a hash stands as well, or something that everybody may see.
const MAY_BE_ID: Hashed = [
  ['a token alone', (v) => `token: ${v}`], ['a token alone in JSON', (v) => `{"token":"${v}"}`], ['a label of a token alone', (v) => `Token: ${v}`],
  ['the beacon of a page', (v) => `<script defer src='https://static.cloudflareinsights.com/beacon.min.js' data-cf-beacon='{"token": "${v}"}'></script>`],
  ['Web Analytics', (v, id) => `{"site_tag":"${id}","site_token":"${v}"}`],
  ['the ID of a pair', (v) => `access_key = ${v}`], ['a label of the ID of a pair', (v) => `Access Key: ${v}`],
  ['the next page', (v) => `"nextPageToken": "${v}"`],
  ['a field of a form', (v) => `<input type="hidden" name="csrf_token" value="${v}">`],
  ['the hash that Helm makes of a secret', (v) => `        checksum/secret: ${v}`],
  ['a hash that says so', (v) => `"api_key_sha256": "${v}"`],
  ['the secrets of a store', (v, id) => `[{"id":"${v}","store_id":"${id}","name":"MY_API_TOKEN","status":"active"}]`],
  ['a table of secrets and their IDs', (v, id) => table(['Name', 'ID', 'Store ID'], ['---', '---', '---'], ['MY_API_TOKEN', v, id])],
  ['such a table of a terminal', (v) => [table(['name', 'id']), table(['my_api_token', v])].join(RULED)],
  ['a table of hashes', (v) => table(['Secret', 'SHA256'], ['---', '---'], ['client_secret', v])],
  ['a row without its head', (v) => table(['client_secret', v])],
  ['a table behind one of values', (v) => `${table(['Name', 'Value'], ['region', 'eu'])}\n\n${table(['Name', 'ID'], ['api_secret', v])}`],
  ['the value of the next name', (v) => `[{"name":"API_SECRET","type":"secret_text"},{"name":"BUILD","type":"plain_text","text":"${v}"}]`],
  ['the value of the next element', (v) => `<add key="ClientSecret" /><add key="Commit" value="${v}" />`],
  ['a link', (v) => `https://api.example.com/x?a=1&client_secret=${v}`],
  ['a sentence on a token', (v) => `the token is ${v}`], ['a sentence on a key alone', (v) => `the key is ${v}`], ['a sentence on the ID of a pair', (v) => `the access key is ${v}`],
  ['a sentence in Hebrew on a token', (v) => `הטוקן הוא ${v}`], ['a sentence in Hebrew on a key', (v) => `המפתח הוא ${v}`],
]

test('a value in the form of a hash says when the words in front of it stand before no ID, and no other value says it', () => {
  for (const size of HASHES) for (const cased of [(v: string) => v, (v: string) => v.toUpperCase()]) {
    const id = fake.hex(32)
    for (const [label, text] of NO_ID) {
      const v = cased(fake.hex(size)), t = text(v, id), s = t.indexOf(v)
      expect([label, size, keywordFindings(t).map((f) => [f.start === s, f.end === s + size, f.isNoId])]).toEqual([label, size, [[true, true, true]]])
    }
    for (const [label, text] of MAY_BE_ID) {
      const t = text(cased(fake.hex(size)), id)
      expect([label, size, keywordFindings(t).filter((f) => 'isNoId' in f).length]).toEqual([label, size, 0])
    }
  }
  for (const [label, text] of NO_ID) for (const v of [pw(), fake.uuid(), fake.hex(16), fake.hex(37), a40()]) {
    expect([label, v.length, keywordFindings(text(v, fake.hex(32))).filter((f) => 'isNoId' in f).length]).toEqual([label, v.length, 0])
  }
})
test('a signing key of 40 may be the fingerprint by which git names one, and of another length it is a secret', () => {
  for (const size of HASHES) for (const text of [(v: string) => `user.signingkey=${v}`, (v: string) => `SIGNING_KEY=${v}`, (v: string) => `Signing Key: ${v}`, (v: string) => `the signing key is ${v}`]) {
    expect([size, keywordFindings(text(fake.hex(size))).map((f) => f.isNoId)]).toEqual([size, [size === 40 ? undefined : true]])
  }
})

// ---------- interplay with the earlier sources ----------

test('a slot rule wins over a keyword rule on the same value', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw(), t = `mytool --password=${v}`, s = t.indexOf(v)
    expect(keywordFindings(t).map((x) => [x.rule, x.start, x.end])).toEqual([['assign-password', s, t.length]])
    expect(scan(t, CTX).map((x) => [x.rule, x.start, x.end])).toEqual([['cli-flag', s, t.length]])
  }
})
test('a catalog token under a secret name is one finding of the prefix rule', () => {
  const v = fake.token('ghp_', 36), t = `GITHUB_TOKEN=${v}`
  expect(scan(t, CTX).map((x) => [x.rule, x.start, x.end])).toEqual([['github-token', t.indexOf(v), t.length]])
})
test('a known value under a password name is one known-value finding', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw(), t = `DB_PASSWORD=${v}`, k = new KnownValues()
    k.add('DB_PASSWORD', v)
    expect(scan(t, { door: 'typed', known: k }).map((x) => [x.rule, x.start, x.end])).toEqual([['known-value', t.indexOf(v), t.length]])
  }
})
test('no keyword finding crosses a line break: every hit row on its own line, and quotes left open over a break', () => {
  for (let i = 0; i < DRAWS; i++) {
    const rows = IDS.flatMap((id) => ROWS[id]!.hit.map(([, make]) => make().text))
    const open = [`token: "${fake.alnum(10)}`, `${fake.alnum(10)}"`, `password: '${pw()}`, `${pw()}'`]
    const t = [...rows, ...open].join('\n')
    const crossing = keywordFindings(t).filter((x) => t.slice(x.start, x.end).includes('\n'))
    expect({ n: crossing.length, rules: crossing.map((x) => x.rule) }).toEqual({ n: 0, rules: [] })
  }
})

// ---------- URL parameters (review I2), through scan ----------

// Each finding as its span relative to the planted value: [0, 0] is the exact value.
const around = (t: string, v: string) => scan(t, CTX).map((x) => [x.start - t.indexOf(v), x.end - t.indexOf(v) - v.length])

test('a secret URL parameter ends at & and at a fragment: the span is the value alone', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = fake.alnum(32), p = pw()
    expect({ row: 'token then two parameters', f: around(`GET /api?token=${v}&page=2&limit=50`, v) }).toEqual({ row: 'token then two parameters', f: [[0, 0]] })
    expect({ row: 'api_key then a parameter and HTTP', f: around(`GET /x?api_key=${v}&zone=abc HTTP/1.1`, v) }).toEqual({ row: 'api_key then a parameter and HTTP', f: [[0, 0]] })
    expect({ row: 'a curl form body', f: around(`curl -d "user=admin&password=${p}&remember=1"`, p) }).toEqual({ row: 'a curl form body', f: [[0, 0]] })
    expect({ row: 'a fragment', f: around(`https://app.example.com/cb?access_token=${v}#state=1`, v) }).toEqual({ row: 'a fragment', f: [[0, 0]] })
  }
})
test('an account ID after a secret URL parameter stays outside every finding', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = fake.alnum(32), id = fake.hex(32), t = `GET /client/v4?api_key=${v}&account_id=${id}&page=2`
    const s = t.indexOf(id), f = scan(t, CTX)
    expect({ idOut: f.every((x) => x.end <= s || x.start >= s + id.length), exact: around(t, v) }).toEqual({ idOut: true, exact: [[0, 0]] })
  }
})
test('of an R2 presigned URL only the signature is masked', () => {
  for (let i = 0; i < DRAWS; i++) {
    const sig = fake.hex(64)
    const t =
      `https://acct.r2.cloudflarestorage.com/bucket/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=${fake.hex(32)}%2F20261217%2Fauto%2Fs3%2Faws4_request` +
      `&X-Amz-Date=20261217T000000Z&X-Amz-Expires=3600&X-Amz-SignedHeaders=host&X-Amz-Signature=${sig}`
    expect(around(t, sig)).toEqual([[0, 0]])
  }
})
test('of a JWT in a token parameter only its signature is masked', () => {
  for (let i = 0; i < DRAWS; i++) {
    const j = fake.jwt(), t = `https://app.example.com/cb?token=${j.token}&state=abc`
    expect(around(t, j.signature)).toEqual([[0, 0]])
  }
})
test('Shield\'s own placeholder in a URL parameter gives no finding', () => {
  expect(scan('?token=<SECRET:url-query-secret#1>&a=1', CTX).map((x) => x.rule)).toEqual([])
})
// Dense with findings, so no time bound here (see speed below).
test('a megabyte of short token parameters gives short findings, never one of a megabyte', { timeoutMs: 30_000 }, () => {
  const f = scan('?token=abcdef1&'.repeat(Math.ceil(1_000_000 / 15)), CTX)
  expect(f.reduce((n, x) => Math.max(n, x.end - x.start), 0) <= 7).toBe(true)
})

// ---------- speed ----------

// The bound is an order of magnitude (constraints: timing assertions). The 300 ms budget is
// measured apart. One test per input, so a loaded machine cannot push several inputs past the
// runner's own time limit for a single test. A megabyte dense with findings (45,000 of them)
// is measured in the task report, not asserted here: its cost is linear but per finding, in
// the value tests and in the shared resolver, and a loaded machine would push it past the
// bound at random.
const mb = (unit: string) => unit.repeat(Math.ceil(1_000_000 / unit.length))
for (const unit of ['password=', 'הסיסמה היא ', 'key=key', 'token:"', 'the password is ', 'הסיסמה של ', 'a=', 'the password for the lab is ']) {
  test(`one megabyte of ${JSON.stringify(unit)} scans in an order-of-magnitude bound`, { timeoutMs: 30_000 }, () => {
    const big = mb(unit), cal = calibrate(), t0 = Date.now()
    scan(big, CTX)
    expect(within(Date.now() - t0, 1500, cal)).toBe(true)
  })
}

// ---------- final review C2: a secret name inside the value of a secret-named outer key ----------

// The findings that touch the planted value: exactly one, with the value's own span. A failure
// shows rule ids, spans relative to the value and lengths, never the value.
function expectInner(label: string, t: string, v: string): void {
  const s = t.indexOf(v), e = s + v.length
  const touching = scan(t, CTX).filter((x) => x.start < e && x.end > s)
  expect({ label, f: touching.map((x) => [x.rule, x.start - s, x.end - e]), n: v.length })
    .toEqual({ label, f: touching.length === 1 ? [[touching[0]!.rule, 0, 0]] : [['one finding', 0, 0]], n: v.length })
}
const NESTED: Array<[label: string, text: (v: string) => string, make: () => string]> = [
  ['JSON credentials then password', (v) => `{"credentials": {"password": "${v}"}}`, pw],
  ['minified JSON credentials then password', (v) => `{"credentials":{"password":"${v}"}}`, pw],
  ['JSON secrets then api_token', (v) => `{"secrets": {"api_token": "${v}"}}`, a32],
  ['a Python dict under secrets', (v) => `secrets = {"api_key": "${v}", "region": "eu"}`, a32],
  ['single quotes under credentials', (v) => `credentials = {'password': '${v}'}`, pw],
  ['an env line that holds JSON', (v) => `SECRETS={"token":"${v}"}`, a32],
  ['a docker env flag that holds JSON', (v) => `-e CREDENTIALS={"password":"${v}"}`, pw],
  ['a curl body', (v) => `curl -d '{"credentials":{"password":"${v}"}}' https://h/x`, pw],
  ['password then JSON with password', (v) => `password: {"password":"${v}"}`, pw],
  ['token then a list of objects', (v) => `token: [{"password": "${v}"}]`, pw],
  ['a JS object under secrets', (v) => `const secrets = {token: "${v}"}`, a32],
  ['YAML flow under credentials', (v) => `credentials: {password: ${v}}`, pw],
  ['a PowerShell hashtable under secrets', (v) => `$secrets = @{Password="${v}"}`, pw],
  ['API_KEY then api_key', (v) => `API_KEY: api_key: ${v}`, a32],
  ['token then password', (v) => `token = password: ${v}`, pw],
]
test('a secret under a secret-named outer key is found with its own span, in every one of 40 draws', { timeoutMs: 30_000 }, () => {
  for (const [label, text, make] of NESTED) {
    for (let i = 0; i < DRAWS; i++) {
      const v = make()
      expectInner(label, text(v), v)
    }
  }
})
test('an account ID under a secret-named outer key stays outside every finding', () => {
  for (let i = 0; i < DRAWS; i++) {
    const id = fake.hex(32), t = `{"credentials": {"account_id": "${id}"}}`, s = t.indexOf(id)
    expect(scan(t, CTX).every((x) => x.end <= s || x.start >= s + id.length)).toBe(true)
  }
})

// ---------- final review C1 and C2: crafted megabytes ----------

const LETTERS_401 = 'a'.repeat(401)
const CRAFTED: Array<[label: string, unit: string]> = [
  ['a comparison with an unclosed quote of 401 letters', '/password=="' + LETTERS_401],
  ['a comparison with a backtick and 201 commas', '>api_key!=`' + 'a,'.repeat(201)],
  ['a name and value pair with an unclosed quote of 401 letters', '/name="password"value="' + LETTERS_401],
  ['a minified comparison with a quote of 450 letters', 'if(e.password==="' + 'a'.repeat(450) + '"+f){g()}'],
  ['key inside key', 'key:{"key":'],
  ['secrets inside secrets', 'secrets:{"secrets":'],
  ['password after password', 'password=password='],
  ['hashtables before password', '@{@{@{password='],
]
for (const [label, unit] of CRAFTED) {
  test(`one megabyte of ${label} scans in an order-of-magnitude bound`, { timeoutMs: 30_000 }, () => {
    const big = mb(unit), cal = calibrate(), t0 = Date.now()
    scan(big, CTX)
    expect(within(Date.now() - t0, 1500, cal)).toBe(true)
  })
}

// ---------- follow-up: a quoted base64 value that reads as a name and = ----------

// Base64 with no + or / that ends in = and holds a password word between segments (xPw3y): the
// inner-name test must not take "<value>= for a quoted name and its operator.
const nameAndPad = () => word(20) + 'Pw3' + word(20) + '='
test('a quoted base64 value that ends in = and holds a secret word is the outer value, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = nameAndPad()
    expectInner('TunnelSecret in a credentials file', `{"AccountTag":"${fake.hex(32)}","TunnelSecret":"${v}","TunnelID":"${fake.uuid()}"}`, v)
    expectInner('a quoted api_key', `api_key: "${v}"`, v)
  }
})

// ---------- last round: structures at any depth, an unquoted value that ends in = ----------

const DEEP: Array<[label: string, text: (v: string) => string, make: () => string]> = [
  ['secrets, db, password', (v) => `{"secrets":{"db":{"password":"${v}"}}}`, pw],
  ['credentials, aws, secret_access_key', (v) => `{"credentials":{"aws":{"secret_access_key":"${v}"}}}`, a32],
  ['token, data, access_token', (v) => `{"token":{"data":{"access_token":"${v}"}}}`, a32],
  ['an env line with secrets, db, password', (v) => `SECRETS={"db":{"password":"${v}"}}`, pw],
  ['four levels, spaced', (v) => `{"secrets": {"prod": {"db": {"password": "${v}"}}}}`, pw],
  ['a hashtable two deep', (v) => `$secrets = @{Db = @{Password = "${v}"}}`, pw],
]
test('a secret at any depth under a secret-named outer key is found with its own span, 40 draws', { timeoutMs: 30_000 }, () => {
  for (const [label, text, make] of [...DEEP, ...NESTED]) {
    for (let i = 0; i < DRAWS; i++) {
      const v = make()
      expectInner(label, text(v), v)
    }
  }
})
test('an ID at any depth under a secret-named outer key gives nothing', () => {
  for (let i = 0; i < DRAWS; i++) {
    expectNone('ids', 'secrets, db, account_id', `{"secrets":{"db":{"account_id":"${fake.hex(32)}"}}}`)
    expectNone('ids', 'credentials, zone, id', `credentials: {zone: {id: ${fake.hex(32)}}}`)
  }
})
// The base64-like value that holds a password word between segments (xPw3y), with its padding.
const padded = (body: () => string) => () => body() + '='
const pwWord = () => word(10) + 'Pw3' + word(10)
const PADDED_ROWS: Array<[label: string, text: (v: string) => string]> = [
  ['an export then &&', (v) => `export API_SECRET=${v} && npm start`],
  ['a docker env flag then the image', (v) => `docker run -e SECRET_KEY=${v} image`],
  ['a key then a comment', (v) => `PrivateKey = ${v} # note`],
  ['a code span', (v) => `\`API_SECRET=${v}\``],
  ['a pair list', (v) => `api_key=${v}, region=eu`],
]
test('an unquoted value that ends in = with text after it is the outer value, 40 draws of two shapes', { timeoutMs: 30_000 }, () => {
  for (const [label, text] of PADDED_ROWS) {
    for (const [shape, make] of [['letters Pw3 letters', padded(pwWord)], ['alnum 31', padded(() => fake.alnum(31))]] as const) {
      for (let i = 0; i < DRAWS; i++) {
        const v = make()
        expectInner(`${label}, ${shape}`, text(v), v)
      }
    }
  }
})
test('a secret name and operator after a secret name is still the inner name', () => {
  for (let i = 0; i < DRAWS; i++) {
    const k = a32(), p = pw(), short = pw()
    expectInner('API_KEY then api_key', `API_KEY: api_key: ${k}`, k)
    expectInner('token then password', `token = password: ${p}`, p)
    expectInner('TOKEN then key, a long value', `TOKEN=key=${k}`, k)
    expectNone('assign-key', 'TOKEN then key, a short value', `TOKEN=key=${short}`)
  }
})
const LAST_MB: Array<[label: string, text: () => string]> = [
  ['secrets, db, k repeated', () => mb('secrets:{"db":{"k":')],
  ['one password then a, b, c repeated', () => 'password:' + mb('{"a":{"b":{"c":')],
]
for (const [label, make] of LAST_MB) {
  test(`one megabyte of ${label} scans in an order-of-magnitude bound`, { timeoutMs: 30_000 }, () => {
    const big = make(), cal = calibrate(), t0 = Date.now()
    scan(big, CTX)
    expect(within(Date.now() - t0, 1500, cal)).toBe(true)
  })
}
test('a quoted random value glued to an operator stays the outer value, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = word(10) + 'Pw3' + word(10) + fake.digits(1) + word(4)
    expectInner('an env assignment then =', `$env:CF_API_TOKEN = "${v}"=x`, v)
    expectInner('an env assignment then :', `$env:CF_API_TOKEN = "${v}": next`, v)
  }
})

// ---------- plan 2, Task 1C: & before a name ends a keyword run ----------

// A form body or a query string with no ? before the name: the run ends at & when a name= follows
// it. A & with no name= after it stays in the value. Fix round 1: only in a form body, so a name
// that starts its line (a config or environment line holds one value), a sentence and a table
// cell keep a value that holds &name= whole, and & before name: never ends the run.
const AMP_EXACT: Array<[label: string, text: (v: string) => string]> = [
  ['a curl body, secret then response', (v) => `curl -d "secret=${v}&response=${fake.alnum(20)}" https://h/x`],
  ['a curl body, client_secret then grant_type', (v) => `-d 'client_secret=${v}&grant_type=client_credentials'`],
  ['a form body, password then user', (v) => `body: password=${v}&user=admin`],
]
test('& before a name= ends the run: the value alone is found, 40 draws of two shapes', { timeoutMs: 30_000 }, () => {
  for (const [label, text] of AMP_EXACT) {
    for (const [shape, make] of [['password', pw], ['alnum 32', a32]] as const) {
      for (let i = 0; i < DRAWS; i++) {
        const v = make()
        expectInner(`${label}, ${shape}`, text(v), v)
      }
    }
  }
})
test('& with no name= after it stays in the value, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const amp = fake.alnum(5) + '&' + fake.alnum(6)
    expectInner('a password that holds &', `password=${amp}`, amp)
    const v = padded(pwWord)()
    expectInner('an export then &&', `API_SECRET=${v} && npm start`, v)
  }
})

// ---------- plan 2, Task 1C fix round 1: RUN_MAX is 65,536 ----------

// A long key under a secret name is found again: the bound keeps every read finite, it does not
// judge what a secret is. Each value is built at run time from random bytes or samples.ts.
const randomB64 = (bytes: number): string => {
  const b = crypto.getRandomValues(new Uint8Array(bytes))
  let s = ''
  for (const x of b) s += String.fromCharCode(x)
  return btoa(s)
}
const hexOf = (n: number): string => {
  let s = ''
  while (s.length < n) s += fake.hex(64)
  return s.slice(0, n)
}
const LONG_KEYS: Array<[label: string, make: () => string]> = [
  ['base64 of 3,200 random bytes (4,268 characters)', () => randomB64(3200)],
  ['base64 of 6,000 random bytes', () => randomB64(6000)],
  ['hex of 4,700 characters', () => hexOf(4700)],
]
test('a long key under a secret name is found, 5 draws each', { timeoutMs: 30_000 }, () => {
  for (const [label, make] of LONG_KEYS) {
    for (let i = 0; i < 5; i++) {
      const v = make()
      expectInner(label, `client_secret=${v}`, v)
    }
  }
})
// The edge of the bound at scan level: RUN_MAX characters are one finding, one more gives none.
// The value is alnum drawn at run time in pieces, so no prefix rule reads inside it.
const longAlnum = (n: number): string => {
  let s = ''
  while (s.length < n) s += fake.alnum(60)
  return s.slice(0, n)
}
// What touches the span of v in t: the rule, and the offsets of the finding from v.
const offsets = (t: string, v: string): Array<[string, number, number]> => {
  const s = t.indexOf(v), e = s + v.length
  return scan(t, CTX).filter((x) => x.start < e && x.end > s).map((x): [string, number, number] => [x.rule, x.start - s, x.end - e])
}
test('the bound at scan level: a run of 65,536 under api_secret= is found, 65,537 is not', { timeoutMs: 30_000 }, () => {
  for (let i = 0; i < 3; i++) {
    const at = longAlnum(65_536), over = longAlnum(65_537)
    expect(['65,536', offsets(`api_secret=${at}`, at)]).toEqual(['65,536', [['assign-secret', 0, 0]]])
    expect(['65,537', offsets(`api_secret=${over}`, over)]).toEqual(['65,537', []])
  }
})
// The quoted JSON form: a body over MAX_QUOTED falls back to a run from after the quote, and the
// run also holds the closing quote and brace. So its edge is 65,534: the run is the value, the
// quote and the brace. The brace is trimmed, the quote stays in the finding.
test('the bound in the quoted JSON form: 65,534 is found, 65,535 is not', { timeoutMs: 30_000 }, () => {
  for (let i = 0; i < 3; i++) {
    const at = longAlnum(65_534), over = longAlnum(65_535)
    expect(['65,534', offsets(`{"api_secret": "${at}"}`, at)]).toEqual(['65,534', [['assign-secret', 0, 1]]])
    expect(['65,535', offsets(`{"api_secret": "${over}"}`, over)]).toEqual(['65,535', []])
  }
})

// ---------- plan 2, Task 1C fix round 1: seams of the & rule ----------

// The URL parameter rule and the cookie rule own these lines. The keyword run's & rule does not
// move them: one finding, the value alone and the ID outside it, and the cookie as on base.
test('seams of the & rule: a URL with a zone ID, a cookie with a second pair, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const x = fake.alnum(40), id = fake.hex(32), j = fake.alnum(48)
    expect(['url', offsets(`https://h/cb?token=${x}&zone=${id}&page=2`, x)]).toEqual(['url', [['url-query-secret', 0, 0]]])
    const t = `https://h/cb?token=${x}&zone=${id}&page=2`, s = t.indexOf(id)
    expect(['url, the ID', scan(t, CTX).some((f) => f.start < s + id.length && f.end > s)]).toEqual(['url, the ID', false])
    expect(['cookie', offsets(`Cookie: sid=${j}&uid=5`, j)]).toEqual(['cookie', [['cookie-session', 0, 6]]])
  }
})

// ---------- plan 2, Task 1C fix round 1: an ID under an ID name is not the outer key's value ----------

// Whether a finding lies inside or overlaps the span of v, and whether findings cover all of it.
function touchAndCover(t: string, v: string): [touched: boolean, covered: boolean] {
  const s = t.indexOf(v), e = s + v.length, f = scan(t, CTX)
  const touched = f.some((x) => x.start < e && x.end > s)
  let covered = true
  for (let i = s; i < e && covered; i++) covered = f.some((x) => x.start <= i && i < x.end)
  return [touched, covered]
}
type IdRow = [label: string, text: (id: string, v: string) => string, id: () => string]
const ID_UNDER_ID_NAME: IdRow[] = [
  ['secret, tag, api_key', (id, v) => `secret: tag="${id}"; api_key="${v}"`, () => fake.hex(32)],
  ['token, zone_id, key', (id, v) => `token = zone_id="${id}", key="${v}"`, () => fake.hex(32)],
  ['credentials, id, password', (id, v) => `credentials = id:'${id}',password:'${v}'`, () => fake.uuid()],
  ['secret, zone_id, api_key, no quotes', (id, v) => `secret: zone_id=${id}, api_key=${v}`, () => fake.hex(32)],
  ['secret, tag, api_key, blanks around the operators', (id, v) => `secret: tag = "${id}"; api_key = "${v}"`, () => fake.hex(32)],
]
test('an ID under an ID name after a secret-named key: the ID is in no finding, the secret is found, 40 draws', { timeoutMs: 30_000 }, () => {
  for (const [label, text, make] of ID_UNDER_ID_NAME) {
    for (let i = 0; i < DRAWS; i++) {
      const id = make(), v = a32(), t = text(id, v)
      expect([label, touchAndCover(t, id)[0]]).toEqual([label, false])
      expectInner(label, t, v)
    }
  }
})
// The forms that must stay found: a secret under a neutral name, and the rows of the backed-out form.
const STAYS_FOUND: Array<[label: string, text: (v: string) => string, make: () => string]> = [
  ['secret, note', (v) => `secret: note="${v}"`, a32],
  ['secret, value, then an ID pair', (v) => `secret = value="${v}"; zoneId="${fake.hex(32)}"`, a32],
  ['password, hint', (v) => `password: hint="${v}"`, pw],
  ['token, data, 40 alnum', (v) => `token: data="${v}"`, a40],
  ['secret, value, 32 hex', (v) => `secret: value="${v}"`, () => fake.hex(32)],
  ['token, data, a UUID', (v) => `token: data="${v}"`, () => fake.uuid()],
  ['api_secret, hex, 64 hex', (v) => `api_secret: hex="${v}"`, () => fake.hex(64)],
  ['a curl body, then a header whose quote holds blanks', (v) => `curl -d "a=1&API_SECRET=${v}" -H "X: y"`, () => lettersPadName()],
  ['sh -c, a closing quote, then && echo', (v) => `sh -c "API_SECRET=${v}" && echo "done"`, () => lettersPadName()],
  ['an export then a quoted note', (v) => `export API_SECRET=${v} "note"`, () => lettersPadName()],
  ['a curl body, 31 alnum', (v) => `curl -d "a=1&API_SECRET=${v}" -H "X: y"`, () => fake.alnum(31)],
  ['API_KEY then api_key', (v) => `API_KEY: api_key: ${v}`, a32],
  ['token then password', (v) => `token = password: ${v}`, pw],
]
// Letters and =, drawn again while the letters are a secret name (see the bare inner-name rule).
function lettersPadName(): string {
  let v = word(24)
  while (secretNameKind(v) !== null) v = word(24)
  return v + '='
}
test('a secret under a neutral inner name stays found, 40 draws', { timeoutMs: 30_000 }, () => {
  for (const [label, text, make] of STAYS_FOUND) {
    for (let i = 0; i < DRAWS; i++) {
      const v = make()
      expect([label, touchAndCover(text(v), v)[1]]).toEqual([label, true])
    }
  }
})
// The accepted cost, pinned: an ID shape under an ID name is never a secret, whoever holds it.
// Not moved: a value that is no ID shape under an ID name stays masked.
test('the accepted cost of an ID under an ID name, and what it does not move, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const h32 = fake.hex(32), h64 = fake.hex(64), k = fake.hex(64)
    expect(['secret, id, 32 hex', touchAndCover(`secret: id="${h32}"`, h32)[0]]).toEqual(['secret, id, 32 hex', false])
    expect(['password, hash, 64 hex', touchAndCover(`password: hash=${h64}`, h64)[0]]).toEqual(['password, hash, 64 hex', false])
    const t = `credentials: access_key_id=${h32} secret_access_key=${k}`
    expect(['access_key_id and secret_access_key', touchAndCover(t, h32)[0], touchAndCover(t, k)[1]]).toEqual(['access_key_id and secret_access_key', false, true])
    const h37 = fake.hex(37), n40 = a40()
    expect(['secret, id, 37 hex', touchAndCover(`secret: id="${h37}"`, h37)[1]]).toEqual(['secret, id, 37 hex', true])
    expect(['api_key, id, 40 alnum', touchAndCover(`api_key: id=${n40}`, n40)[1]]).toEqual(['api_key, id, 40 alnum', true])
  }
})

// Fix round 1, commit A: a password that holds &w0rd= outside a form body is whole again.
const ampValue = (): string => fake.alnum(8) + '&w0rd=' + fake.alnum(6)
const AMP_WHOLE: Array<[label: string, text: (v: string) => string, make: () => string]> = [
  ['an env line at the line start', (v) => `DB_PASSWORD=${v}`, ampValue],
  ['an indented YAML line', (v) => `  password: ${v}`, ampValue],
  ['an export line', (v) => `export API_SECRET=${v}`, () => fake.alnum(8) + '&x=' + fake.alnum(9)],
  ['a PowerShell env line', (v) => `$env:DB_PASS = ${v}`, ampValue],
  ['a sentence', (v) => `the password is ${v}`, ampValue],
  ['a form body with &name: (a colon, not a form pair)', (v) => `curl -d "token=${v}"`, () => fake.alnum(8) + '&word:' + fake.alnum(6)],
  ['a table cell, password', (v) => `| Password | ${v} |`, () => pw() + '&user=admin'],
  ['a table cell, token', (v) => `| Token | ${v} |`, () => a32() + '&t=1'],
]
test('a value that holds &name= outside a form body is found whole, 40 draws', { timeoutMs: 30_000 }, () => {
  for (const [label, text, make] of AMP_WHOLE) {
    for (let i = 0; i < DRAWS; i++) {
      const v = make()
      expectInner(label, text(v), v)
    }
  }
})
// The accepted cost: in a form body a password that holds &word= cannot be told from the next pair.
test('the accepted cost: in a form body a password that holds &w0rd= gives its head, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const head = fake.alnum(8), t = `curl -d "password=${head}&w0rd=${fake.alnum(6)}"`
    expectInner('a form body, the head of the password', t, head)
  }
})

// ---------- version 5, Task 1: the space form and a misspelled word ----------

// The rule ids of the findings of a text, never a value.
const rulesOf = (t: string): string[] => scan(t, CTX).map((x) => x.rule)

test('the space form and the misspelled word carry their own rule ids', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw()
    expect([
      rulesOf(`password ${v}`),
      rulesOf(`passworn ${v}`),
      rulesOf(`pasword: ${v}`),
      rulesOf(`the passowrd is ${v}`),
      rulesOf(`password: ${v}`),
      rulesOf(`the password is ${v}`),
    ]).toEqual([['bare-password'], ['typo-password'], ['typo-password'], ['typo-password'], ['assign-password'], ['say-password']])
  }
})

test('ordinary text after the word password gives nothing', () => {
  const lines = [
    'password reset', "password manager's", 'password protected', 'password policy:', 'password (optional)',
    'password required!', 'password Welcome!', 'password abc1234', `password C:${BS}Users${BS}x1${BS}secret-file`,
    'password https://example.com/a1b2c3d4e5', 'password getPassword1()', 'pass node22abc to it', 'pin v1.2.3-rc1 today',
    'passwords abc', 'passport ab12cd34ef', '"Database password policy?"="Rotate every ninety days"',
    // Task 1 review: security prose after the word, then words of hashing and encoding
    'store the password PBKDF2-SHA256 hashed', 'the password base64-encoded in the header', 'password 2FA-enabled accounts only',
    'the pw 2FA-protected flow', 'password AES256-GCM encrypted', 'password TLSv1.2-only endpoint', 'password x86_64-linux builds',
    'password v2.3.1-beta release notes', 'password min_length=12 in the policy', 'password length>=12 chars', 'password rotation:90days',
    'password 12-characters-long minimum', 'password 1Password-managed vault', 'password 2024-12-20T10:00Z expiry',
    'password base64url encoded', 'password argon2id hashing', 'password sha256sum check', 'password hunter2ab',
  ]
  lines.forEach((t, i) => expect([i, rulesOf(t)]).toEqual([i, []]))
  // A password glued to JSON: no finding reaches over the ID.
  for (let i = 0; i < DRAWS; i++) {
    const id = fake.hex(32), t = `password ${pw()}{"credentials":{"account_id":"${id}"}}`, at = t.indexOf(id)
    expect([i, scan(t, CTX).some((x) => x.start < at + id.length && x.end > at)]).toEqual([i, false])
  }
})

test('the space form stays on its line', () => {
  for (let i = 0; i < DRAWS; i++) expect(rulesOf(`password\n${pw()}`)).toEqual([])
})

// Lowercase letters outside a-f, so no draw is a hex ID: g to z.
const lowerWord = (n: number) => fake.alnum(n).toLowerCase().replace(/[^g-z]/g, 'q')
// Three runs that read as a password by themselves, each fitting one clause of the space form
// and no other: a sign at its end, mixed case with no sign, 10 characters with exactly 3 digits.
const BY_ITSELF: Array<Row<string>> = [
  ['lowercase, digits and a sign', () => lowerWord(11) + fake.digits(6) + '!'],
  ['mixed case and a digit, no sign', () => 'K' + lowerWord(7) + fake.digits(1)],
  ['10 lowercase and digits, 3 of them digits', () => lowerWord(7) + fake.digits(3)],
]

test('the space form takes a run that reads as a password by itself', () => {
  for (const [label, make] of BY_ITSELF) for (let i = 0; i < DRAWS; i++) {
    const v = make()
    for (const [lead, rule] of [['password ', 'bare-password'], ['passworn ', 'typo-password']] as const) {
      const t = lead + v, f = scan(t, CTX)
      expect([label, rule, f.map((x) => x.rule), f.map((x) => x.value === v)]).toEqual([label, rule, [rule], [true]])
    }
  }
})

test('the space form takes a value at the end of a sentence', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw()
    for (const t of [`the new password ${v}.`, `password ${v}, then log in`]) {
      const f = scan(t, CTX), at = t.indexOf(v)
      expect([i, f.map((x) => [x.rule, x.start === at, x.end === at + v.length])]).toEqual([i, [['bare-password', true, true]]])
    }
  }
})

// Fix wave B3: a hash, cipher or encoding name, a + as the only sign, a ticket number in capitals.
test('the space form refuses a hash, cipher or encoding name, a + as its only sign and capitals with digits', () => {
  const lines = [
    'store the password Argon2id hashed', 'hash the password Bcrypt12 style', 'password PBKDF2WithHmacSHA256 is the JCA name',
    'password Base64URL encoding', 'require password 12+chars from now', 'reset password INC0012345 ticket',
    'the password `sha256sum` check', 'password `base64url` encoded', 'password Sha512Crypt hashing', 'password AES256gcm mode',
    'password Ed25519Key format', 'password ChaCha20poly1305 cipher', 'password Md5Hashed2 rows',
  ]
  lines.forEach((t, i) => expect([i, rulesOf(t)]).toEqual([i, []]))
})
// Correction: a short stem names a scheme only with a digit after it.
test('a password that starts like sha, aes, rsa or utf is still taken, the scheme with its digit is not', () => {
  const starts = [['Sha', 'lom'], ['Sha', 'ron'], ['Aes', 'op'], ['Rsa', 'mix'], ['Utf', 'user']].map((p) => p.join(''))
  for (let i = 0; i < DRAWS; i++) {
    for (const s of starts) expect([i, s, rulesOf(`password ${s}${fake.digits(4)}!`)]).toEqual([i, s, ['bare-password']])
  }
  const lines = ['password sha256sum check', 'password SHA512Crypt mode', 'password AES256GCM mode', 'password rsa2048key size', 'password utf8mb4x charset', 'password sha-256x hashing', 'password utf_16le text']
  lines.forEach((t, i) => expect([i, rulesOf(t)]).toEqual([i, []]))
})
// Second round: argon2, blake2 and chacha20 name a scheme only with no digit after them.
test('a first name and a year that start like Blake, Chacha or Argon are taken in all four leads, the schemes are not', () => {
  const names = [['Bla', 'ke'], ['Cha', 'cha'], ['Arg', 'on']].map((p) => p.join(''))
  for (let i = 0; i < DRAWS; i++) {
    for (const name of names) {
      const v = `${name}202${fake.digits(1)}`
      for (const [lead, rule] of [['password ', 'bare-password'], ['the new password ', 'bare-password'], ['pw ', 'bare-password'], ['passworn ', 'typo-password']] as const) {
        expect([i, name, lead, rulesOf(`${lead}${v}`)]).toEqual([i, name, lead, [rule]])
      }
    }
  }
  const lines = ['password Blake2b512 digest', 'password ChaCha20Poly1305 cipher', 'password Argon2id hashing', 'password blake2s256 sum', 'password argon2i2023 mode']
  lines.forEach((t, i) => expect([i, rulesOf(t)]).toEqual([i, []]))
})
test('the space form still takes each of its three clauses after the fix wave', () => {
  for (let i = 0; i < DRAWS; i++) {
    const sign = lowerWord(11) + fake.digits(6) + '!', mixed = 'K' + lowerWord(7) + fake.digits(1), ten = lowerWord(7) + fake.digits(3)
    expect([i, rulesOf(`password ${sign}`), rulesOf(`password ${mixed}`), rulesOf(`password ${ten}`)]).toEqual([i, ['bare-password'], ['bare-password'], ['bare-password']])
  }
})

// The Hebrew lead may still read the word spelled right (ה-password): only the new rules are asked.
test('a Hebrew letter glued before the word starts no space form', () => {
  const newer = (t: string) => keywordFindings(t).map((x) => x.rule).filter((r) => r === 'bare-password' || r === 'typo-password')
  for (let i = 0; i < DRAWS; i++) {
    const v = pw()
    expect([i, newer(`\u05D4password ${v}`), newer(`\u05D4pasword ${v}`)]).toEqual([i, [], []])
  }
})

// ---------- version 8, Task 3: a password with letters of any script ----------

const outsideAscii = (t: string, start: number, end: number): boolean => /[^\x00-\x7f]/.test(t.slice(start, end))

test('a secret or a key name does not take a value with letters outside ASCII', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = fake.scriptPassword('hebrew')
    for (const t of [`secret: ${v}`, `api_key=${v}`]) {
      expect([i, t.slice(0, 6), scan(t, CTX).filter((x) => outsideAscii(t, x.start, x.end)).map((x) => x.rule)]).toEqual([i, t.slice(0, 6), []])
    }
  }
})

test('the rule ids of a value with letters outside ASCII', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = fake.scriptPassword('cyrillic')
    const rows: Array<[lead: string, rule: string]> = [['password ', 'bare-password'], ['passwrod ', 'typo-password'], ['password: ', 'assign-password'], ['the password is ', 'say-password']]
    for (const [lead, rule] of rows) {
      const t = lead + v, f = scan(t, CTX)
      expect([i, lead, f.map((x) => [x.rule, x.value === v])]).toEqual([i, lead, [[rule, true]]])
    }
  }
})

// The Hebrew lead and verb of the forms, and the word after them: found whole, or no finding.
const HE_PWD_IS = 'הסיסמה היא '
const WALK_ROWS: Array<[label: string, make: () => string, found: boolean]> = [
  ['a Hebrew word of 4 letters and 2 digits', () => fake.letters('hebrew', 4) + fake.digits(2), true],
  ['the same with a sign between', () => fake.letters('hebrew', 4) + '!' + fake.digits(2), true],
  ['lamed, a Hebrew word of 3 letters and a digit', () => 'ל' + fake.letters('hebrew', 3) + fake.digits(1), true],
  ['bet and four digits', () => 'ב' + fake.digits(4), false],
  ['two prefix letters and a digit', () => 'וב' + fake.digits(1), false],
  ['lamed, a hyphen and an ASCII word with a digit (version 7 reads it so)', () => 'ל-' + lowerWord(4) + fake.digits(1), false],
  ['a Hebrew word of 5 letters and no digit', () => fake.letters('hebrew', 5), false],
  ['lamed, a digit, three Hebrew letters and a digit', () => 'ל' + fake.digits(1) + fake.letters('hebrew', 3) + fake.digits(1), true],
]

test('the walk: a Hebrew word that holds a digit, and what stays as it was', () => {
  for (const [label, make, found] of WALK_ROWS) for (let i = 0; i < DRAWS; i++) {
    const w = make(), t = HE_PWD_IS + w, at = t.indexOf(w)
    const f = scan(t, CTX).map((x) => [x.rule, x.start === at, x.end === at + w.length])
    expect([label, i, f]).toEqual([label, i, found ? [['say-password', true, true]] : []])
  }
})

// Pinned on b6b95da (version 7 reads it so): after a change word, ל, a hyphen and an escaped
// quote, the ASCII value is found whole.
test('the walk: ל, a hyphen, an escaped quote and an ASCII value after a change word', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw(), t = `שיניתי את הסיסמה ל-\\"${v}`, at = t.indexOf(v)
    expect([i, scan(t, CTX).map((x) => [x.rule, x.start === at, x.end === at + v.length])]).toEqual([i, [['say-password', true, true]]])
  }
})

// A password begun in English keeps its version 7 span before a plain word of another script
// glued after it, also when it ends in a sign. With a digit or a sign in the part of the other
// script, the whole run is the value.
test('a password that ends in a sign, with Hebrew letters glued after it, is found alone', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = pw() + '!', t = `הסיסמה היא ${v}${fake.letters('hebrew', 4)}`, at = t.indexOf(v)
    expect([i, scan(t, CTX).map((x) => [x.rule, x.start === at, x.end === at + v.length])]).toEqual([i, [['say-password', true, true]]])
  }
})

test('ASCII letters, Hebrew letters, two digits and a sign after the password is are one value', () => {
  for (let i = 0; i < DRAWS; i++) {
    const v = lowerWord(4) + fake.letters('hebrew', 4) + fake.digits(2) + '!', t = `the password is ${v}`, at = t.indexOf(v)
    expect([i, scan(t, CTX).map((x) => [x.rule, x.start === at, x.end === at + v.length])]).toEqual([i, [['say-password', true, true]]])
  }
})

// Pinned on b6b95da (version 7 finds each so): a prefixed Hebrew word with a number before the
// verb or the operator is a qualifier, and the value after it is found whole.
test('the walk: a qualifier with a number before the verb stays a qualifier', () => {
  const lines: Array<[label: string, text: (v: string) => string]> = [
    ['a room', (v) => `הסיסמה לחדר${fake.digits(1)} היא ${v}`],
    ['a server', (v) => `הסיסמה לשרת${fake.digits(2)} היא ${v}`],
    ['a version', (v) => `הסיסמה בגרסה${fake.digits(1)} היא ${v}`],
    ['a user and a colon', (v) => `הסיסמה למשתמש${fake.digits(1)}: ${v}`],
  ]
  for (const [label, text] of lines) for (let i = 0; i < DRAWS; i++) {
    const v = pw(), t = text(v), at = t.indexOf(v)
    expect([label, i, scan(t, CTX).map((x) => [x.rule, x.start === at, x.end === at + v.length])]).toEqual([label, i, [['say-password', true, true]]])
  }
})

// The fix wave of version 8 (rulings 8, 9, 16, 24 and 25). A word with a digit that the ל and ב
// branch walks past as a qualifier is put aside and judged when the walk ends, after version 7's
// walk, so the value version 7 finds after it is found exactly, for a password and for a token,
// and the qualifier is a finding of its own. After a change word, ל and a Hebrew value with a
// digit is the new value, and the ל is left out right after the lead or a change word.
const exactly = (t: string, v: string, rule: string): boolean => {
  const at = t.indexOf(v), f = scan(t, CTX)
  return f.length === 1 && f[0]!.rule === rule && f[0]!.start === at && f[0]!.end === at + v.length
}
const dg = (): string => fake.digits(1)
const hv = (): string => fake.scriptPassword('hebrew')
const QUALIFIED: Array<[label: string, text: (v: string) => string, value: () => string, rule: string]> = [
  ['the token for a server and the value', (v) => `הטוקן לשרת${dg()} ${v}`, a40, 'say-secret'],
  ['the token for a server, an owner and the verb', (v) => `הטוקן לשרת${dg()} של דני הוא ${v}`, a40, 'say-secret'],
  ['the English token for a server, a place and the verb', (v) => `ה-token לשרת${dg()} בענן הוא ${v}`, a40, 'say-secret'],
  ['the password is, ל and a Hebrew value', (v) => `הסיסמה היא ${v}`, () => 'ל' + hv(), 'say-password'],
  ['the password is, ב and a Hebrew value', (v) => `הסיסמה היא ${v}`, () => 'ב' + hv(), 'say-password'],
  ['I changed the password to, with a hyphen', (v) => `שיניתי את הסיסמה ל-${v}`, hv, 'say-password'],
  ['the password was changed to', (v) => `הסיסמה שונתה ל-${v}`, hv, 'say-password'],
  ['I replaced the password with', (v) => `החלפתי את הסיסמה ל-${v}`, hv, 'say-password'],
  ['I changed the password to, no hyphen, the value without its ל', (v) => `שיניתי את הסיסמה ל${v}`, hv, 'say-password'],
  ['the password was changed to, no hyphen, the value without its ל', (v) => `הסיסמה שונתה ל${v}`, hv, 'say-password'],
  ['a change word in the sentence before and the new password is: the value with its ל', (v) => `שיניתי את הסיסמה. הסיסמה החדשה היא ${v}`, () => 'ל' + hv(), 'say-password'],
]

test('the walk: one value after a Hebrew lead is found exactly, for a password and a token', () => {
  for (const [label, text, value, rule] of QUALIFIED) for (let i = 0; i < DRAWS; i++) {
    const v = value()
    expect([label, i, exactly(text(v), v, rule)]).toEqual([label, i, true])
  }
})

// A line in parts: text, and values each with the rule that must find it exactly. The findings
// must be those, in order, and no other.
type Marked = string | { value: string; rule: string }
function findsExactly(parts: Marked[]): boolean {
  let t = ''
  const want: Array<[number, number, string]> = []
  for (const part of parts) {
    if (typeof part === 'string') t += part
    else {
      want.push([t.length, t.length + part.value.length, part.rule])
      t += part.value
    }
  }
  const f = scan(t, CTX)
  return f.length === want.length && f.every((x, k) => x.start === want[k]![0] && x.end === want[k]![1] && x.rule === want[k]![2])
}
const said = (value: string): Marked => ({ value, rule: 'say-password' })
// A user name of 4 Hebrew letters and 2 digits whose first letter is not ל or ב: one that starts
// with either is walked past as a qualifier.
const userName = (): string => {
  for (;;) {
    const u = fake.letters('hebrew', 4) + fake.digits(2)
    if (u[0] !== 'ל' && u[0] !== 'ב') return u
  }
}
const TWO: Array<[label: string, parts: () => Marked[]]> = [
  ['a server, an owner and the verb', () => ['הסיסמה ', said(`לשרת${dg()}`), ' של דני היא ', said(pw())]],
  ['a server and a dash', () => ['הסיסמה ', said(`לשרת${dg()}`), ' - ', said(pw())]],
  ['a server and the value', () => ['הסיסמה ', said(`לשרת${dg()}`), ' ', said(pw())]],
  ['a version, a place and the verb', () => ['הסיסמה ', said(`בגרסה${dg()}`), ' בענן היא ', said(pw())]],
  // Version 7 finds the value after the comma exactly (34ee7f4), and so does the head. The head
  // also finds the qualifier, without the comma.
  ['a server and a comma', () => ['הסיסמה ', said(`לשרת${dg()}`), ', ', said(pw())]],
  ['a room, a change word and ל-', () => ['הסיסמה ', said(`לחדר${dg()}`), ' שונתה ל-', said(pw())]],
  ['I changed the password for a server to: the qualifier without its ל', () => ['שיניתי את הסיסמה ל', said(`שרת${dg()}`), ' ל-', said(pw())]],
  ['a user, a place and the verb', () => ['הסיסמה ', said(`למשתמש${dg()}`), ' בשרת היא ', said(pw())]],
  ['the password is ל and a value, and the token is', () => ['הסיסמה היא ', said('ל' + hv()), ' והטוקן הוא ', said(a40())]],
  ['the password is ב and a value, and the user is', () => ['הסיסמה היא ', said('ב' + hv()), ' והמשתמש הוא ', said(userName())]],
]

test('the walk: the qualifier put aside and the value after it are two findings, each exact', () => {
  for (const [label, parts] of TWO) for (let i = 0; i < DRAWS; i++) expect([label, i, findsExactly(parts())]).toEqual([label, i, true])
})

// A user name that starts with ל or ב is walked past as a qualifier, and only the value is found.
test('the walk: a user name that starts with ל or ב after the value is no finding', () => {
  for (const lead of ['ל', 'ב']) for (let i = 0; i < DRAWS; i++) {
    const u = lead + fake.letters('hebrew', 3) + fake.digits(2)
    expect([lead, i, findsExactly(['הסיסמה היא ', said('ב' + hv()), ` והמשתמש הוא ${u}`])]).toEqual([lead, i, true])
  }
})

// The fix wave of version 8 (ruling 26): an ID or a hash among the ASCII runs of a value of
// another script is no password, in the space form, a misspelled word, an assignment and a sentence.
test('a value of another script that holds an ID shape gives no finding', () => {
  const he3 = (): string => fake.letters('hebrew', 3)
  const lines: Array<[label: string, text: () => string]> = []
  for (const n of [32, 40, 16]) for (const sign of ['.', '/']) for (const lead of ['password ', 'passwrod ']) {
    lines.push([`${lead}${n} hex${sign}`, () => `${lead}${fake.hex(n)}${sign}${he3()}${dg()}`])
  }
  lines.push(
    ['password and ל glued to 32 hex', () => `password ל${fake.hex(32)}`],
    ['the password is and ל glued to 32 hex', () => `the password is ל${fake.hex(32)}`],
    ['the Hebrew word, ל, 32 hex, a full stop and letters', () => `הסיסמה ל${fake.hex(32)}.${he3()}`],
    ['password colon and ל glued to 32 hex', () => `password: ל${fake.hex(32)}`],
  )
  for (const [label, text] of lines) for (let i = 0; i < 20; i++) expect([label, i, scan(text(), CTX).length]).toEqual([label, i, 0])
})

// Ruling 30: a short run of digits or hex inside a value of another script is no ID.
test('a Hebrew value with 8 digits or 12 hex in a row is found whole', () => {
  const sign = (): string => '!@#%'[Number(fake.digits(1)) % 4]!
  const values: Array<[label: string, make: () => string]> = [
    ['8 digits', () => fake.letters('hebrew', 4) + fake.digits(8) + sign()],
    ['12 hex', () => fake.letters('hebrew', 4) + fake.hex(12) + sign()],
  ]
  for (const [label, make] of values) for (const [lead, rule] of [['password: ', 'assign-password'], ['password ', 'bare-password']] as const) {
    for (let i = 0; i < 20; i++) {
      const v = make()
      expect([label, lead, i, exactly(lead + v, v, rule)]).toEqual([label, lead, i, true])
    }
  }
})

// Pinned on the head of the fix wave: with no value after it, the qualifier with its number is
// the only candidate, and it is judged as the value, as the head before the fix wave judged it.
test('the walk: a qualifier with a number and no value after it is judged as the value', () => {
  for (let i = 0; i < DRAWS; i++) {
    const w = `לשרת${dg()}`
    expect([i, exactly(`הסיסמה ${w} לא עובדת`, w, 'say-password')]).toEqual([i, true])
  }
})

// The fix wave of version 8 (ruling 10 and finding C2): a numeric password with a word of another
// script glued after it is found. An extension is ASCII, so a full stop and Hebrew letters are no
// file name.
test('a numeric password with a full stop or a comma and Hebrew letters glued after it is covered', () => {
  const rows: Array<[label: string, text: (v: string) => string]> = [
    ['the word, a colon, a full stop and 2 to 4 letters', (v) => `סיסמה: ${v}.${fake.letters('hebrew', 2 + (Number(fake.digits(1)) % 3))}`],
    ['the password is, a colon, a full stop and 2 to 4 letters', (v) => `הסיסמה היא: ${v}.${fake.letters('hebrew', 2 + (Number(fake.digits(1)) % 3))}`],
    ['the word, a colon, a comma and 4 letters', (v) => `סיסמה: ${v},${fake.letters('hebrew', 4)}`],
  ]
  for (const [label, text] of rows) for (let i = 0; i < 20; i++) {
    const v = fake.digits(8), t = text(v), at = t.indexOf(v)
    expect([label, i, scan(t, CTX).some((x) => x.start <= at && x.end >= at + v.length)]).toEqual([label, i, true])
  }
})

// The fix wave of version 8 (ruling 14): in the space form a value judged by its class copy may
// hold a comma or a full stop, as a password typed on another keyboard layout does.
test('the space form takes a Hebrew value with a comma or a full stop inside it whole', () => {
  for (const sign of [',', '.']) for (let i = 0; i < DRAWS; i++) {
    const h = hv(), v = h.slice(0, 2) + sign + h.slice(3), t = `password ${v}`
    expect([sign, i, exactly(t, v, 'bare-password')]).toEqual([sign, i, true])
  }
})

// A 32 hex with Hebrew letters and a sign glued after it: version 7 reads the ID alone and
// refuses it, and no finding of the space form reaches over it now either.
test('the space form takes no ID with letters of another script glued after it', () => {
  for (const tail of ['!', '?']) for (let i = 0; i < DRAWS; i++) {
    const id = fake.hex(32)
    for (const lead of ['password ', 'passwrod ']) {
      const t = `${lead}${id}${fake.letters('hebrew', 4)}${tail}`, at = t.indexOf(id)
      expect([tail, lead, i, scan(t, CTX).some((x) => x.start < at + id.length && x.end > at)]).toEqual([tail, lead, i, false])
    }
  }
})

test('the English word and a bare space is judged by the space form alone', () => {
  for (let i = 0; i < DRAWS; i++) expect([i, rulesOf(`password ${fake.letters('hebrew', 4)}${fake.digits(2)}`)]).toEqual([i, []])
})

// Whether offset k falls between the two halves of a surrogate pair.
const insidePair = (t: string, k: number): boolean => k > 0 && k < t.length && /[\uD800-\uDBFF]/.test(t[k - 1]!) && /[\uDC00-\uDFFF]/.test(t[k]!)

test('no throw on any Unicode', () => {
  const values: Array<[label: string, make: () => string]> = [
    ['a lone surrogate', () => fake.letters('hebrew', 3) + '\uD800' + fake.digits(3)],
    ['U+10400 ten times', () => '\u{10400}'.repeat(10)],
    ['U+0301 two hundred times', () => 'a' + '\u0301'.repeat(200)],
    ['a Hebrew value with U+200F inside', () => fake.letters('hebrew', 4) + '\u200F' + fake.letters('hebrew', 2) + fake.digits(2) + '!'],
  ]
  for (const [label, make] of values) for (let i = 0; i < DRAWS; i++) {
    const t = 'password: ' + make()
    let threw = false, spans: boolean[] = []
    try {
      spans = scan(t, CTX).map((x) => x.start >= 0 && x.end <= t.length && x.start < x.end && !insidePair(t, x.start) && !insidePair(t, x.end))
    } catch {
      threw = true
    }
    expect([label, i, threw, spans.every((ok) => ok)]).toEqual([label, i, false, true])
  }
})

// ---------- the last round: version 7's search is the frame (ruling 31) ----------

// A line in three parts with the value in the middle, and the finding version 7 makes there: its
// rule, and its start and end relative to the value's (34ee7f4, 20 of 20 in the probe). The line
// must hold that finding, and every other finding must lie apart from it.
type FrameRow = [label: string, parts: () => [before: string, value: string, after: string], rule: string, fromStart: number, fromEnd: number]
const h32 = (): string => fake.hex(32)
const he = (n: number): string => fake.letters('hebrew', n)
const FRAME: FrameRow[] = [
  ['password colon, an arrow and 32 hex', () => ['password: ', pw(), '\u2192' + h32()], 'assign-password', 0, 0],
  ['the Hebrew password is, an arrow and 32 hex', () => ['הסיסמה היא ', pw(), '\u2192' + h32()], 'say-password', 0, 0],
  ['password colon, 2 Hebrew letters and 32 hex', () => ['password: ', pw(), he(2) + h32()], 'assign-password', 0, 0],
  ['password colon, an emoji and a UUID', () => ['password: ', pw(), '\u{1F44D}' + fake.uuid()], 'assign-password', 0, 0],
  ['password colon, an arrow and 16 digits', () => ['password: ', pw(), '\u2192' + fake.digits(16)], 'assign-password', 0, 0],
  ['password colon, a slash, 2 Hebrew letters, a slash and 32 hex', () => ['password: ', pw(), '/' + he(2) + '/' + h32()], 'assign-password', 0, 1],
  ['password colon, 8 digits, a comma, 3 Hebrew letters, a comma and 32 hex', () => ['password: ', fake.digits(8), ',' + he(3) + ',' + h32()], 'assign-password', 0, 0],
  ['password colon, 2 Hebrew letters, a colon and 32 hex', () => ['password: ', pw(), he(2) + ':' + h32()], 'assign-password', 0, 0],
  ['the space form, an arrow and 32 hex', () => ['password ', pw(), '\u2192' + h32()], 'bare-password', 0, 0],
  ['a misspelled word, an arrow and 32 hex', () => ['passwrod ', pw(), '\u2192' + h32()], 'typo-password', 0, 0],
  ['was changed to with ל, 2 Hebrew letters, a colon and 16 hex', () => ['הסיסמה שונתה ל', pw(), he(2) + ':' + fake.hex(16)], 'say-password', 0, 0],
  ['the Hebrew password is, Hebrew letters, a digit and .txt', () => ['הסיסמה היא ', pw(), he(3) + fake.digits(1) + '.txt'], 'say-password', 0, 0],
  ['password colon, two asterisks, a combining mark and a key armor line', () => ['password: ', pw(), '**\u0301-----BEGIN PRIVATE KEY-----'], 'assign-password', 0, 2],
  ['a name glued behind a Hebrew word: the token', () => [`password: ${he(5)}|token: `, a40(), ''], 'assign-secret', 0, 0],
  ['password colon, 32 hex, 3 Hebrew letters and a digit', () => ['password: ', h32(), he(3) + fake.digits(1)], 'assign-password', 0, 0],
]

test("version 7's finding is made again when the wide value is refused or a name stands inside it", () => {
  for (const [label, parts, rule, fromStart, fromEnd] of FRAME) for (let i = 0; i < 20; i++) {
    const [before, v, after] = parts(), t = before + v + after, at = before.length
    const f = scan(t, CTX), s = at + fromStart, e = at + v.length + fromEnd
    const hit = f.some((x) => x.rule === rule && x.start === s && x.end === e)
    const apart = f.every((x) => (x.start === s && x.end === e) || x.end <= s || x.start >= e)
    expect([label, i, hit, apart]).toEqual([label, i, true, true])
  }
})

// Ruling 33: the word put aside is not judged when the walk found a value inside its token.
test('ל glued to a password with a Hebrew word glued behind it: the password exactly, and again when it stands alone', () => {
  const lines: Array<[label: string, text: (v: string) => string]> = [
    ['after an owner, with a comma', (v) => `שיניתי את הסיסמה של דני ל${v},${he(4)}`],
    ['after an owner and the new, with a semicolon', (v) => `שיניתי את הסיסמה של דני החדשה ל${v};${he(4)}`],
  ]
  for (const [label, text] of lines) for (let i = 0; i < 20; i++) {
    const v = pw()
    expect([label, i, exactly(text(v), v, 'say-password')]).toEqual([label, i, true])
  }
})

// The combination texts whose secrets an earlier commit of version 8 lost against version 7. Per
// seed, the indexes in the draw's secrets list that version 7 (34ee7f4) covers whole in every one
// of 40 draws: each lies inside the head's findings, 40 draws of each seed.
// The other secrets of those texts are missed by every version (version 7, 928742e and the head)
// and are not this version's subject.
const V7_COVERS: ReadonlyArray<[seed: number, indexes: readonly number[]]> = [
  [126347, [0, 2]], [132897, [0, 1]], [524345, [0, 1, 2, 3]], [534782, [0, 2]],
  [17120, [0, 1, 2]], [502489, [0, 1]], [35643, [1, 2]], [555211, [0, 1, 2, 3]],
]
// Seed 534782 holds a WireGuard key at index 1, which version 7 covers only when it does not start
// with / (a base64 key that starts with / and holds another / reads as a path), about 994 of 1,000
// draws. It is pinned by its fragment, the value after "PrivateKey = ", when it does not start with /.
// The values come from a seed too, the number of the draw, so the test says the same in every run. One key in a few
// thousand draws is missed for the same reason where the list above holds it, by version 8 as well: that of seed 35643
// at index 2, in draw 549.
const WG_SEED = 534782
const coveredIn = (t: string, v: string, f: ReadonlyArray<{ start: number; end: number }>): boolean => {
  const at = t.indexOf(v)
  for (let k = at; k < at + v.length; k++) if (!f.some((x) => x.start <= k && k < x.end)) return false
  return true
}

test('the combination texts of the re-review: every secret version 7 covers lies inside the findings', () => {
  for (const [seed, indexes] of V7_COVERS) for (let i = 1; i <= 40; i++) {
    const d = drawn(seeded(i), () => comboText(seeded(seed))), f = scan(d.text, CTX)
    const held = indexes.every((k) => coveredIn(d.text, d.secrets[k]!, f))
    expect([seed, i, held]).toEqual([seed, i, true])
    if (seed !== WG_SEED) continue
    const m = /PrivateKey = (\S+)/.exec(d.text), key = m === null ? '' : d.secrets.find((v) => m[1]!.startsWith(v)) ?? ''
    expect([seed, i, key !== '', key.startsWith('/') || coveredIn(d.text, key, f)]).toEqual([seed, i, true, true])
  }
})
