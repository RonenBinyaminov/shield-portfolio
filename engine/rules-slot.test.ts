import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { isPublicByDesign } from './exclusions'
import { KnownValues } from './known'
import { keywordFindings } from './rules-keyword'
import { cookieAndQueryFindings, SLOT_RULES } from './rules-slot'
import { fake } from './samples'
import { scan, scanWith, SOURCES, type ScanContext } from './scan'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
// The rows test the slot sources: every source but the keyword rules, which run last and
// whose findings are not this file's subject.
const NO_KEYWORD = SOURCES.filter((s) => !('run' in s) || s.run !== keywordFindings)
const scanSlot = (t: string) => scanWith(t, CTX, NO_KEYWORD)
type Hit = { text: string; value: string }
// Every hit row is drawn this many times: fake.password() holds one of four symbols at random.
const DRAWS = 40
const BS = '\\'
const N = BS + 'n', RN = BS + 'r' + BS + 'n'
const ESC = '\x1b'
const pw = () => fake.password()
const a40 = () => fake.alnum(40)
const h37 = () => fake.hex(37)
// A password that starts with $ and has a symbol after the name: a value, not a variable.
const dollar = () => '$' + fake.alnum(6) + '!' + fake.alnum(5)
// A value of lowercase letters only.
const lower = () => fake.alnum(10).toLowerCase().replace(/[0-9]/g, 'q')
// Two or three words: a passphrase.
const words = (n: number) => () => Array.from({ length: n }, () => fake.alnum(6)).join(' ')
// Cisco type 7 and type 5, Junos $9$.
const t7 = () => '0' + fake.hex(20).toUpperCase()
const t5 = () => '$1$' + fake.alnum(4) + '$' + fake.alnum(22)
const j9 = () => '$9$' + fake.alnum(30)
// A cookie value: base64url with a hyphen inside, so a draw never looks like a variable name (Abc_Def).
const ck = (n: number) => () => fake.b64url(n - 22) + '-' + fake.alnum(21)
// A draw that is public by design is drawn again: fake.alnum(24) starts with 0x4 about once in
// 240,000 draws, the shape of a Turnstile site key, which is rightly never a finding.
const at = (text: (v: string) => string, make: () => string) => (): Hit => {
  let value = make()
  while (isPublicByDesign(value)) value = make()
  return { text: text(value), value }
}

// What a failure shows: rule ids, spans, lengths and booleans, never a value.
function expectHit(id: string, row: number, h: Hit): void {
  const f = scanSlot(h.text)
  expect({
    id, row,
    rules: f.map((x) => x.rule),
    lengths: f.map((x) => x.value.length),
    exact: f[0]?.value === h.value,
    meta: f.map((x) => [x.slug === x.rule, x.tier, x.notify]),
    clean: f.every((x) => !x.type.includes(x.value) && !x.reason.includes(x.value) && !x.slug.includes(x.value)),
  }).toEqual({ id, row, rules: [id], lengths: [h.value.length], exact: true, meta: [[true, 'likely', false]], clean: true })
}
function expectNone(id: string, row: number, t: string): void {
  const f = scanSlot(t)
  expect({ id, row, rules: f.map((x) => x.rule), spans: f.map((x) => [x.start, x.end]) }).toEqual({ id, row, rules: [], spans: [] })
}

// The 14 Authorization schemes of the review that were not on the first list.
const SCHEMES = ['SSWS', 'GenieKey', 'Key', 'key', 'DSN', 'PVEAPIToken', 'Custom', 'MAC', 'JWT', 'AccessKey', 'Client-ID', 'ApiToken', 'Klaviyo-API-Key', 'Zoho-oauthtoken']
// The 30 PowerShell parameters of the review, and two more.
const PARAMS = [
  '-CloudflareApiToken', '-CfApiToken', '-NewPassword', '-OldPassword', '-AccountPassword', '-DomainPassword', '-SqlPassword', '-CertificatePassword',
  '-PfxPassword', '-KeyPassword', '-PlainPassword', '-SmtpPassword', '-LocalAdminPassword', '-SharedSecret', '-WebhookSecret', '-JwtSecret',
  '-ApplicationSecret', '-GithubToken', '-SlackToken', '-RegistrationToken', '-IdToken', '-SecurityToken', '-PersonalAccessToken',
  '-ServicePrincipalKey', '-StorageAccountKey', '-SubscriptionKey', '-PrimaryKey', '-PreSharedKey', '-SharedKey', '-EncryptionKey',
  '-SecretValue', '-ServicePrincipalSecret',
]
// The last characters a quoted value may end in and still be whole.
const ENDINGS = [')', ']', '}', ';', ':', ',', '.', '>', BS]

// For EVERY rule id: inputs that must be found with the exact value, and near misses that must not.
const ROWS: Record<string, { hit: Array<() => Hit>; miss: Array<() => string> }> = {
  'auth-header': {
    hit: [
      at((v) => `Authorization: Bearer ${v}`, a40),
      at((v) => `curl -H "Authorization: Bearer ${v}" https://api.example.com/x`, a40),
      at((v) => `Invoke-RestMethod -Headers @{ Authorization = "Bearer ${v}" } -Uri $u`, a40),
      at((v) => `{"Authorization": "Bearer ${v}", "Accept": "*/*"}`, a40),
      at((v) => `"curl -H ${BS}"Authorization: Bearer ${v}${BS}" https://x"`, a40),
      at((v) => `Authorization: Basic ${v}`, () => fake.b64(20) + fake.alnum(4)),
      at((v) => `Authorization: token ${v}`, a40),
      at((v) => `Authorization: ApiKey ${v}`, a40),
      at((v) => `Proxy-Authorization: Bearer ${v}.`, a40),
      // any scheme word (review I3)
      ...SCHEMES.map((s) => at((v) => `Authorization: ${s} ${v}`, a40)),
      at((v) => `Authorization: Token token=${v}`, () => fake.alnum(24)),
      at((v) => `Authorization: Basic ${v}`, () => fake.alnum(16)),
      at((v) => `curl -H "Authorization: Basic ${v}" https://x`, () => fake.alnum(14) + '=='),
      // a Hebrew prefix, an escape, markup (review I1, Minor)
      at((v) => `ה-Authorization: Basic ${v}`, () => fake.alnum(28)),
      at((v) => `"hdr": "Accept: */*${N}Authorization: Basic ${v}${N}"`, () => fake.alnum(28)),
      at((v) => `<td>Authorization: Bearer ${v}</td>`, a40),
      at((v) => `**Authorization: Bearer ${v}**`, a40),
      at((v) => `curl ^"https://x.example.com/^" ^\n  -H ^"authorization: Bearer ${v}^"`, a40),
      // a name and a value (review I2)
      at((v) => `xhr.setRequestHeader("Authorization", "Basic ${v}")`, () => fake.alnum(24)),
      at((v) => `$headers.Add("Authorization", "Bearer ${v}")`, a40),
      at((v) => `{"name": "authorization", "value": "Basic ${v}"}`, () => fake.alnum(24)),
      at((v) => `{"name": "Authorization", "value": "Bearer ${v}"}`, a40),
      at((v) => `proxy_set_header Authorization "Bearer ${v}";`, a40),
      at((v) => `| Authorization | Bearer ${v} |`, a40),
      // Authorization= with nothing before the = (final review I1)
      at((v) => `-Headers @{Authorization="Basic ${v}"}`, () => fake.alnum(24)),
      at((v) => `-Headers @{Authorization='Basic ${v}'}`, () => fake.alnum(24)),
      at((v) => `@{Authorization="Token ${v}"}`, a40),
      at((v) => `@{Authorization="${v}"}`, a40),
      at((v) => `headers = dict(Authorization="Token ${v}")`, a40),
      at((v) => `AUTHORIZATION="Basic ${v}"`, () => fake.alnum(24)),
      at((v) => `AUTHORIZATION=${v}`, a40),
      at((v) => `Authorization=${v}`, a40),
    ],
    miss: [
      () => 'Authorization: Bearer $T', () => 'Authorization: Bearer <API_TOKEN>', () => 'Authorization: Bearer abc123',
      () => 'Authorization: Bearer <token>', () => 'Authorization: Bearer ...',
      () => 'curl -H "Authorization: Bearer $env:CF_API_TOKEN" https://api.cloudflare.com',
      () => '-Headers @{ Authorization = "Bearer $token" }', () => `Authorization: Bearer ${'abcdefghij'.repeat(3)}`,
      () => 'Authorization: Bearer config.cloudflare.apiTokenV2', () => 'Authorization: Bearer process.env.CF_API_TOKEN_V2',
      () => 'Authorization: Basic realm', () => 'Authorization: Bearer token required', () => 'authorization: granted to user ronen-binyaminov-2026',
      () => `Authorization: AWS4-HMAC-SHA256 Credential=${fake.upperAlnum(20)}/20261217/auto/s3/aws4_request, SignedHeaders=host`,
    ],
  },
  'header-secret': {
    hit: [
      at((v) => `X-Auth-Key: ${v}`, h37),
      at((v) => `CF-Access-Client-Secret: ${v}`, () => fake.hex(64)),
      at((v) => `curl -H 'X-Auth-Key: ${v}' https://x`, h37),
      at((v) => `curl --header "X-Auth-Key: ${v}" https://x`, h37),
      at((v) => `$h = @{ "X-Auth-Key" = "${v}"; "X-Auth-Email" = "a@example.com" }`, h37),
      at((v) => `{"X-Auth-Key": "${v}"}`, h37),
      at((v) => `-H ${BS}"X-Auth-Key: ${v}${BS}"`, h37),
      at((v) => `X-Auth-User-Service-Key: ${v}`, a40),
      at((v) => `cf-aig-authorization: Bearer ${v}`, a40),
      at((v) => `x-api-key: ${v}`, a40),
      // names judged by their last word (Minor)
      at((v) => `X-Chkp-Sid: ${v}`, a40), at((v) => `X-JFrog-Art-Api: ${v}`, a40), at((v) => `Authentication: ${v}`, a40),
      at((v) => `Ocp-Apim-Subscription-Key: ${v}`, () => fake.hex(32) + 'g'), at((v) => `PRIVATE-TOKEN: ${v}`, a40),
      // a Hebrew prefix and ANSI color around the name (review I1)
      at((v) => `את ה-X-Auth-Key: ${v}`, h37),
      at((v) => `${ESC}[1mX-Auth-Key${ESC}[0m: ${v}`, h37),
      at((v) => `"GET / HTTP/1.1${RN}Host: api.cloudflare.com${RN}X-Auth-Key: ${v}${RN}"`, h37),
      at((v) => `"h": "X-Auth-Key: ${v}${N}Accept: */*"`, h37),
      // a name and a value (review I2)
      at((v) => `$headers.Add("X-Auth-Key", "${v}")`, h37),
      at((v) => `headers.set("X-Auth-Key", "${v}")`, h37),
      at((v) => `req.Header.Set("X-Auth-Key", "${v}")`, h37),
      at((v) => `{"name": "X-Auth-Key", "value": "${v}"}`, h37),
      at((v) => `(http.request.headers["x-origin-secret"][0] ne "${v}")`, a40),
      at((v) => `any(http.request.headers["x-api-key"][*] eq "${v}")`, a40),
      // the same as a converter to Markdown writes them
      at((v) => `http.request.headers${BS}["x-origin-secret"${BS}]${BS}[0${BS}] ne "${v}"`, a40), at((v) => `any(http.request.headers["x-api-key"][${BS}*] eq "${v}")`, a40),
      at((v) => `{"text":"http.request.headers${BS}${BS}[${BS}"x-origin-secret${BS}"${BS}${BS}]${BS}${BS}[0${BS}${BS}] ne ${BS}"${v}${BS}""}`, a40),
      at((v) => `"expression": "(http.request.headers[${BS}"x-auth-token${BS}"][0] ne ${BS}"${v}${BS}")"`, a40),
      at((v) => `{"headers":{"X-Origin-Auth":{"operation":"set","value":"${v}"}}}`, a40),
      at((v) => `if (request.headers.get("X-Custom-Auth-Key") !== "${v}") return new Response("no", {status: 403})`, a40),
      at((v) => `proxy_set_header X-Auth-Key ${v};`, h37),
      at((v) => `RequestHeader set X-Api-Key "${v}"`, a40),
      at((v) => `http-request set-header X-Api-Key ${v}`, a40),
      at((v) => `| X-Auth-Key | ${v} |`, h37),
      at((v) => `X-Auth-Key\t${v}`, h37),
    ],
    miss: [
      () => 'X-Auth-Email: a@example.com', () => `CF-Access-Client-Id: ${fake.hex(32)}.access`,
      () => 'X-Auth-Key: $env:CF_KEY', () => `X-Request-Id: ${a40()}`,
      () => `X-Hub-Signature-256: sha256=${fake.hex(64)}`, () => `X-Authenticated-Userid: ${fake.uuid()}`,
      () => 'X-Authorization-Timestamp: 2026-12-17T10:00:00Z', () => 'X-Forwarded-Authority: api-gw-01.prod.example.com',
      () => 'X-Key-Rotation: every-90-days-since-2026', () => 'X-Cache-Key: /L/1234/567890/1d/origin.example.com/assets/app.js',
      () => `X-Idempotency-Key: ${fake.uuid()}`, () => `Sec-WebSocket-Key: ${fake.b64(22)}==`,
      () => 'the X-Auth-Key header is deprecated', () => 'X-Auth-Key: see 1Password',
    ],
  },
  'bearer-bare': {
    hit: [
      at((v) => `the header is Bearer ${v} now`, a40), at((v) => `-H "Bearer ${v}"`, a40),
      at((v) => `<Authorization>Bearer ${v}</Authorization>`, a40),
    ],
    miss: [() => 'Bearer abc123', () => 'Bearer ${CF_TOKEN}', () => 'Bearer tokens are described in RFC 6750'],
  },
  'cookie-session': {
    hit: [
      at((v) => `Cookie: theme=dark; sessionid=${v}`, () => fake.b64url(48)),
      at((v) => `Set-Cookie: cf_clearance=${v}; Path=/; HttpOnly`, () => fake.b64url(43)),
      at((v) => `curl --cookie "PHPSESSID=${v}" https://x`, () => fake.alnum(26)),
      // a Hebrew prefix, an escape, ANSI color, the caret of cmd (review I1, Minor)
      at((v) => `ה-Cookie: sessionid=${v}`, ck(48)),
      at((v) => `"GET / HTTP/1.1${RN}Host: x${RN}Cookie: sessionid=${v}${RN}"`, ck(48)),
      at((v) => `${ESC}[1mset-cookie${ESC}[0m: sessionid=${v}; Path=/`, ck(48)),
      at((v) => `curl ^"https://x.example.com/^" ^\n  -H ^"cookie: sessionid=${v}^" ^\n  -H ^"accept: */*^"`, ck(48)),
      // curl -b, and a cookie as a name and a value (review I7)
      at((v) => `curl 'https://x.example.com/' -b 'theme=dark; sessionid=${v}' -H 'accept: */*'`, ck(48)),
      at((v) => `curl "https://x.example.com/" -b "sessionid=${v}"`, ck(48)),
      at((v) => `curl 'https://x.example.com/api' ${BS}\n  -H 'accept: */*' ${BS}\n  -b 'cf_clearance=${v}; lang=en' ${BS}\n  -H 'priority: u=1, i'`, ck(43)),
      at((v) => `$session.Cookies.Add((New-Object System.Net.Cookie("sessionid", "${v}", "/", "x.example.com")))`, ck(48)),
      at((v) => `{"name": "sessionid", "value": "${v}", "path": "/", "httpOnly": true}`, ck(48)),
      at((v) => `cookies = {"sessionid": "${v}"}`, ck(48)),
      at((v) => `Cookie: session="${v}"; theme=dark`, ck(48)),
      // names by whole words, and the added names
      ...['.AspNetCore.Cookies', 'wordpress_logged_in_' + 'a1b2c3', 'li_at', 'SimpleSAMLSessionID', 'CF_Authorization', 'MoodleSession', 'XSRF-TOKEN']
        .map((n) => at((v) => `Cookie: ${n}=${v}`, ck(43))),
    ],
    miss: [
      () => `Set-Cookie: __cf_bm=${fake.b64url(100)}`,
      () => `Cookie: _cfuvid=${fake.b64url(40)}; __cf_bm=${fake.b64url(100)}; _ga=GA1.1.${fake.hex(10)}`,
      () => 'Cookie: theme=dark; lang=en-US', () => 'Cookie: sessionid=$SESSION',
      ...['sortkey', 'last_login', 'accessibility', 'keyboard', 'author', 'refresh_rate', 'hotkeys', 'monkey'].map((n) => () => `Cookie: ${n}=${fake.b64url(43)}`),
      () => `curl -b cookies.txt https://x.example.com/`, () => `tool -b sessionid=${fake.b64url(43)}`,
    ],
  },
  'url-userinfo': {
    hit: [
      at((v) => `postgres://admin:${v}@db.example.com/app`, pw),
      at((v) => `redis://:${v}@cache.internal:6379`, pw),
      at((v) => `mysql://root:${v}@db.example.com/x`, () => fake.alnum(5) + '@' + fake.alnum(5)),
      at((v) => `https://u:${v}@host.example.com/`, dollar),
      at((v) => `ל-postgres://admin:${v}@db.example.com/app`, pw),
      at((v) => `ב-https://ronen:${v}@files.example.com/x`, pw),
      // with a backslash before a sign, as Markdown writes them
      ...['*', '!', '#', '+', '[', '&', '_', '@'].map((s) => at((v) => `postgres://admin:${v}@db.example.com/app`, () => `${fake.alnum(5)}!${BS}${s}${fake.alnum(5)}`)),
      at((v) => `{"text":"postgres://admin:${v}@db.example.com/app"}`, () => `${fake.alnum(5)}!${BS}${BS}*${fake.alnum(5)}`), at((v) => `{"text":"postgres://admin:${v}${BS}${BS}@db.example.com/app"}`, pw),
      at((v) => `postgres://admin:${v}${BS}@db.example.com/app`, pw), at((v) => `git clone https://${v}${BS}@git.example.com/o/r.git`, a40),
      // a user with @ or \ (review I10)
      at((v) => `smtp://user@example.com:${v}@smtp.example.com:587`, pw),
      at((v) => `export HTTPS_PROXY=http://corp${BS}ronen:${v}@proxy.corp.example:8080`, pw),
      // a key in the user place
      at((v) => `git clone https://${v}@git.example.com/o/r.git`, a40),
      at((v) => `curl https://${v}:@api.example.com/v1/x`, a40),
      at((v) => `https://${v}:x-oauth-basic@git.example.com/o/r.git`, a40),
    ],
    miss: [
      () => 'https://user@example.com/', () => 'postgres://admin:$DB_PASS@db/app', () => 'https://example.com:8443/a@b',
      () => 'https://host.example.com:443?u=a@b.example', () => 'http://localhost:3000?next=a@b.example',
      () => 'https://user:pass@example.com', () => `postgres://admin:${BS}$DB_PASS@db/app`, () => `postgres://user:${BS}{password${BS}}@localhost/db`, () => 'postgres://postgres:postgres@localhost:5432/postgres', () => 'amqp://guest:GUEST@localhost:5672',
      ...['{password}', '%s', '#{password}', '%(password)s', '<password>', '$PASSWORD', 'xxx', 'changeme', 'example', 'secret', 'passwd', 'pwd']
        .map((p) => () => `postgres://user:${p}@localhost/db`),
      () => `https://ronen.example@git.example.com/o/r.git`,
    ],
  },
  'url-query-secret': {
    hit: [
      at((v) => `https://b.r2.example.com/o?X-Amz-Signature=${v}`, () => fake.hex(64)),
      at((v) => `s3://b/l?region=us-east-1&access-key-id=${fake.alnum(20)}&secret-access-key=${v}`, a40),
      at((v) => `splunk://h?channel=1&header_Authorization=Bearer%20${v}&x=1`, a40),
      at((v) => `com.cloudflare.warp://team.cloudflareaccess.com/auth?token=${v}`, a40),
      at((v) => `https://x.blob.core.windows.net/c?sv=2022-11-02&sig=${v}`, () => fake.alnum(30) + '%3D'),
      at((v) => `ה-https://x.example.com/?token=${v}`, a40),
      // any scheme word before the value, a second ? (review I3, Minor)
      at((v) => `https://hec.example.com/services/collector/raw?header_Authorization=Splunk%20${v}`, a40),
      at((v) => `https://x.example.com/in?header_Authorization=ApiKey+${v}`, a40),
      at((v) => `https://login.example.com/?next=https://app.example.com/cb?sig=${v}`, a40),
      at((v) => `open https://x.example.com/?token=${v}.`, a40),
    ],
    miss: [
      () => '?code=200&page=2', () => `https://example.com/path?page=2&sort=name&id=${fake.hex(32)}`,
      () => `?access-key-id=${fake.alnum(20)}`, () => '?token=${TOKEN}', () => '?max_tokens=409600',
      ...['?code=100200', '?session=2026-12-17', '?key=sortorder', '?credentials=include', '&oauth_signature_method=HMAC-SHA1', '?passwordless=enabled',
        '?X-Goog-Credential=sa%40proj.iam.gserviceaccount.com%2F20261217'].map((q) => () => 'https://x.example.com/p' + q),
      ...['pageToken', 'next_page_token', 'continuation_token', 'sync_token', 'nextToken'].map((n) => () => `https://x.example.com/p?${n}=${fake.alnum(24)}`),
    ],
  },
  'cli-flag': {
    hit: [
      at((v) => `mytool --password ${v} --verbose`, pw),
      at((v) => `mytool --password=${v}`, pw),
      at((v) => `mytool --token=${v}`, a40),
      at((v) => `cloudflared tunnel run --token ${v}`, a40),
      at((v) => `x --api-token ${v}`, a40), at((v) => `x --auth-key ${v}`, a40), at((v) => `x --client-secret "${v}"`, a40),
      at((v) => `Connect-Thing -ApiToken ${v}`, a40),
      at((v) => `curl -u user:${v} https://x`, pw), at((v) => `curl -s --user user:${v} https://x`, pw),
      at((v) => `curl "https://x/?a=1&b=2" -u user:${v}`, pw),
      at((v) => `openssl pkcs12 -in a.pfx -passin pass:${v} -nodes`, pw),
      at((v) => `mytool --password ${v}`, dollar),
      // a Hebrew prefix, an escape (review I1)
      at((v) => `ה---token ${v}`, a40), at((v) => `ב-curl -u ronen:${v} https://x`, pw),
      at((v) => `"args": "run${N}--token ${v}"`, a40), at((v) => `"script": "set -e${N}curl -u ronen:${v} https://x${N}"`, pw),
      at((v) => `cmd=tool%20--token ${v}`, a40), at((v) => `"c": "tool --token ${v}${N}next"`, a40),
      at((v) => `"c": "tool --password ${BS}"${v}${BS}" x"`, pw),
      // quoted values are whole (review I5)
      at((v) => `mytool --password "${v}" --verbose`, words(3)),
      at((v) => `curl -u "ronen:${v}" https://x`, words(2)),
      ...ENDINGS.map((c) => at((v) => `mytool --password "${v}" --verbose`, () => fake.alnum(8) + c)),
      ...ENDINGS.map((c) => at((v) => `mytool --password '${v}' --verbose`, () => fake.alnum(8) + c)),
      // curl in its real variants (review I6)
      at((v) => `curl https://x ${BS}\n  -u ronen:${v} ${BS}\n  -H "Accept: */*"`, pw),
      at((v) => `curl.exe https://x \`\n  -u ronen:${v}`, pw),
      at((v) => `curl -uronen:${v} https://api.example.com/x`, pw),
      at((v) => `curl -u :${v} https://dev.azure.com/org/_apis/projects`, a40),
      at((v) => `curl https://api.example.com/v1/x -u ${v}:`, a40),
      // PowerShell parameters in CamelCase (review I4)
      ...PARAMS.map((f) => at((v) => `Set-Thing ${f} ${v} -Force`, a40)),
      at((v) => `Set-Thing -Password:"${v}"`, pw),
      // a password flag with a lowercase word at the end of the line or before another flag (review I9)
      at((v) => `mytool --password ${v} --verbose`, lower), at((v) => `mytool --password ${v}`, lower),
      // key, bearer and connection-string flags, --value and --body next to secret (Minor)
      ...['--key', '--bearer', '--oauth2-bearer', '--pat', '--connection-string', '--encryption-key', '--master-key', '--origin-ca-key', '--storage-key', '--api-key', '--private-key']
        .map((f) => at((v) => `mytool ${f} ${v} --verbose`, a40)),
      at((v) => `http --auth ${v} GET https://x`, () => 'ronen:' + fake.alnum(16)),
      at((v) => `az keyvault secret set --vault-name kv --name cf-token --value ${v}`, a40),
      at((v) => `gh secret set CF_API_TOKEN --body ${v}`, a40),
      // short flags of their tools (Minor)
      at((v) => `docker login -u ronen -p ${v} registry.example.com`, pw),
      at((v) => `az login --service-principal -u ${fake.uuid()} -p ${v} --tenant ${fake.uuid()}`, pw),
      at((v) => `mongosh "mongodb://db.example.com" -u admin -p ${v}`, pw),
      at((v) => `redis-cli -h cache -a ${v} ping`, pw),
      at((v) => `sqlcmd -S srv -U sa -P ${v} -Q "select 1"`, pw),
      at((v) => `psexec ${BS}${BS}srv -u admin -p ${v} cmd`, pw),
      at((v) => `plink -ssh root@10.0.0.1 -pw ${v} "uptime"`, pw),
      at((v) => `ldapsearch -x -H ldap://dc -D "cn=admin,dc=example,dc=com" -w ${v} -b dc=example,dc=com`, pw),
      at((v) => `snmpwalk -v2c -c ${v} 10.0.0.1 system`, pw),
      at((v) => `7z a -p${v} a.7z dir`, pw),
      at((v) => `zip -P ${v} a.zip f`, pw),
      at((v) => `ipmitool -I lanplus -H 10.0.0.9 -U admin -P ${v} chassis status`, pw),
    ],
    miss: [
      () => 'ה-secret שלו עובד', () => 'ב-token החדש', () => '--token-file ./t.txt', () => '--private-key ~/.ssh/id_ed25519',
      () => '--token CF_API_TOKEN2', () => `--api-token-file C:${BS}keys${BS}t.txt`, () => 'git log --author=ronen',
      () => '--password $DB_PASS', () => '--password "$env:DB_PASS"', () => 'curl -u ronen https://x',
      () => `--zone-id ${fake.hex(32)}`, () => '-Credential (Get-Credential)', () => '--max-tokens 4096',
      () => 'docker run -u 1000:1000 img', () => 'curl https://x && docker run -u 1000:1000 img', () => '--password <PASSWORD>',
      () => 'openssl pkcs12 -in a.pfx -passin env:PFX_PASS', () => 'gh auth login --with-token < token.txt',
      // -Credential takes a user, never a password (review I4)
      () => `Enter-PSSession -ComputerName srv01 -Credential CORP${BS}ronen`, () => '-Credential ronen@corp.example.com',
      () => '--credential cf-prod-readonly', () => '--credentials default-prod-profile1',
      () => `Set-Thing -PublicKey ${a40()} -Force`, () => `Set-Thing -RegistryKey ${a40()} -Force`,
      // prose (review I9)
      () => 'the --password option is deprecated', () => 'psql --no-password mydb', () => 'mysql -u root --password mydatabase and more words',
      () => 'use the --password option here', () => 'a --password prompt appears', () => 'the -Password parameter takes a SecureString',
      // templates and names (Minor)
      () => '--token {api_token}', () => '--password {password}', () => '--secret my-api-key', () => '--private-key id_ed25519',
      () => `mytool --value ${a40()}`, () => `mytool --key ${fake.alnum(12)}`, () => 'curl -u me: https://x',
      () => 'docker run -p 8080:80 img', () => 'snmpwalk -v2c -c public 10.0.0.1',
    ],
  },
  'cli-positional': {
    hit: [
      at((v) => `cloudflared.exe service install ${v}`, a40),
      at((v) => `sshpass -p ${v} ssh root@10.0.0.1`, pw),
      at((v) => `mysql -u root -p${v} app`, pw), at((v) => `mysql -p${v}`, pw),
      at((v) => `net use Z: ${BS}${BS}srv${BS}share ${v} /user:dom${BS}u`, pw),
      at((v) => `net use ${BS}${BS}srv${BS}share /user:dom${BS}u ${v}`, pw),
      at((v) => `echo ${v} | npx wrangler secret put API_KEY`, pw),
      at((v) => `$s = ConvertTo-SecureString '${v}' -AsPlainText -Force`, pw),
      // a Hebrew prefix, an escape (review I1)
      at((v) => `ב-sshpass -p ${v} ssh h`, pw), at((v) => `ב-mysql -u root -p${v} app`, pw),
      at((v) => `ה-cloudflared service install ${v}`, a40),
      at((v) => `"cmd": "cd /tmp${N}sshpass -p ${v} ssh h"`, pw), at((v) => `"cmd": "cd /tmp${N}mysql -u root -p${v} app"`, pw),
      // quoted values are whole (review I5)
      at((v) => `sshpass -p '${v}' ssh h`, words(2)),
      // the listed forms in their real variants (review I6)
      at((v) => `mysql -h db ${BS}\n  -u root ${BS}\n  -p${v} app`, pw),
      at((v) => `MYSQL.EXE -u root -p${v} app`, pw),
      at((v) => `sudo cloudflared service install ${BS}\n  ${v}`, a40),
      at((v) => `net use Z: ${BS}${BS}srv${BS}share "${v}" /user:ronen`, pw),
      at((v) => `net use Z: ${BS}${BS}srv${BS}share /user:ronen "${v}"`, pw),
      at((v) => `net use Z: "${BS}${BS}srv${BS}my share" ${v} /user:ronen`, pw),
      at((v) => `$p = ConvertTo-SecureString -AsPlainText -Force -String '${v}'`, pw),
      at((v) => `$p = ConvertTo-SecureString -String "${v}" -AsPlainText -Force`, pw),
      at((v) => `$p = ConvertTo-SecureString -AsPlainText "${v}" -Force`, pw),
      at((v) => `$p = "${v}" | ConvertTo-SecureString -AsPlainText -Force`, pw),
      at((v) => `ConvertTo-SecureString "${v}" -AsPlainText -Force`, () => fake.alnum(3000)),
      at((v) => `echo ${v} | wrangler versions secret put API_TOKEN`, a40),
      at((v) => `echo ${v} | npx wrangler@latest secret put API_TOKEN`, a40),
      at((v) => `echo ${v} | pnpm wrangler secret put API_TOKEN`, a40),
      at((v) => `echo ${v} | bunx wrangler secret put API_TOKEN`, a40),
      at((v) => `echo ${v} | wrangler -c wrangler.prod.toml secret put API_TOKEN`, a40),
      at((v) => `echo "${v}" | wrangler secret put GREETING`, words(2)),
      at((v) => `"${v}" | npx wrangler secret put API_TOKEN`, a40),
      at((v) => `Write-Output "${v}" | wrangler secret put API_TOKEN`, a40),
      at((v) => `printf '%s' '${v}' | wrangler secret put API_TOKEN`, a40),
      at((v) => `echo ${v} | wrangler secret  put API_TOKEN`, a40),
      at((v) => `echo ${v} | docker login -u ronen --password-stdin`, pw),
      at((v) => `echo ${v} | gh auth login --with-token`, a40),
      // a name then a value (Minor)
      at((v) => `setx CF_API_TOKEN ${v}`, a40), at((v) => `setx CLOUDFLARE_API_KEY "${v}" /M`, h37),
      at((v) => `aws configure set aws_secret_access_key ${v}`, a40), at((v) => `net user svc_backup ${v} /add`, pw),
    ],
    miss: [
      () => 'ssh -p 2222 host', () => 'mysql -u root -p', () => 'mysql -u root -p app', () => 'mysql -u root -P 3306',
      () => `net use Z: ${BS}${BS}srv${BS}share /user:u`, () => 'ConvertTo-SecureString "$pw" -AsPlainText -Force',
      () => 'echo done | wrangler secret put', () => 'echo hello world | wrangler secret put GREETING', () => `setx PATH C:${BS}tools`,
      () => 'net user ronen /domain', () => `f"mysql -u root -p{password} db"`,
    ],
  },
  'netcfg-username': {
    hit: [
      at((v) => `username admin password 0 ${v}`, pw),
      at((v) => `username admin privilege 15 secret 9 ${v}`, () => '$9$' + fake.alnum(14) + '$' + fake.alnum(43)),
      at((v) => `ה-username admin password 7 ${v}`, t7),
      at((v) => `"config": "!${N}username admin privilege 15 secret 9 ${v}${N}"`, () => '$9$' + fake.alnum(14) + '$' + fake.alnum(43)),
      // lines with a type digit (review I8)
      at((v) => `line vty 0 4\n password 7 ${v}\n login`, t7), at((v) => `line con 0\n secret 5 ${v}`, t5),
      at((v) => `ip ftp password 7 ${v}`, t7), at((v) => ` ppp chap password 0 ${v}`, pw),
    ],
    miss: [
      () => 'username admin privilege 15', () => 'the username and password are in the vault', () => 'send me the username and password please',
      () => 'username and password combination', () => 'username or password mismatch', () => 'username admin password reset is needed',
    ],
  },
  'netcfg-enable': {
    hit: [
      at((v) => `enable secret 5 ${v}`, t5), at((v) => `ה-enable secret 5 ${v}`, t5),
      at((v) => `"config": "hostname r1${N}enable secret 5 ${v}${N}"`, t5),
      // a lowercase word alone on the line (review I9)
      at((v) => `enable password ${v}`, lower), at((v) => `R1(config)# enable password ${v}`, lower),
    ],
    miss: [
      () => 'enable secret <SECRET>', () => 'enable secret scanning in the repository settings', () => 'how do I enable secret access',
      () => 'to enable password reset, click', () => 'I need to enable password policies', () => 'enable secret santa mode',
    ],
  },
  'netcfg-bgp-neighbor': {
    hit: [at((v) => `neighbor 10.0.0.1 password ${v}`, pw), at((v) => ` neighbor 10.0.0.2 password 7 ${v}`, t7)],
    miss: [() => 'neighbor 10.0.0.1 remote-as 65001', () => 'neighbor 10.0.0.1 password mismatch in the log', () => 'the neighbor router password rotation'],
  },
  'netcfg-psk': {
    hit: [
      at((v) => `pre-shared-key ascii-text "${v}"; ## SECRET-DATA`, pw),
      at((v) => `pre-shared-key address 10.0.0.1 key ${v}`, pw),
      at((v) => `ה-pre-shared-key ${v}`, pw),
      at((v) => `set vpn ipsec site-to-site peer 203.0.113.1 authentication pre-shared-secret '${v}'`, pw),
    ],
    miss: [() => 'a shared-secret design token', () => 'authentication pre-share'],
  },
  'netcfg-snmp-community': {
    hit: [
      at((v) => `snmp-server community ${v} RO`, () => fake.alnum(12)), at((v) => `rocommunity ${v} 10.0.0.0/8`, () => fake.alnum(12)),
      at((v) => `ה-snmp-server community ${v} RO`, () => fake.alnum(12)),
    ],
    miss: [() => 'snmp-server community public RO', () => 'snmp community access list 10', () => 'snmp community strings are public by default'],
  },
  'netcfg-aaa-key': {
    hit: [
      at((v) => `tacacs-server host 10.0.0.5 key 7 ${v}`, t7), at((v) => `radius-server key ${v}`, pw),
      // a key line inside a server block, Junos secret (review I8)
      at((v) => `radius server ISE1\n address ipv4 10.0.0.5 auth-port 1812 acct-port 1813\n key 7 ${v}`, t7),
      at((v) => `tacacs server T1\n address ipv4 10.0.0.5\n key 7 ${v}`, t7),
      at((v) => `set system radius-server 10.0.0.5 secret "${v}"`, j9), at((v) => `set system tacplus-server 10.0.0.5 secret "${v}"`, j9),
    ],
    miss: [() => 'radius-server host 10.0.0.5 auth-port 1812', () => 'the radius key is rotated monthly', () => 'tacacs key mismatch on sw-core-01'],
  },
  'netcfg-isakmp-key': {
    hit: [at((v) => `crypto isakmp key ${v} address 10.0.0.1`, pw)],
    miss: [() => 'crypto isakmp key <removed> address 0.0.0.0', () => 'crypto isakmp key exchange failed'],
  },
  'netcfg-key-string': {
    hit: [
      at((v) => ` key-string 7 ${v}`, t7), at((v) => ` ip ospf authentication-key ${v}`, pw),
      // ntp: the value, not md5 (review I8)
      at((v) => `ntp authentication-key 1 md5 ${v}`, pw), at((v) => `ntp authentication-key 1 md5 ${v} 7`, t7),
    ],
    miss: [() => ' key-string ***', () => 'key-string value', () => 'authentication-key rotation', () => 'simple-password scheme'],
  },
  'netcfg-forti-set': {
    hit: [
      at((v) => `    set psksecret ENC ${v}`, () => fake.b64(40) + fake.alnum(4)), at((v) => `    set password ${v}`, pw),
      at((v) => `ה-set psksecret ENC ${v}`, () => fake.b64(40) + '=='),
      at((v) => `"config": "edit 1${N}        set psksecret ENC ${v}${N}"`, () => fake.b64(40) + '=='),
      // set NAME ENC X for any name (review I8)
      ...['key', 'api-key', 'ppk-secret', 'ha-password'].map((n) => at((v) => `        set ${n} ENC ${v}`, () => fake.b64(40) + '==')),
    ],
    miss: [() => '    set password-policy enable', () => '    set password enable', () => 'set secret santa'],
  },
  'config-netrc': {
    hit: [
      at((v) => `machine h login u password ${v}`, pw), at((v) => `machine api.example.com\n  login u\n  password ${v}\n`, pw),
      at((v) => `ה-machine h login u password ${v}`, pw), at((v) => `"netrc": "# x${N}machine h login u password ${v}${N}"`, pw),
      at((v) => `default login ronen password ${v}`, pw),
    ],
    miss: [() => 'machine h login u', () => 'machine learning login page password reset'],
  },
  'config-warp-mdm': {
    hit: [at((v) => `<key>auth_client_secret</key>\n  <string>${v}</string>`, () => fake.hex(64))],
    miss: [() => `<key>auth_client_id</key>\n  <string>${fake.hex(32)}.access</string>`],
  },
}

const IDS = [
  'auth-header', 'bearer-bare', 'header-secret', 'cookie-session', 'url-userinfo', 'url-query-secret', 'cli-flag', 'cli-positional',
  ...['username', 'enable', 'bgp-neighbor', 'psk', 'snmp-community', 'aaa-key', 'isakmp-key', 'key-string', 'forti-set'].map((x) => 'netcfg-' + x),
  'config-netrc', 'config-warp-mdm',
]

test('the rule ids are exactly the brief list, and every id has rows to find and rows to miss', () => {
  const defined = [...new Set([...SLOT_RULES.map((r) => r.id), 'cookie-session', 'url-query-secret'])].sort()
  expect(defined).toEqual([...IDS].sort())
  expect(IDS.filter((id) => (ROWS[id]?.hit.length ?? 0) === 0 || (ROWS[id]?.miss.length ?? 0) === 0)).toEqual([])
  expect(Object.keys(ROWS).sort()).toEqual([...IDS].sort())
})
test('every hit row is found with its rule id and its exact value, in every one of 40 draws', { timeoutMs: 30_000 }, () => {
  for (const id of IDS) ROWS[id]!.hit.forEach((make, row) => { for (let i = 0; i < DRAWS; i++) expectHit(id, row, make()) })
})
test('every near miss gives no finding at all', () => {
  for (const id of IDS) ROWS[id]!.miss.forEach((make, row) => expectNone(id, row, make()))
})
test('every slot rule is likely, asks for no toast, uses its id as slug and names no input text', () => {
  for (const r of SLOT_RULES) {
    const ok = r.tier === 'likely' && !r.notify && r.slug === r.id && /^[a-z0-9-]+$/.test(r.id) && r.type.length > 0 && r.reason.length > 0 &&
      r.keywords.length > 0 && r.keywords.every((k) => k === k.toLowerCase() && /^[\x20-\x7e]+$/.test(k)) && r.re.flags.includes('g') && r.re.flags.includes('d')
    expect({ id: r.id, ok }).toEqual({ id: r.id, ok: true })
  }
})
test('the cookie and query source gives likely candidates without a toast', () => {
  const t = `Cookie: sid=${a40()}\nhttps://x/?api_key=${a40()}`
  expect(cookieAndQueryFindings(t).map((c) => [c.rule, c.slug, c.tier, c.notify])).toEqual([
    ['cookie-session', 'cookie-session', 'likely', false], ['url-query-secret', 'url-query-secret', 'likely', false],
  ])
})

// ---------- interplay with the earlier sources ----------

test('a Cloudflare token in an Authorization header is one finding of the prefix rule', () => {
  const v = fake.token('cfut_', 48), t = `Authorization: Bearer ${v}`, f = scan(t, CTX)
  expect(f.map((x) => [x.rule, x.start, x.end])).toEqual([['cloudflare-token', t.indexOf(v), t.length]])
})
test('a JWT in an Authorization header is one finding, its signature', () => {
  const j = fake.jwt(), t = `Authorization: Bearer ${j.token}`, f = scan(t, CTX)
  expect(f.map((x) => [x.rule, x.start, x.end])).toEqual([['jwt', t.length - j.signature.length, t.length]])
})
test('37 hex in X-Auth-Key is one finding of header-secret, a known value there is one known-value finding', () => {
  const v = fake.hex(37), t = `X-Auth-Key: ${v}`
  expect(scan(t, CTX).map((x) => [x.rule, x.start, x.end])).toEqual([['header-secret', 12, t.length]])
  const k = new KnownValues(); k.add('CF_GLOBAL', v)
  expect(scan(t, { door: 'typed', known: k }).map((x) => [x.rule, x.start, x.end])).toEqual([['known-value', 12, t.length]])
})

// ---------- speed ----------

const mb = (unit: string) => unit.repeat(Math.ceil(1_000_000 / unit.length))
// bound: 1,500 ms a megabyte, or 5,000 ms for a row that measures over 750 ms in the mod runtime
// (the ruling of megabytes.test.ts: that runtime is about 8 times slower than node on dense shapes).
function expectFast(inputs: string[], bound = 1500): void {
  inputs.forEach((big, i) => {
    const cal = calibrate(), t0 = Date.now()
    scan(big, CTX)
    expect([i, within(Date.now() - t0, bound, cal)]).toEqual([i, true])
  })
}

test('one megabyte of each slot lead scans in an order-of-magnitude bound without a finding', { timeoutMs: 30_000 }, () => {
  const inputs = [mb('Authorization: Bearer '), mb('--password '), mb('://a:'), mb('?a=b&'), mb('Cookie: a=b; '), mb('key=value;')]
  inputs.forEach((big, i) => {
    const cal = calibrate(), t0 = Date.now(), n = scan(big, CTX).length, ms = Date.now() - t0
    expect([i, n, within(ms, 1500, cal)]).toEqual([i, 0, true])
  })
})
test('a megabyte VALUE of trailing punctuation then one letter scans in the bound, after every lead (review C1)', { timeoutMs: 30_000 }, () => {
  for (const lead of ['?token=abcdef', '--password ', 'Authorization: Bearer ', 'Cookie: sid=']) {
    expectFast([...'.,;:)]}'].map((c) => lead + c.repeat(1_000_000) + 'x'))
  }
})
test('a megabyte of 2,000-dot values, of broken percent names and of --pass pass: scans in the bound (review C1)', { timeoutMs: 30_000 }, () => {
  expectFast([mb('?key=abcdef' + '.'.repeat(2000) + 'x '), mb('?%E0%A4%A=abcdefg&')])
  // ' --pass pass:' measures 1,165 to 1,176 ms in the mod runtime (2026-12-18): the 5,000 ms bound.
  expectFast([mb(' --pass pass:')], 5000)
})

// ---------- final review Minor 1: a cookie line that also holds a URL ----------

test('curl -b with a bare cookie and a URL: the cookie is J alone, the parameter X alone, the zone ID outside', () => {
  for (let i = 0; i < DRAWS; i++) {
    const j = ck(48)(), x = a40(), id = fake.hex(32)
    const t = `curl -b sid=${j} https://h/cb?token=${x}&zone=${id}&page=2`
    const sj = t.indexOf(j), sx = t.indexOf(x), si = t.indexOf(id), f = scan(t, CTX)
    expect({ f: f.map((y) => [y.rule, y.start, y.end]), idOut: f.every((y) => y.end <= si || y.start >= si + id.length) })
      .toEqual({ f: [['cookie-session', sj, sj + j.length], ['url-query-secret', sx, sx + x.length]], idOut: true })
  }
})

// ---------- follow-up of the final fix wave ----------

// Letters only, both cases: an alnum draw with its digits turned into letters.
const letters = (n: number) => fake.alnum(n).replace(/[0-9]/g, 'q')
// A Basic credential that is padded base64 with no digit: base64 of u: and letters, drawn until
// it holds no digit and ends in =.
function paddedBasic(): string {
  for (;;) {
    const v = btoa('u:' + letters(24))
    if (!/\d/.test(v) && v.endsWith('=')) return v
  }
}
// A random value of 32 or more characters in the shape of a variable name: words of letters
// joined by _, the last one ending in two digits (Abc_Def_Gh12).
const nameShaped = (n: number) => () => {
  const a = Math.floor((n - 2) / 3), b = Math.floor((n - 2) / 3)
  return letters(a) + '_' + letters(b) + '_' + letters(n - 4 - a - b) + fake.digits(2)
}
const FOLLOW_UP: Array<[id: string, label: string, make: () => Hit]> = [
  ['auth-header', 'padded Basic, colon form', at((v) => `Authorization: Basic ${v}`, paddedBasic)],
  ['auth-header', 'padded Basic, = form', at((v) => `AUTHORIZATION="Basic ${v}"`, paddedBasic)],
  ['auth-header', 'padded Basic, hashtable form', at((v) => `-Headers @{Authorization="Basic ${v}"}`, paddedBasic)],
  ['auth-header', 'a name-shaped Bearer value of 40', at((v) => `Authorization: Bearer ${v}`, nameShaped(40))],
  ['auth-header', 'a name-shaped value of 32 after Authorization=', at((v) => `Authorization=${v}`, nameShaped(32))],
  ['cookie-session', 'a name-shaped session cookie of 43', at((v) => `Set-Cookie: cf_clearance=${v}; Path=/; HttpOnly`, nameShaped(43))],
  ['cookie-session', 'a name-shaped session cookie of 32', at((v) => `Cookie: sessionid=${v}`, nameShaped(32))],
]
test('padded base64 after Basic and long name-shaped values in session and auth slots are found, 40 draws each', () => {
  FOLLOW_UP.forEach(([id, label, make], row) => {
    for (let i = 0; i < DRAWS; i++) {
      const h = make()
      expect({ label, shapes: [h.value.endsWith('=') || h.value.includes('_'), h.value.length >= 32 || h.value.endsWith('=')] }).toEqual({ label, shapes: [true, true] })
      expectHit(id, 100 + row, h)
    }
  })
})
test('a parameter after a scheme is still no Authorization value, and a short name stays a name', () => {
  const rows = [
    `Authorization: AWS4-HMAC-SHA256 Credential=${fake.upperAlnum(20)}/20261217/auto/s3/aws4_request, SignedHeaders=host, Signature=${fake.hex(64)}`,
    'Authorization: Digest username="u", realm="r", nonce="n"',
    `Authorization: Basic username=${letters(20)}==x`,
    'Authorization: Bearer CF_API_TOKEN_PROD_V2',
    'Cookie: sessionid=Session_Cookie_Name',
  ]
  rows.forEach((t, row) => {
    const f = scanSlot(t).filter((x) => x.rule === 'auth-header' || x.rule === 'cookie-session')
    expect({ row, rules: f.map((x) => x.rule) }).toEqual({ row, rules: [] })
  })
})

// ---------- last round: Basic without padding ----------

// Base64 of u: and 25 letters: 36 characters, no padding. Drawn until it holds no digit.
function unpaddedBasic(): string {
  for (;;) {
    const v = btoa('u:' + letters(25))
    if (!/\d/.test(v) && !v.includes('=')) return v
  }
}
test('unpadded base64 with no digit after Basic is found in three forms, 40 draws', () => {
  const forms: Array<(v: string) => string> = [(v) => `Authorization: Basic ${v}`, (v) => `AUTHORIZATION="Basic ${v}"`, (v) => `-Headers @{Authorization="Basic ${v}"}`]
  forms.forEach((form, k) => {
    for (let i = 0; i < DRAWS; i++) expectHit('auth-header', 200 + k, at(form, unpaddedBasic)())
  })
})
test('a word after Basic is no credential', () => {
  for (const [row, t] of ['Authorization: Basic authentication', 'Authorization: Basic realm', 'Authorization: Basic credentials', 'Authorization: Basic Authentication', 'Authorization: Basic Required'].entries()) expectNone('auth-header', 300 + row, t)
})
