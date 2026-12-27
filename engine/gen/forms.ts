// The reviewers' 141 everyday line forms (plan 1, final review), and 19 of version 5, Task 1
// (the space form and a misspelled word for password), 55 of version 8, Task 3 (a password with
// letters of any script) and 15 of its fix wave (a password typed on the Hebrew layout, and
// quoted Hebrew labels and prose), 230 in all: each puts one made-up value in a line the owner could
// type, with its snapshot. A form's expect records what the engine did when the snapshot was
// taken (709daf7, 2026-12-18: 60 of 60 draws four times, and 2,000 of 2,000, for every form). A
// task that improves a form updates its expect in its own commit and lists the form in its report.
//
// Every value comes from samples.ts at run time. outcome() says how the findings of a text
// meet the planted value, and never returns or prints the value.

import { classCopy } from '../classes'
import { SCHEME_START } from '../rules-keyword'
import { fake } from '../samples'

// exact: one finding, span equals the value. covers: a finding holds the value. none: nothing
// touches it. outcome() also gives none when a finding holds only part of the value: the value
// is then not protected. The snapshot was taken with that case counted apart, and no form had it.
export type Expect = 'exact' | 'covers' | 'none'
export type Form = { id: string; build: (value: string) => string; value: () => string; expect: Expect }

export type Span = { start: number; end: number }

// How the findings meet the value in the text: the value's first place. Throws when the value
// is not in the text, with no value in the message.
export function outcome(hits: readonly Span[], text: string, value: string): Expect {
  const at = text.indexOf(value)
  if (at < 0) throw new Error(`outcome: the value (length ${value.length}) is not in the text (length ${text.length})`)
  const end = at + value.length
  if (hits.some((h) => h.start === at && h.end === end)) return 'exact'
  if (hits.some((h) => h.start <= at && h.end >= end)) return 'covers'
  return 'none'
}

// Strength for comparing two engines: a lower number is weaker.
export const STRENGTH: Readonly<Record<Expect, number>> = { none: 0, covers: 1, exact: 2 }

const a40 = (): string => fake.alnum(40)
const a32 = (): string => fake.alnum(32)
const h37 = (): string => fake.hex(37)
const h64 = (): string => fake.hex(64)
// A password that starts with the name of a hash, a cipher or an encoding is drawn again: the
// space form refuses it on purpose (SCHEME_START), as the keyword tests' own helper does.
const pw = (): string => {
  for (;;) {
    const v = fake.password()
    if (!SCHEME_START.test(v)) return v
  }
}
const b64 = (): string => btoa('ronen:' + fake.password())
// An AWS access key ID beside the secret, built at run time: AKIA and 16 base32 characters.
const awsId = (): string => 'AKIA' + fake.base32(16)
const he = { pwd: 'הסיסמה', pwdWord: 'סיסמה', soon: 'תוחלף', days: 'ימים', tooMuch: 'מדי', is: 'היא', token: 'הטוקן', isM: 'הוא', of: 'של', key: 'המפתח', changed: 'שיניתי את', newf: 'החדשה', lab: 'למעבדה', here: 'הנה', try: 'תנסה' }

// Version 8, Task 3: the five kinds of fake.scriptPassword and the eight lines of the probe.
const SCRIPT_KINDS = ['hebrew', 'cyrillic', 'arabic', 'greek', 'mixed'] as const
const SCRIPT_LINES: ReadonlyArray<[id: string, build: (s: string) => string]> = [
  ['password', (s) => `password ${s}`],
  ['passwrod', (s) => `passwrod ${s}`],
  ['password colon', (s) => `password: ${s}`],
  ['password equals', (s) => `password=${s}`],
  ['the password is', (s) => `the password is ${s}`],
  ['he pwd word colon', (s) => `${he.pwdWord}: ${s}`],
  ['he pwd is', (s) => `${he.pwd} ${he.is} ${s}`],
  ['he pwd word', (s) => `${he.pwdWord} ${s}`],
]
// Seven Hebrew letters, drawn again while the class copy is one letter repeated.
const hebrewWord7 = (): string => {
  for (;;) {
    const w = fake.letters('hebrew', 7), c = classCopy(w)
    if (c !== c[0]!.repeat(c.length)) return w
  }
}
// Four digits of the Arabic-Indic range, U+0660 to U+0669.
const arabicIndic4 = (): string => fake.digits(4).replace(/\d/g, (d) => String.fromCharCode(0x0660 + Number(d)))

const form = (id: string, build: (s: string) => string, value: () => string, expect: Expect): Form => ({ id, build, value, expect })

export const FORMS: readonly Form[] = [
  // headers
  form('hdr curl bearer', (s) => `curl -H "Authorization: Bearer ${s}" https://api.cloudflare.com/client/v4/user/tokens/verify`, a40, 'exact'),
  form('hdr curl bearer single quotes', (s) => `curl -sS -H 'Authorization: Bearer ${s}' https://x.example.com`, a40, 'exact'),
  form('hdr curl --header', (s) => `curl --header "Authorization: Bearer ${s}" https://x.example.com`, a40, 'exact'),
  form('hdr curl x-auth-key', (s) => `curl -H "X-Auth-Email: a@example.com" -H "X-Auth-Key: ${s}" https://x.example.com`, h37, 'exact'),
  form('hdr raw line', (s) => `Authorization: Bearer ${s}`, a40, 'exact'),
  form('hdr raw basic', (s) => `Authorization: Basic ${s}`, b64, 'exact'),
  form('hdr raw token scheme', (s) => `Authorization: Token ${s}`, a40, 'exact'),
  form('hdr no scheme', (s) => `Authorization: ${s}`, a40, 'exact'),
  form('hdr curl -v', (s) => `> authorization: Bearer ${s}`, a40, 'exact'),
  form('hdr json', (s) => `{"Authorization": "Bearer ${s}"}`, a40, 'exact'),
  form('hdr json min', (s) => `{"Authorization":"Bearer ${s}"}`, a40, 'exact'),
  form('hdr json headers nested', (s) => `{"headers": {"X-Auth-Key": "${s}", "Accept": "*/*"}}`, h37, 'exact'),
  form('hdr js fetch', (s) => `fetch(url, { headers: { Authorization: "Bearer ${s}" } })`, a40, 'exact'),
  form('hdr js fetch template', (s) => 'fetch(url, { headers: { "X-Api-Key": `' + s + '` } })', a40, 'exact'),
  form('hdr js object unquoted key', (s) => `headers: { Authorization: 'Token ${s}' }`, a40, 'exact'),
  form('hdr python dict', (s) => `headers = {"Authorization": "Bearer ${s}", "Content-Type": "application/json"}`, a40, 'exact'),
  form('hdr python dict x-api-key', (s) => `headers = {'X-API-Key': '${s}'}`, a40, 'exact'),
  form('hdr ps hashtable spaced', (s) => `$headers = @{ "Authorization" = "Bearer ${s}" }`, a40, 'exact'),
  form('hdr ps hashtable unquoted key', (s) => `$headers = @{ Authorization = "Bearer ${s}" }`, a40, 'exact'),
  form('hdr ps hashtable basic nospace', (s) => `$headers = @{Authorization="Basic ${s}"}`, b64, 'exact'),
  form('hdr ps hashtable multi', (s) => `$h = @{\n  "X-Auth-Email" = "a@example.com"\n  "X-Auth-Key" = "${s}"\n}`, h37, 'exact'),
  form('hdr ps add', (s) => `$headers.Add("X-Auth-Key", "${s}")`, h37, 'exact'),
  form('hdr ps irm inline', (s) => `Invoke-RestMethod -Uri $u -Headers @{"Authorization"="Bearer ${s}"}`, a40, 'exact'),
  form('hdr yaml', (s) => `headers:\n  Authorization: Bearer ${s}`, a40, 'exact'),
  form('hdr http file', (s) => `GET https://api.example.com/v1/me\nAuthorization: Bearer ${s}\nAccept: application/json`, a40, 'exact'),
  form('hdr cf-access secret', (s) => `curl -H "CF-Access-Client-Id: ${fake.hex(32)}.access" -H "CF-Access-Client-Secret: ${s}" https://app.example.com`, h64, 'exact'),
  form('hdr wrangler tail log', (s) => `"headers": { "authorization": "Bearer ${s}", "cf-ray": "${fake.hex(16)}-TLV" }`, a40, 'exact'),
  form('hdr nginx', (s) => `proxy_set_header X-Api-Key ${s};`, a40, 'exact'),
  form('hdr rule expr', (s) => `(http.request.headers["x-api-key"][0] ne "${s}")`, a40, 'exact'),
  form('hdr transform rule json', (s) => `{"headers":{"X-Origin-Auth":{"operation":"set","value":"${s}"}}}`, a40, 'exact'),
  form('hdr md backticks', (s) => 'send the header `X-Auth-Key: ' + s + '` with every call', h37, 'exact'),
  form('hdr he prefix', (s) => `שמתי ב-Authorization: Bearer ${s} וקיבלתי 403`, a40, 'exact'),
  form('bearer bare prose', (s) => `use Bearer ${s} for the call`, a40, 'exact'),
  // flags and cli
  form('flag --token', (s) => `cloudflared tunnel run --token ${s}`, a40, 'exact'),
  form('flag --token=', (s) => `mytool --token=${s} --verbose`, a40, 'exact'),
  form('flag --password', (s) => `mytool --password ${s} --verbose`, pw, 'exact'),
  form('flag --password quoted', (s) => `mytool --password "${s}" --verbose`, pw, 'exact'),
  form('flag --api-key', (s) => `tool --api-key ${s}`, a40, 'exact'),
  form('flag -ApiToken', (s) => `.\\deploy.ps1 -ApiToken ${s} -ZoneId ${fake.hex(32)}`, a40, 'exact'),
  form('flag -Password quoted', (s) => `New-LocalUser -Name u -Password "${s}"`, pw, 'exact'),
  form('flag -p docker', (s) => `docker login -u ronen -p ${s} registry.example.com`, pw, 'exact'),
  form('flag wrangler secret env', (s) => `CLOUDFLARE_API_TOKEN=${s} npx wrangler deploy`, a40, 'exact'),
  form('flag $env then cmd', (s) => `$env:CLOUDFLARE_API_TOKEN = "${s}"; npx wrangler deploy`, a40, 'exact'),
  form('cli curl -u', (s) => `curl -u ronen:${s} https://example.com/api`, pw, 'exact'),
  form('cli curl -u quoted', (s) => `curl -u "ronen:${s}" https://example.com/api`, pw, 'exact'),
  form('cli sshpass', (s) => `sshpass -p ${s} ssh root@10.0.0.1`, pw, 'exact'),
  form('cli sshpass quoted', (s) => `sshpass -p '${s}' ssh root@10.0.0.1`, pw, 'exact'),
  form('cli mysql -p', (s) => `mysql -u root -p${s} -h db.example.com app`, pw, 'exact'),
  form('cli net use', (s) => `net use Z: \\\\srv\\share ${s} /user:CORP\\ronen`, pw, 'exact'),
  form('cli echo wrangler', (s) => `echo ${s} | wrangler secret put API_KEY`, a40, 'exact'),
  form('cli echo wrangler quoted', (s) => `echo "${s}" | npx wrangler secret put API_KEY`, a40, 'exact'),
  form('cli convertto', (s) => `$p = ConvertTo-SecureString "${s}" -AsPlainText -Force`, pw, 'exact'),
  form('cli convertto single', (s) => `ConvertTo-SecureString -String '${s}' -AsPlainText -Force`, pw, 'exact'),
  form('cli cloudflared install', (s) => `cloudflared.exe service install ${s}`, () => fake.tunnelToken(), 'exact'),
  form('cli setx', (s) => `setx CF_API_TOKEN ${s}`, a40, 'exact'),
  form('cli export', (s) => `export CF_API_TOKEN=${s}`, a40, 'exact'),
  form('cli set (cmd)', (s) => `set CF_API_TOKEN=${s}`, a40, 'exact'),
  form('cli gh auth', (s) => `echo ${s} | gh auth login --with-token`, a40, 'exact'),
  form('cli docker stdin', (s) => `echo "${s}" | docker login -u ronen --password-stdin`, pw, 'exact'),
  form('cli psql url', (s) => `psql "postgresql://app:${s}@db.example.com:5432/app?sslmode=require"`, pw, 'exact'),
  form('cli git clone token', (s) => `git clone https://ronen:${s}@github.com/acme/repo.git`, a40, 'exact'),
  form('cli redis url', (s) => `redis://:${s}@cache.example.com:6379/0`, pw, 'exact'),
  form('cli mongodb srv', (s) => `mongodb+srv://app:${s}@cluster0.example.mongodb.net/db`, pw, 'exact'),
  // cookies and urls
  form('cookie header', (s) => `Cookie: theme=dark; sessionid=${s}`, () => fake.b64url(48), 'exact'),
  form('cookie curl -b', (s) => `curl -b "sessionid=${s}" https://example.com`, () => fake.b64url(48), 'exact'),
  form('cookie curl -H', (s) => `curl -H "Cookie: CF_Authorization=${s}" https://app.example.com`, () => fake.b64url(60), 'exact'),
  form('cookie set-cookie', (s) => `Set-Cookie: session=${s}; Path=/; HttpOnly; Secure`, () => fake.b64url(48), 'exact'),
  form('url query token', (s) => `https://example.com/cb?token=${s}&page=2`, a32, 'exact'),
  form('url query api_key', (s) => `GET /v1/list?api_key=${s}&zone=${fake.hex(32)} HTTP/1.1`, a32, 'exact'),
  form('url query sig', (s) => `https://bucket.r2.cloudflarestorage.com/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261217T000000Z&X-Amz-Expires=3600&X-Amz-Signature=${s}`, h64, 'exact'),
  form('url logpush', (s) => `s3://bucket/logs?region=us-east-1&access-key-id=${awsId()}&secret-access-key=${s}`, a40, 'exact'),
  form('url webhook path', (s) => `https://hooks.slack.com/services/T0000/B0000/${s}`, () => fake.alnum(32), 'covers'),
  // assignments
  form('env plain', (s) => `DB_PASSWORD=${s}`, pw, 'exact'),
  form('env quoted', (s) => `DB_PASSWORD="${s}"`, pw, 'exact'),
  form('env token', (s) => `CF_API_TOKEN=${s}`, a40, 'exact'),
  form('env api key legacy', (s) => `CF_API_KEY=${s}`, h37, 'exact'),
  form('env block', (s) => `NODE_ENV=production\nCF_ACCOUNT_ID=${fake.hex(32)}\nCLIENT_SECRET=${s}\nPORT=8787`, a32, 'exact'),
  form('dev.vars', (s) => `API_TOKEN="${s}"\nZONE_ID="${fake.hex(32)}"`, a40, 'exact'),
  form('json secret', (s) => `{"client_id": "${fake.hex(32)}.access", "client_secret": "${s}"}`, h64, 'exact'),
  form('json password', (s) => `{"username": "admin", "password": "${s}"}`, pw, 'exact'),
  form('json min password', (s) => `{"username":"admin","password":"${s}"}`, pw, 'exact'),
  form('json pretty', (s) => `{\n  "api_token": "${s}",\n  "account_id": "${fake.hex(32)}"\n}`, a40, 'exact'),
  form('json nested creds', (s) => `{"credentials": {"password": "${s}"}}`, pw, 'exact'),
  form('json nested auth', (s) => `{"auth": {"token": "${s}"}}`, a40, 'exact'),
  form('json nested secrets', (s) => `{"secrets": {"API_TOKEN": "${s}"}}`, a40, 'exact'),
  form('json array of pairs', (s) => `[{"name":"DB_PASSWORD","value":"${s}"}]`, pw, 'exact'),
  form('yaml', (s) => `password: ${s}`, pw, 'exact'),
  form('yaml quoted', (s) => `api_token: "${s}"`, a40, 'exact'),
  form('yaml nested', (s) => `cloudflare:\n  api_token: ${s}\n  zone_id: ${fake.hex(32)}`, a40, 'exact'),
  form('yaml flow', (s) => `auth: {token: ${s}}`, a40, 'exact'),
  form('toml', (s) => `api_token = "${s}"`, a40, 'exact'),
  form('tfvars', (s) => `cloudflare_api_token = "${s}"`, a40, 'exact'),
  form('terraform provider', (s) => `provider "cloudflare" {\n  api_token = "${s}"\n}`, a40, 'exact'),
  form('ps var', (s) => `$token = "${s}"`, a40, 'exact'),
  form('ps var apiKey', (s) => `$apiKey = '${s}'`, h37, 'exact'),
  form('ps env', (s) => `$env:CF_API_TOKEN = "${s}"`, a40, 'exact'),
  form('ps param default', (s) => `param([string]$ApiToken = "${s}")`, a40, 'exact'),
  form('js const', (s) => `const API_TOKEN = "${s}";`, a40, 'exact'),
  form('js object', (s) => `const cfg = { apiToken: "${s}", zoneId: "${fake.hex(32)}" }`, a40, 'exact'),
  form('js process env default', (s) => `const token = process.env.CF_API_TOKEN || "${s}"`, a40, 'exact'),
  form('py assign', (s) => `API_TOKEN = "${s}"`, a40, 'exact'),
  form('py getenv default', (s) => `token = os.getenv("CF_API_TOKEN", "${s}")`, a40, 'exact'),
  form('py kwargs', (s) => `client = Cloudflare(api_token="${s}")`, a40, 'exact'),
  form('py kwargs email key', (s) => `cf = CloudFlare.CloudFlare(email="a@example.com", key="${s}")`, h37, 'exact'),
  form('xml', (s) => `<password>${s}</password>`, pw, 'exact'),
  form('xml attr', (s) => `<add key="ApiToken" value="${s}" />`, a40, 'exact'),
  form('ini section', (s) => `[default]\naws_access_key_id = ${awsId()}\naws_secret_access_key = ${s}`, a40, 'exact'),
  form('wireguard', (s) => `[Interface]\nPrivateKey = ${s}=`, () => fake.b64(43), 'covers'),
  form('md bold', (s) => `**Password:** ${s}`, pw, 'exact'),
  form('md list', (s) => `- password: ${s}`, pw, 'exact'),
  form('md table', (s) => `| Password | ${s} |`, pw, 'exact'),
  form('md code span', (s) => 'the token is `' + s + '`', a40, 'exact'),
  form('md fenced', (s) => '```\nAPI_TOKEN=' + s + '\n```', a40, 'exact'),
  form('user pass pair', (s) => `user: admin\npass: ${s}`, pw, 'exact'),
  form('user/pass slash', (s) => `Username: admin / Password: ${s}`, pw, 'exact'),
  form('login creds line', (s) => `login: admin password: ${s}`, pw, 'exact'),
  // sentences
  form('en the password is', (s) => `the password is ${s} for the lab`, pw, 'exact'),
  form('en password for X is', (s) => `the password for the lab is ${s}`, pw, 'exact'),
  form('en token is', (s) => `the token is ${s}`, a40, 'exact'),
  form('en api key is', (s) => `my API key is ${s} please check`, a40, 'exact'),
  form('en here is the token:', (s) => `here is the token: ${s}`, a40, 'exact'),
  form('en use token X', (s) => `use this token ${s} for the zone`, a40, 'none'),
  form('en with password', (s) => `log in as admin with password ${s}`, pw, 'exact'),
  form('en changed to', (s) => `I changed the password to ${s}`, pw, 'exact'),
  form('he pwd is', (s) => `${he.pwd} ${he.is} ${s} ${he.try}`, pw, 'exact'),
  form('he pwd colon', (s) => `${he.pwd}: ${s}`, pw, 'exact'),
  form('he token is', (s) => `${he.token} ${he.isM} ${s}`, a40, 'exact'),
  form('he token colon', (s) => `${he.token}: ${s}`, a40, 'exact'),
  form('he changed', (s) => `${he.changed} ${he.pwd} ל-${s}`, pw, 'exact'),
  form('he new pwd', (s) => `${he.pwd} ${he.newf} ${he.is} ${s}`, pw, 'exact'),
  form('he pwd for lab', (s) => `${he.pwd} ${he.lab} ${he.is} ${s}`, pw, 'exact'),
  form('he mixed ה-token', (s) => `ה-token ${he.isM} ${s}`, a40, 'exact'),
  form('he mixed ה-password', (s) => `ה-password ${he.of} הלקוח: ${s}`, pw, 'exact'),
  form('he here token', (s) => `${he.here} ${he.token} ${s}`, a40, 'exact'),
  form('he key', (s) => `${he.key} ${he.isM} ${s}`, a40, 'exact'),
  // netcfg
  form('net enable secret', (s) => `enable secret 5 $1$${fake.alnum(4)}$${s}`, () => fake.alnum(22), 'covers'),
  form('net bgp', (s) => `neighbor 10.0.0.1 password ${s}`, pw, 'exact'),
  form('net psk', (s) => `pre-shared-key ascii-text "${s}"`, pw, 'exact'),
  form('net snmp', (s) => `snmp-server community ${s} RO`, () => fake.alnum(12), 'exact'),
  form('net forti', (s) => `set psksecret ${s}`, pw, 'exact'),
  form('netrc', (s) => `machine api.example.com login ronen password ${s}`, pw, 'exact'),
  // version 5, Task 1: a value after the word password and a space, and a misspelled word
  form('bare password', (s) => `password ${s}`, pw, 'exact'),
  form('bare password in a line', (s) => `the new password ${s} works now`, pw, 'exact'),
  form('bare Password capital', (s) => `Password ${s}`, pw, 'exact'),
  form('bare passwd', (s) => `passwd ${s}`, pw, 'exact'),
  form('bare passphrase', (s) => `passphrase ${s}`, pw, 'exact'),
  form('bare passcode', (s) => `passcode ${s}`, pw, 'exact'),
  form('bare pwd', (s) => `pwd ${s}`, pw, 'exact'),
  form('bare pw', (s) => `pw ${s}`, pw, 'exact'),
  form('bare password quoted', (s) => `password "${s}"`, pw, 'exact'),
  form('typo bare', (s) => `passworn ${s}`, pw, 'exact'),
  form('typo colon', (s) => `pasword: ${s}`, pw, 'exact'),
  form('typo equals', (s) => `passwrod=${s}`, pw, 'exact'),
  form('typo sentence', (s) => `the passowrd is ${s}`, pw, 'exact'),
  form('typo with', (s) => `log in with pasword ${s}`, pw, 'exact'),
  form('typo in a name', (s) => `db_pasword=${s}`, pw, 'exact'),
  form('typo capital', (s) => `Pasword: ${s}`, pw, 'exact'),
  form('bare password then 32 hex', (s) => `password ${s}`, () => fake.hex(32), 'none'),
  form('bare password then a uuid', (s) => `password ${s}`, () => fake.uuid(), 'none'),
  form('typo bare then 32 hex', (s) => `passworn ${s}`, () => fake.hex(32), 'none'),
  // version 8, Task 3: a password with letters of any script, found whole in each line of the probe
  ...SCRIPT_KINDS.flatMap((k) => SCRIPT_LINES.map(([id, build]) => form(`v8 ${k} ${id}`, build, () => fake.scriptPassword(k), 'exact'))),
  form('v8 he pwd is, ל and a Hebrew value', (s) => `${he.pwd} ${he.is} ${s}`, () => 'ל' + fake.scriptPassword('hebrew'), 'exact'),
  form('v8 he pwd is, ב and a Hebrew value', (s) => `${he.pwd} ${he.is} ${s}`, () => 'ב' + fake.scriptPassword('hebrew'), 'exact'),
  form('v8 password colon, 7 Hebrew letters at the end of the line', (s) => `password: ${s}`, hebrewWord7, 'exact'),
  form('v8 db_password, two Hebrew words joined and a digit', (s) => `db_password=${s}`, () => `${fake.letters('hebrew', 4)}-${fake.letters('hebrew', 4)}22`, 'exact'),
  // version 8, Task 3: what stays clean, the value being the word that must not be masked
  form('v8 clean password colon, two Hebrew words of 5', (s) => `password: ${s} ${fake.letters('hebrew', 5)}`, () => fake.letters('hebrew', 5), 'none'),
  form('v8 clean password colon, a Hebrew word of 4', (s) => `password: ${s}`, () => fake.letters('hebrew', 4), 'none'),
  form('v8 clean password colon, an Arabic word of 4', (s) => `password: ${s}`, () => fake.letters('arabic', 4), 'none'),
  form('v8 clean he pwd, a Hebrew word of 6, too', (s) => `${he.pwd} ${s} ${he.tooMuch}`, () => fake.letters('hebrew', 6), 'none'),
  form('v8 clean the password is, a Cyrillic word of 8', (s) => `the password is ${s}`, () => fake.letters('cyrillic', 8), 'none'),
  form('v8 clean the password is, a Greek word of 8', (s) => `the password is ${s}`, () => fake.letters('greek', 8), 'none'),
  form('v8 clean the password is, four Arabic-Indic digits', (s) => `the password is ${s}`, arabicIndic4, 'none'),
  form('v8 clean he pwd, ב and a year', (s) => `${he.pwd} ב${s} ${he.soon}`, () => '20' + fake.digits(2), 'none'),
  form('v8 clean he pwd, ל, a hyphen and one digit', (s) => `${he.pwd} ל-${s} ${he.days}`, () => fake.digits(1), 'none'),
  form('v8 clean db_password, two Hebrew words joined, no digit', (s) => `db_password=${s}`, () => `${fake.letters('hebrew', 4)}-${fake.letters('hebrew', 4)}`, 'none'),
  form('v8 clean token, Hebrew letters glued after it', (s) => `token: ${a40()}${s}`, () => fake.letters('hebrew', 6), 'none'),
  // version 8, the fix wave: a password typed on the Hebrew layout, with / and ' inside it
  ...SCRIPT_LINES.map(([id, build]) => form(`v8 layout ${id}`, build, () => fake.layoutPassword(), 'exact')),
  // version 8, the fix wave: the word for a password and quoted Hebrew prose under a password name
  form('v8 clean json password, the Hebrew word for a password', (s) => `{"password": "${s}"}`, () => he.pwdWord, 'none'),
  form('v8 clean password colon, the Hebrew word for a password in single quotes', (s) => `password: '${s}'`, () => he.pwdWord, 'none'),
  form('v8 clean password colon, the Hebrew word for a password with its article', (s) => `password: ${s}`, () => he.pwd, 'none'),
  form('v8 clean json password, two Hebrew words of 3 and 5', (s) => `"password": "${s}"`, () => `${fake.letters('hebrew', 3)} ${fake.letters('hebrew', 5)}`, 'none'),
  form('v8 clean password equals, two quoted Hebrew words', (s) => `password = "${s}"`, () => `${fake.letters('hebrew', 4)} ${fake.letters('hebrew', 4)}`, 'none'),
  form('v8 clean json confirm_password, two Hebrew words', (s) => `"confirm_password": "${s}"`, () => `${fake.letters('hebrew', 5)} ${fake.letters('hebrew', 4)}`, 'none'),
  form('v8 clean password colon, a quoted Hebrew sentence of four words', (s) => `password: "${s}"`, () => [2, 5, 5, 4].map((n) => fake.letters('hebrew', n)).join(' '), 'none'),
]
