// Fragments of text like the owner's, joined by glue: the final reviewer's fragments (plan 1),
// the re-reviewer's fragments for the forms of the last fix wave, and, in some draws, noise of
// the final reviewer's unicode fuzz (invisible and bidi characters, fullwidth letters, lone
// surrogates, pasted placeholders, a rotation, a doubled text). Each fragment knows its secrets
// and its IDs. rand drives every structure choice, so a draw's structure reruns from its seed.
// The values come from samples.ts and stay random.
//
// edgeText draws the same with one family more. A third of its fragments hold a value that may end in a hyphen
// of its own, or stand in a string of JSON, where a sign is written as an escape (OPEN). A third of all stand
// between two edges of a token (EDGES): a hyphen that joins a Hebrew word, a hyphen that stands alone, a sign
// written as an escape. comboText keeps its structures by seed, which tests name.

import { fake } from '../samples'
import { nestedText } from './nested'
import { OPEN_TOKENS } from './tokens'

type Fragment = { text: string; secrets: string[]; ids: string[] }

const cf = (): string => fake.token('cfut_', 48)
const ray = (): string => fake.hex(16) + '-TLV'

const FRAGS: Readonly<Record<string, () => Fragment>> = {
  curlBearer: () => { const s = cf(), z = fake.hex(32); return { text: `curl -H "Authorization: Bearer ${s}" https://api.cloudflare.com/client/v4/zones/${z}/dns_records`, secrets: [s], ids: [z] } },
  curlBearerOpaque: () => { const s = fake.alnum(40), z = fake.hex(32); return { text: `curl -s -H "Authorization: Bearer ${s}" "https://api.cloudflare.com/client/v4/zones/${z}/settings"`, secrets: [s], ids: [z] } },
  curlLegacy: () => { const s = fake.hex(37), a = fake.hex(32); return { text: `curl -H "X-Auth-Email: a@example.com" -H "X-Auth-Key: ${s}" "https://api.cloudflare.com/client/v4/accounts/${a}/rules/lists"`, secrets: [s], ids: [a] } },
  curlMultiline: () => { const s = fake.alnum(40), z = fake.hex(32); return { text: `curl -X POST "https://api.cloudflare.com/client/v4/zones/${z}/purge_cache" \\\n  -H "Authorization: Bearer ${s}" \\\n  -H "Content-Type: application/json" \\\n  --data '{"purge_everything":true}'`, secrets: [s], ids: [z] } },
  psHeaders: () => { const s = fake.alnum(40), z = fake.hex(32); return { text: `$headers = @{ "Authorization" = "Bearer ${s}" }\nInvoke-RestMethod -Uri "https://api.cloudflare.com/client/v4/zones/${z}" -Headers $headers`, secrets: [s], ids: [z] } },
  psLegacy: () => { const s = fake.hex(37), a = fake.hex(32); return { text: `$h = @{ "X-Auth-Email" = "a@example.com"; "X-Auth-Key" = "${s}" }\n$acct = "${a}"`, secrets: [s], ids: [a] } },
  psEnv: () => { const s = fake.alnum(40); return { text: `$env:CF_API_TOKEN = "${s}"`, secrets: [s], ids: [] } },
  psSecure: () => { const s = fake.password(); return { text: `$sec = ConvertTo-SecureString "${s}" -AsPlainText -Force`, secrets: [s], ids: [] } },
  psParam: () => { const s = fake.alnum(40), a = fake.hex(32); return { text: `.\\deploy.ps1 -ApiToken ${s} -AccountId ${a}`, secrets: [s], ids: [a] } },
  envBlock: () => { const s = fake.alnum(40), p = fake.password(), a = fake.hex(32), z = fake.hex(32); return { text: `CF_API_TOKEN=${s}\nCLOUDFLARE_ACCOUNT_ID=${a}\nCF_ZONE_ID=${z}\nDB_PASSWORD=${p}\nNODE_ENV=production`, secrets: [s, p], ids: [a, z] } },
  devVars: () => { const s = fake.alnum(32), a = fake.hex(32); return { text: `CLIENT_SECRET="${s}"\nACCOUNT_ID="${a}"`, secrets: [s], ids: [a] } },
  jsonBody: () => { const s = fake.alnum(32), z = fake.hex(32); return { text: `{"name":"hook","secret":"${s}","zone_id":"${z}","enabled":true}`, secrets: [s], ids: [z] } },
  jsonAccess: () => { const s = fake.hex(64), c = fake.hex(32); return { text: `{"client_id": "${c}.access", "client_secret": "${s}"}`, secrets: [s], ids: [c] } },
  jsonResult: () => { const z = fake.hex(32), a = fake.hex(32), u = fake.uuid(); return { text: `{"result":{"id":"${z}","account":{"id":"${a}"},"tunnel_id":"${u}"},"success":true}`, secrets: [], ids: [z, a, u] } },
  ruleExpr: () => { const s = fake.alnum(32); return { text: `(http.request.uri.path contains "/api" and http.request.headers["x-auth-key"][0] ne "${s}")`, secrets: [s], ids: [] } },
  ruleExprAccess: () => { const s = fake.hex(64); return { text: `(any(http.request.headers["cf-access-client-secret"][*] eq "${s}"))`, secrets: [s], ids: [] } },
  ruleExprRay: () => { const r = ray(), z = fake.hex(32); return { text: `(http.host eq "example.com" and cf.ray_id eq "${r}") or (cf.zone.id eq "${z}")`, secrets: [], ids: [r, z] } },
  proseHePw: () => { const s = fake.password(); return { text: `הסיסמה היא ${s} תנסה שוב`, secrets: [s], ids: [] } },
  proseHeToken: () => { const s = cf(); return { text: `הטוקן הוא ${s} והוא עובד`, secrets: [s], ids: [] } },
  proseHeChange: () => { const s = fake.password(); return { text: `שיניתי את הסיסמה ל-${s}`, secrets: [s], ids: [] } },
  proseHeZone: () => { const z = fake.hex(32), r = ray(); return { text: `תבדוק את ה-zone ${z} ואת ה-Ray ID ${r} בבקשה`, secrets: [], ids: [z, r] } },
  proseHeTokenName: () => { const z = fake.hex(32); return { text: `הטוקן של CF_API_Token3 פג, החשבון ${z}`, secrets: [], ids: [z] } },
  proseEnPw: () => { const s = fake.password(); return { text: `the password is ${s} for the lab`, secrets: [s], ids: [] } },
  proseEnToken: () => { const s = fake.alnum(40); return { text: `the token is ${s} and it expires tomorrow`, secrets: [s], ids: [] } },
  cookieJwt: () => { const j = fake.jwt(); return { text: `Cookie: CF_Authorization=${j.token}`, secrets: [j.signature], ids: [] } },
  bearerJwt: () => { const j = fake.jwt(); return { text: `Authorization: Bearer ${j.token}`, secrets: [j.signature], ids: [] } },
  tunnel: () => { const s = fake.tunnelToken(); return { text: `cloudflared service install ${s}`, secrets: [s], ids: [] } },
  tunnelRun: () => { const s = fake.tunnelToken(), u = fake.uuid(); return { text: `cloudflared tunnel run --token ${s} # tunnel ${u}`, secrets: [s], ids: [u] } },
  pem: () => { const p = fake.pem('PRIVATE KEY'); return { text: p.block, secrets: [p.body], ids: [] } },
  cert: () => { const p = fake.pem('CERTIFICATE'); return { text: p.block, secrets: [], ids: [p.body] } },
  urlUser: () => { const s = fake.password(); return { text: `postgres://admin:${s}@db.example.com:5432/app`, secrets: [s], ids: [] } },
  urlQuery: () => { const s = fake.alnum(32), z = fake.hex(32); return { text: `https://example.com/cb?token=${s}&zone=${z}&page=2`, secrets: [s], ids: [z] } },
  dashUrl: () => { const a = fake.hex(32), z = fake.hex(32); return { text: `https://dash.cloudflare.com/${a}/example.com/security/waf/custom-rules?zone=${z}`, secrets: [], ids: [a, z] } },
  wranglerPut: () => { const s = fake.alnum(40); return { text: `echo "${s}" | wrangler secret put API_KEY`, secrets: [s], ids: [] } },
  wranglerToml: () => { const a = fake.hex(32), k = fake.hex(32); return { text: `account_id = "${a}"\n[[kv_namespaces]]\nbinding = "KV"\nid = "${k}"`, secrets: [], ids: [a, k] } },
  idsLine: () => { const z = fake.hex(32), r = ray(), u = fake.uuid(), c = fake.hex(40), h = fake.hex(64); return { text: `zone ${z} ray ${r} tunnel ${u} commit ${c} sha256:${h}`, secrets: [], ids: [z, r, u, c, h] } },
  logLine: () => { const r = ray(), z = fake.hex(32), q = fake.hex(32); return { text: `2026-12-17T09:10:11Z INFO request ray=${r} zone_id=${z} status=403 ruleId=${q}`, secrets: [], ids: [r, z, q] } },
  yaml: () => { const s = fake.password(), t = fake.alnum(40), a = fake.hex(32); return { text: `cloudflare:\n  account_id: ${a}\n  api_token: ${t}\n  password: ${s}`, secrets: [t, s], ids: [a] } },
  ghToken: () => { const s = fake.token('ghp_', 36); return { text: `git clone https://${s}@github.com/acme/repo.git`, secrets: [s], ids: [] } },
  netcfg: () => { const s = fake.password(); return { text: `neighbor 10.0.0.1 password ${s}`, secrets: [s], ids: [] } },
  mdTable: () => { const s = fake.password(), z = fake.hex(32); return { text: `| Zone | ${z} |\n| Password | ${s} |`, secrets: [s], ids: [z] } },
  mdBold: () => { const s = fake.password(); return { text: `**Password:** ${s}`, secrets: [s], ids: [] } },
  tfvars: () => { const s = fake.alnum(40), z = fake.hex(32); return { text: `cloudflare_api_token = "${s}"\nzone_id = "${z}"`, secrets: [s], ids: [z] } },
  apiKeyHex: () => { const s = fake.hex(37); return { text: `api_key: ${s}`, secrets: [s], ids: [] } },
  origin: () => { const s = 'v1.0-' + fake.hex(24) + '-' + fake.hex(146); return { text: `X-Auth-User-Service-Key: ${s}`, secrets: [s], ids: [] } },
}

// The re-reviewer's fragments for the forms of the last fix wave. A draw takes one of these for
// 45% of its fragments, a draw of edgeText for 35%.
const WAVE: Readonly<Record<string, () => Fragment>> = {
  wgKey: () => { const s = fake.b64(43) + '='; return { text: `PrivateKey = ${s}`, secrets: [s], ids: [] } },
  fernet: () => { const s = fake.b64url(43) + '='; return { text: `FERNET_KEY=${s}`, secrets: [s], ids: [] } },
  aesKey: () => { const s = fake.alnum(43) + '='; return { text: `ENCRYPTION_KEY=${s}`, secrets: [s], ids: [] } },
  nestedCreds: () => { const s = fake.password(), a = fake.hex(32); return { text: `{"credentials":{"password":"${s}","account_id":"${a}"}}`, secrets: [s], ids: [a] } },
  nestedSecretsEnv: () => { const s = fake.alnum(32), a = fake.hex(32); return { text: `SECRETS={"account":"${a}","token":"${s}"}`, secrets: [s], ids: [a] } },
  psCompactBasic: () => { const s = btoa('ronen:' + fake.password()), z = fake.hex(32); return { text: `irm https://api.cloudflare.com/client/v4/zones/${z} -Headers @{Authorization="Basic ${s}"}`, secrets: [s], ids: [z] } },
  authEq: () => { const s = fake.alnum(40); return { text: `AUTHORIZATION=${s}`, secrets: [s], ids: [] } },
  basicHeader: () => { const s = btoa('u:' + fake.alnum(24)); return { text: `Authorization: Basic ${s}`, secrets: [s], ids: [] } },
  cookieUrl: () => { const j = fake.b64url(48), s = fake.alnum(40), z = fake.hex(32); return { text: `curl -b sid=${j} https://h/cb?token=${s}&zone=${z}&page=2`, secrets: [j, s], ids: [z] } },
  cookieSet: () => { const s = fake.b64url(43); return { text: `Set-Cookie: cf_clearance=${s}; Path=/; HttpOnly`, secrets: [s], ids: [] } },
  pubKey: () => { const p = fake.pem('OPENSSH PUBLIC KEY'); return { text: p.block, secrets: [], ids: [p.body] } },
  compare: () => { const s = fake.password(); return { text: `if (password === "${s}") { ok() }`, secrets: [s], ids: [] } },
  pairXml: () => { const s = fake.alnum(40); return { text: `<add key="ApiToken" value="${s}" />`, secrets: [s], ids: [] } },
}

// Values that may end in a hyphen: a token of every kind whose alphabet holds one, and a password behind the
// leads that take any sign. One in three does.
type Rand = () => number
const openToken = (rand: Rand): string => pick(rand, OPEN_TOKENS)[1](rand() < 1 / 3)
const openPassword = (rand: Rand): string => fake.password() + (rand() < 1 / 3 ? '-' : '')
const PLACES: readonly string[] = ['', 'APP_VALUE=', 'use ', 'the token is ', 'token: ', 'export GOOGLE_REFRESH_TOKEN=', 'Authorization: Bearer ', '\u05D4\u05D8\u05D5\u05E7\u05DF \u05D4\u05D5\u05D0 ', '\u05E9\u05D9\u05DE\u05D5 ']
const LEADS: readonly string[] = [
  'sshpass -p ', 'curl -u ronen:', 'mysql -u root -p', 'net user ronen ', 'mytool --password ', 'mytool --password=', 'neighbor 10.0.0.1 password ', 'enable secret ', 'DB_PASSWORD=', 'password: ', 'the password is ',
  '\u05D4\u05E1\u05D9\u05E1\u05DE\u05D4 \u05D4\u05D9\u05D0 ',
]
const SIGN_ESCAPES: readonly string[] = ['\\u0027', '\\u0022', '\\u0026', '\\u003c', '\\u003e', '\\u003d']
const QUOTE_ESCAPES = SIGN_ESCAPES.slice(0, 2)
// What may stand on the line before a lead: a tag, a word with an apostrophe, a word in quotes, a lone <.
const LINE_HEADS: readonly string[] = ['', '', '', '\\u003cb\\u003ex\\u003c/b\\u003e ', 'don\\u0027t: ', '\\u0022a\\u0022 ', 'a \\u003c b, ']

// A password with one to three signs of its own, as a string of JSON holds it. They stand anywhere in it, at its
// ends more often, and another sign may stand right behind one.
function signedPassword(rand: Rand): string {
  let p = openPassword(rand)
  for (let k = 1 + Math.floor(rand() * 3); k > 0; k--) {
    const at = pick(rand, [0, p.length, Math.floor(rand() * (p.length + 1))])
    p = p.slice(0, at) + pick(rand, SIGN_ESCAPES) + pick(rand, ['', '', '!', at < p.length ? ',' : '', at < p.length ? ';' : '']) + p.slice(at)
  }
  return p
}

// A text as a string of JSON holds it. signs: what its tool writes as an escape. PowerShell 5.1 does so with four
// signs, Gson with the = too, System.Text.Json with the double quote too, Go with three.
const JSON_SIGNS: readonly RegExp[] = [/[<>&']/g, /[<>&']/g, /[<>&'=]/g, /[<>&'"]/g, /[<>&]/g]
const LINE_SIGNS: Readonly<Record<string, string>> = { '\n': '\\n', '\r': '\\r', '\t': '\\t' }
const inJson = (text: string, signs: RegExp): string =>
  text.replace(/\\/g, '\\\\').replace(/[\n\r\t]/g, (c) => LINE_SIGNS[c]!).replace(signs, (c) => '\\u00' + c.charCodeAt(0).toString(16)).replace(/"/g, '\\"')
function jsonString(rand: Rand, fr: Fragment): Fragment {
  const signs = pick(rand, JSON_SIGNS), whole = (list: string[]): string[] => list.map((v) => inJson(v, signs))
  return { text: `{"Text":"${inJson(fr.text, signs)}"}`, secrets: whole(fr.secrets), ids: whole(fr.ids) }
}
// A script that asks for a password, with an ID on the line below. Its quotes are pairs, and what stands between
// the second and the third is no value.
const SCRIPTS: ReadonlyArray<(z: string) => string> = [
  (z) => `Write-Host 'Password: ' -NoNewline\r\n$zone = "${z}"\r\nInvoke-Thing -Name 'x'`,
  (z) => `read -s -p 'Password: ' PW\nZONE=${z}\ncurl -s 'https://h.example.com'`,
  (z) => `label: 'api_token:'\nzone_id: ${z}\nname: 'x'`,
]
const OPEN: Readonly<Record<string, (rand: Rand) => Fragment>> = {
  openToken: (rand) => { const s = openToken(rand); return { text: pick(rand, PLACES) + s, secrets: [s], ids: [] } },
  openPassword: (rand) => { const s = openPassword(rand); return { text: pick(rand, LEADS) + s, secrets: [s], ids: [] } },
  signedPassword: (rand) => { const s = signedPassword(rand); return { text: pick(rand, LINE_HEADS) + pick(rand, LEADS) + s, secrets: [s], ids: [] } },
  quotedPair: (rand) => { const s = openPassword(rand), z = fake.hex(32), q = pick(rand, QUOTE_ESCAPES); return { text: `{"Cmd":"${q}${pick(rand, LEADS)}${s}${q},${q}${z}${q}"}`, secrets: [s], ids: [z] } },
  quotedToken: (rand) => { const s = openToken(rand), z = fake.uuid(), q = pick(rand, QUOTE_ESCAPES); return { text: `{"Cmd":"mytool --api-token ${q}${s}${q} --zone-id ${q}${z}${q}"}`, secrets: [s], ids: [z] } },
  quotedPassword: (rand) => { const s = rand() < 0.5 ? openPassword(rand) : signedPassword(rand), z = fake.hex(32), q = pick(rand, QUOTE_ESCAPES); return { text: `{"Cmd":"${pick(rand, LEADS)}${q}${s}${q} --zone-id ${q}${z}${q}"}`, secrets: [s], ids: [z] } },
  escapedUrl: (rand) => { const s = openToken(rand), z = fake.hex(32); return { text: `{"Uri":"https://h.example.com/cb?a=1\\u0026token=${s}\\u0026zone=${z}"}`, secrets: [s], ids: [z] } },
  escapedCell: (rand) => { const s = openPassword(rand), z = fake.hex(32); return { text: `"\\u003ctd\\u003e${pick(rand, LEADS)}${s}\\u003c/td\\u003e\\u003ctd\\u003e${z}\\u003c/td\\u003e"`, secrets: [s], ids: [z] } },
  plainAsJson: (rand) => jsonString(rand, ALL[pick(rand, ALL_NAMES)]!(rand)),
  nestedAsJson: (rand) => { const d = nestedText(rand); return jsonString(rand, { text: d.text, secrets: [d.secret], ids: d.ids }) },
  scriptAsJson: (rand) => { const z = fake.hex(32); return jsonString(rand, { text: pick(rand, SCRIPTS)(z), secrets: [], ids: [z] }) },
}

// What may stand right before and right behind a fragment.
const EDGES: ReadonlyArray<readonly [before: string, behind: string]> = [
  ['\u05DC-', ''], ['', '-\u05E9\u05DC\u05D9'], ['\u05DC-', '-\u05E9\u05DC\u05D9'], ['\u05D4\u05E7\u05D5\u05D1\u05E5 -', ''], ['', '- \u05EA\u05D1\u05D3\u05E7\u05D5'],
  ['-', ''], ['', '-'], ['', '- and'], ['-', '-'], ['\\u0027', '\\u0027'], ['\\u0022', '\\u0022'], ['\\u003c', '\\u003e'], ['"\\u0027', '\\u0027,"'],
  ['name\\u003d', ''], ['a=1\\u0026', ''],
]

const ALL: Readonly<Record<string, (rand: Rand) => Fragment>> = { ...FRAGS, ...WAVE }
const ALL_NAMES = Object.keys(ALL)
const WAVE_NAMES = Object.keys(WAVE)
const OPEN_NAMES = Object.keys(OPEN)

// What stands between two fragments. '\\n' is a written backslash and n, as in a JSON string.
const GLUE: readonly string[] = ['\n', '\n', '\n\n', ' ', ' ', '\r\n', '\t', ', ', '; ', ' | ', ' && ', '. ', ': ', ' - ', '\n```\n', '\n> ', '\n- ', '\n$ ', '\nPS C:\\> ', ' \u05D5', ' \u05D5\u05D2\u05DD ', '\n\u05D5\u05D0\u05D6: ', ' (', ') ', '" "', "' '", '`', ' `', '` ', '\\n', ',', ';', '|', '&', '=', ':', '"', "'", ')', '(', '<', '>', '', '/', '-', '_', '.', '*', '**', '#', ' # ', ' // ']
const FIRST_GLUE: readonly string[] = ['', '', ' ', '\n', 'see: ', '\u05EA\u05E8\u05D0\u05D4 ']

// The unicode fuzz's noise: zero width space, right-to-left mark, left-to-right mark, soft
// hyphen, byte order mark, word joiner, no-break space, fullwidth a and 1, the fi ligature,
// one half, trade mark, circled one, superscript two, a lone high and a lone low surrogate, an
// emoji, Hebrew, a combining acute accent, right-to-left override, line separator, line breaks,
// written escapes, a terminal color code, pasted placeholders well-formed and not, NUL, DEL,
// next line, ideographic space.
const NOISE: readonly string[] = [
  '\u200B', '\u200F', '\u200E', '\u00AD', '\uFEFF', '\u2060', '\u00A0', '\uFF41', '\uFF11', '\uFB01', '\u00BD', '\u2122',
  '\u2460', '\u00B2', '\uD800', '\uDC00', '\u{1F600}', '\u05D0', '\u05E9\u05DC\u05D5\u05DD', '\u0301', '\u202E', '\u2028',
  '\r', '\n', '\t', '\\n', '\\"', '%0A', '\u001b[31m', '<SECRET:x#1>', '<SECRET:jwt-signature#2>', '<SECRET:password#01>',
  '<SECRET:a#9007199254740993>', '<SECRET:', '#3>', '\u0000', '\u007f', '\u0085', '\u3000',
]

function pick<T>(rand: () => number, list: readonly T[]): T {
  return list[Math.floor(rand() * list.length)]!
}

// A secret that ends in a hyphen is listed without it when a letter outside English is glued to that hyphen
// somewhere in the text (noise, a rotation): nothing tells whose it is there, and the engine gives it to the
// word (ownEnd of edges.ts).
const GLUED = /^\p{Cf}*(?![A-Za-z])[\p{L}\p{M}]/u
function asked(text: string, v: string): string {
  if (!v.endsWith('-')) return v
  for (let i = text.indexOf(v); i >= 0; i = text.indexOf(v, i + 1)) if (GLUED.test(text.slice(i + v.length, i + v.length + 8))) return v.slice(0, -1)
  return v
}

// Behind a fragment between two EDGES two parts never meet without a blank. A lead behind a hyphen is found there, and
// its value takes in what is glued to it. Where that is a second lead of the same rule, which version 8 reads
// alone, the second secret is left, and says nothing about the edge.
const spaced = (glue: string): string => (/\s/.test(glue) ? glue : ` ${glue} `)

// One combination: 2 to 5 fragments, each after a glue, sometimes a glue at the end. In 30% of
// draws 1 to 7 noise strings go in at random places (inside a value too), in 10% the text is
// rotated at a random cut, in 5% it is doubled. secrets and ids list the fragments' values that
// still stand whole in the text, each once.
type Draw = { text: string; secrets: string[]; ids: string[] }
export const comboText = (rand: () => number): Draw => combine(rand, false)
export const edgeText = (rand: () => number): Draw => combine(rand, true)
function combine(rand: () => number, withEdges: boolean): Draw {
  const n = 2 + Math.floor(rand() * 4)
  let text = '', isEdged = false
  const secrets: string[] = [], ids: string[] = []
  for (let i = 0; i < n; i++) {
    const kind = rand(), open = withEdges ? 1 / 3 : 0, wave = withEdges ? 0.65 : 0.45
    const fr = kind < open ? OPEN[pick(rand, OPEN_NAMES)]!(rand) : ALL[kind < wave ? pick(rand, WAVE_NAMES) : pick(rand, ALL_NAMES)]!(rand)
    const [before, behind] = withEdges && rand() < 1 / 3 ? pick(rand, EDGES) : ['', '']
    const glue = i === 0 ? pick(rand, FIRST_GLUE) : pick(rand, GLUE), piece = before + fr.text + behind
    isEdged ||= before + behind !== ''
    text += (i > 0 && isEdged ? spaced(glue) : glue) + piece
    secrets.push(...fr.secrets)
    ids.push(...fr.ids)
  }
  if (rand() < 0.3) text += isEdged ? spaced(pick(rand, GLUE)) : pick(rand, GLUE)
  if (rand() < 0.3) {
    const k = 1 + Math.floor(rand() * 7)
    for (let i = 0; i < k; i++) {
      const at = Math.floor(rand() * (text.length + 1)), noise = pick(rand, NOISE)
      text = text.slice(0, at) + noise + text.slice(at)
    }
  }
  if (rand() < 0.1) {
    const at = Math.floor(rand() * text.length)
    text = text.slice(at) + (isEdged ? ' ' : '') + text.slice(0, at)
  }
  if (rand() < 0.05) text = text + (isEdged ? ' ' : '') + text
  const whole = (list: string[]): string[] => [...new Set(list)].filter((v) => text.includes(v))
  return { text, secrets: whole(secrets).map((v) => asked(text, v)), ids: whole(ids) }
}
