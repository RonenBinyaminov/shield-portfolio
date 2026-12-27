// A text that a converter turned into Markdown, where a backslash stands before every underscore, and with some of
// them before other signs that a token holds (normalize.ts): what the rules and the session make of it is what they
// make of the text that was meant. Every value is made up at run time, and a failing assertion prints names, counts and
// booleans, never a value.
import { expect, test } from 'claude-code/testing'

import { OPEN_TOKENS, PREFIX_SAMPLES, STRUCTURAL_SAMPLES, type TokenSample } from './gen/tokens'
import { restore } from './mask'
import { applyMask, findIn, KEYS, OUTPUT, SessionValues, TYPED, type Found, type MaskOutcome, type Policy } from './pipeline'
import { fake } from './samples'

const written = (text: string): string => text.replace(/_/g, '\\_')
const writtenAll = (text: string): string => text.replace(/[_.~=+-]/g, '\\$&')
const meant = (text: string): string => text.replace(/\\+([_.~=+-])/g, '$1')
// The same as a server returns it in JSON, where each of these backslashes stands twice.
const json = (text: string): string => JSON.stringify(text).slice(1, -1)
// What the converters write by their own documentation: turndown, and markdownify as it comes and with escape_misc.
const CONVERTERS: readonly [string, RegExp][] = [['turndown', /[\\*`[\]_]/g], ['markdownify', /[*_]/g], ['markdownify with escape_misc', /[\\&<`>~=|+*_]/g]]
const DOORS: readonly [Found['door'], Policy][] = [['typed', TYPED], ['tool-result', OUTPUT]]
const run = (text: string, s: SessionValues, [door, policy]: readonly [Found['door'], Policy] = DOORS[0]!): MaskOutcome => applyMask(findIn(text, door, policy, s), s)
const whole = (v: string): TokenSample => ({ text: v, value: v })

const KINDS: readonly [string, () => TokenSample][] = [
  ...[...Object.entries(PREFIX_SAMPLES), ...Object.entries(STRUCTURAL_SAMPLES)].flatMap(([id, makes]) => makes.map((make): [string, () => TokenSample] => [id, make])),
  ...OPEN_TOKENS.map(([id, make]): [string, () => TokenSample] => [`${id} in base64url`, () => whole(make(false))]),
]

// What a dot written so opens is short here: the host of a webhook, and an OAuth token drawn with twelve characters
// at its end.
const isShort = (id: string, text: string): boolean => id === 'slack-webhook' || (id === 'cloudflare-oauth-token' && text.includes('.'))
test('every kind of token is masked with its underscores written so, typed and printed, and the session holds the token that was meant', { timeoutMs: 60_000 }, () => {
  for (const [id, make] of KINDS) for (let i = 0; i < 6; i++) {
    const { text } = make(), line = `the deploy uses ${text} until May`
    for (const write of [written, writtenAll]) for (const page of [write, (t: string) => `{"text":"${json(write(t))}"}`]) for (const door of DOORS) {
      if (write(text) === text || (write === writtenAll && isShort(id, text))) continue
      const [plain, its] = [new SessionValues(1), new SessionValues(1)], a = run(page === write ? line : `{"text":"${json(line)}"}`, plain, door), b = run(page(line), its, door)
      expect([id, door[0], a.masked.length > 0, meant(b.text) === a.text, b.masked.map((m) => m.rule).join() === a.masked.map((m) => m.rule).join()]).toEqual([id, door[0], true, true, true])
      expect([id, door[0], a.masked.map((m) => its.vault.valueOf(m.n) === plain.vault.valueOf(m.n))]).toEqual([id, door[0], a.masked.map(() => true)])
    }
  }
})

// A line's end as JSON writes it, or a quote, right before the token and behind it.
test('a token that stands right behind the end of a line in JSON is masked as it is there without the backslashes', () => {
  for (const [id, make] of KINDS) for (const [before, behind] of [['{"log":"first\\n', '\\nlast"}'], ['x\\r\\n', '\\r\\n'], ['{\\u0022t\\u0022:\\u0022', '\\u0022}'], ['a\\t', ' b']] as const) {
    const text = `${before}${make().text}${behind}`, a = run(text, new SessionValues(1)), b = run(written(text), new SessionValues(1))
    expect([id, before.length, meant(b.text) === meant(a.text)]).toEqual([id, before.length, true])
  }
})

// Italics, which turndown and others write between underscores, and bold between two of them.
const ITALICS: readonly ((t: string) => string)[] = [
  (t) => `_${t}_`, (t) => `see _${t}_ now`, (t) => `(_${t}_)`, (t) => `it is _${t}_.`, (t) => `see **_${t}_** now`, (t) => `see __${t}__ now`, (t) => `see ___${t}___ now`, (t) => `| key | _${t}_ |`, (t) => `"_${t}_"`, (t) => `keys:\n_${t}_\nend`,
  // a sentence in italics, with the token at one end of it
  (t) => `_it runs with ${t}_ and so on`, (t) => `see _${t} is new_ now`,
]
const TIGHT = 10
test('a token in italics or in bold is masked, and where the underscores stand right around it the session holds the token alone', { timeoutMs: 60_000 }, () => {
  for (const [id, make] of KINDS) for (const [k, place] of ITALICS.entries()) for (const write of [(t: string) => t, written, (t: string) => json(written(t))]) for (const door of DOORS) {
    const { text, value } = make(), s = new SessionValues(1), page = place(write(text)), out = run(write === written || page.includes(text) ? page : `{"text":"${json(place(written(text)))}"}`, s, door), left = (value.match(/[A-Za-z0-9]{8,}/g) ?? []).filter((x) => out.text.includes(x))
    if (text.includes('\n')) continue
    expect([id, k, door[0], left.length]).toEqual([id, k, door[0], 0])
    // nothing tells whose the last one is where the token ends in a hyphen or an underscore of its own
    if (k < TIGHT && /[A-Za-z0-9]$/.test(value)) expect([id, k, door[0], out.masked.some((m) => s.vault.valueOf(m.n) === value), value !== text || /_<SECRET:[^>]+>_/.test(meant(out.text))]).toEqual([id, k, door[0], true, true])
  }
})
test('an ID, a hash and a name in italics or in bold stay in sight, and so does a token that is a part of a longer name', () => {
  const plain = [() => fake.hex(32), () => fake.hex(16), () => fake.uuid(), () => `local_${fake.uuid()}`, () => fake.hex(40), () => fake.hex(64), () => 'my-app_v2.tar.gz']
  for (const [n, make] of plain.entries()) for (const [k, place] of ITALICS.entries()) for (const write of [(t: string) => t, written]) for (const door of DOORS) {
    const text = place(write(make()))
    expect([n, k, door[0], run(text, new SessionValues(1), door).text === text]).toEqual([n, k, door[0], true])
  }
  for (const around of [(t: string) => `my_${t} end`, (t: string) => `see ${t}_prod end`]) expect(run(around(fake.token('ghp_', 36)), new SessionValues(1)).masked.length).toBe(0)
})

// Some programs write a backslash before each slash in JSON (PHP does as it comes).
test('a token that holds a slash, and a password in an address, are masked in JSON that writes a backslash before it', () => {
  const slashed = (text: string): string => json(text).replace(/\//g, '\\/')
  const address = (): TokenSample => ({ text: ['postgres', '://app:', `K${fake.alnum(11)}7`, '@db.example.test/x'].join(''), value: '' })
  let asked = 0
  for (const [id, make] of [...KINDS, ['a password in an address', address] as const]) for (let i = 0; i < 12; i++) for (const door of DOORS) {
    const { text } = make(), line = `it uses ${text} until May`
    if (!text.includes('/')) continue
    const [plain, its] = [new SessionValues(1), new SessionValues(1)], a = run(`{"text":"${json(line)}"}`, plain, door), b = run(`{"text":"${slashed(line)}"}`, its, door)
    asked++
    expect([id, door[0], a.masked.length > 0, b.text.replace(/\\\//g, '/') === a.text, a.masked.every((m) => its.vault.valueOf(m.n) === plain.vault.valueOf(m.n))]).toEqual([id, door[0], true, true, true])
  }
  expect(asked > 100).toBe(true)
})

// Every place that a rule knows, with a value that begins with an underscore or a hyphen, or with a password that
// holds signs.
const SLOTS: readonly ((v: string, pw: string) => string)[] = [
  (v) => `Cookie: sessionid=${v}; theme=dark`, (v) => `Set-Cookie: cf_clearance=${v}; Path=/`, (v) => `Authorization: Bearer ${v}`, (v) => `X-Auth-Key: ${v}`, (v) => `curl -H "X-Api-Key: ${v}" https://h.example.com/`, (v) => `https://h.example.com/cb?access_token=${v}&state=1`,
  (v) => `tool login --token ${v}`, (v) => `tool login --token=${v}`, (v) => `client_secret: ${v}`, (v) => `client_secret=${v}`, (v) => `"client_secret": "${v}"`, (v) => `__password__: ${v}`, (v) => `//registry.example.com/:_authToken=${v}`,
  (v) => `(http.request.headers["x-origin-secret"][0] ne "${v}")`, (v) => `any(http.request.headers["x-api-key"][*] eq "${v}")`,
  (_, pw) => ['postgres', '://my_app:', pw, '@db.example.test:5432/app'].join(''), (_, pw) => `password: ${pw}`, (_, pw) => `DB_PASSWORD="${pw}"`, (_, pw) => `mysql --password=${pw} -h db`,
]
test('nothing of a value is readable in the page of a converter where it is masked in the text that was meant', { timeoutMs: 60_000 }, () => {
  const readable = (text: string, v: string): boolean => (v.match(/[A-Za-z0-9]{4,}/g) ?? []).some((x) => text.includes(x))
  const asked = new Set<string>()
  for (const [name, signs] of CONVERTERS) for (const [k, slot] of SLOTS.entries()) for (const lead of ['_', '-', 'K']) for (const sign of ['*', '!', '#', '+', '=', '~', '_', '-']) for (const door of DOORS) {
    const v = lead + fake.b64url(43), pw = `K${fake.alnum(5)}${sign}${fake.alnum(5)}7`, text = slot(v, pw)
    // a value that begins with a hyphen is another flag behind some
    if (readable(run(text, new SessionValues(1), door).text, `${v} ${pw}`)) continue
    asked.add(`${k} ${lead} ${door[0]}`)
    expect([name, k, lead, sign, door[0], readable(run(text.replace(signs, '\\$&'), new SessionValues(1), door).text, `${v} ${pw}`)]).toEqual([name, k, lead, sign, door[0], false])
    // and in italics. A password of two words is a name to a keyword rule with the closing underscore behind it
    if (!/[_-]/.test(sign)) expect([name, k, lead, sign, door[0], 'italics', readable(run(`see _${text.replace(signs, '\\$&')}_ now`, new SessionValues(1), door).text, `${v} ${pw}`)]).toEqual([name, k, lead, sign, door[0], 'italics', false])
    // and in JSON
    if (readable(run(JSON.stringify({ text }), new SessionValues(1), door).text, `${v} ${pw}`)) continue
    asked.add(`${k} ${lead} ${door[0]} in JSON`)
    expect([name, k, lead, sign, door[0], readable(run(JSON.stringify({ text: text.replace(signs, '\\$&') }), new SessionValues(1), door).text, `${v} ${pw}`)]).toEqual([name, k, lead, sign, door[0], false])
  }
  for (const k of SLOTS.keys()) for (const [door] of DOORS) expect([k, door, asked.has(`${k} _ ${door}`), asked.has(`${k} K ${door}`)]).toEqual([k, door, true, true])
})

// #: the value.
const NAMES = [
  'client_secret: #', 'api_key=#', 'DB_PASSWORD: #', '{"access_token": "#"}', 'export AWS_SECRET_ACCESS_KEY="#"', 'my_db_password = #', 'const api_secret = "#"', '| Name | Value |\n|---|---|\n| client_secret | # |',
  'variable "db_password" { default = "#" }', '--auth_token #', 'X_API_KEY: #',
]
test('a value behind a name that is written so is masked as it is behind the name', () => {
  for (const name of NAMES) for (const make of [() => fake.alnum(40), () => fake.hex(64), () => `7${fake.password()}2`, () => `7${fake.alnum(9)}_${fake.alnum(9)}2`]) for (const door of DOORS) {
    const v = make(), text = name.replace('#', () => v), [plain, its] = [new SessionValues(1), new SessionValues(1)], a = run(text, plain, door), b = run(written(text), its, door)
    expect([name, door[0], a.masked.length, meant(b.text) === a.text, its.vault.valueOf(1) === plain.vault.valueOf(1)]).toEqual([name, door[0], 1, true, true])
  }
})

test('a token that was typed as it is comes back written so under its number, and the other way round, also where the session looks for known values alone', () => {
  const v = fake.token('ghp_', 36), text = `see ${v} and ${v}`
  for (const [first, then] of [[text, written(text)], [written(text), text], [text, json(written(text))], [json(written(text)), text]] as const) for (const [door, policy] of [...DOORS, ['other', KEYS]] as const) {
    const s = new SessionValues(1)
    run(first, s)
    const out = run(then, s, [door, policy])
    expect([door, out.masked.map((m) => m.n), out.text.includes(v), out.text.includes(v.slice(4)), s.vault.entries().length, s.vault.valueOf(1) === v]).toEqual([door, [1, 1], false, false, 1, true])
    // and in base64 it is the token that is looked for
    expect(run(`see ${btoa(v)}`, s, [door, policy]).masked.map((m) => m.n)).toEqual([1])
  }
})

test('a token behind a path of Windows is masked in the page of a converter, which writes the backslashes of the path twice', () => {
  const v = fake.token('ghp_', 36), path = `C:\\keys\\${v}`, page = path.replace(/[\\*`[\]_]/g, '\\$&')
  for (const text of [path, page, JSON.stringify({ text: page })]) for (const door of DOORS) {
    const s = new SessionValues(1), out = run(text, s, door)
    expect([text.length, door[0], out.text.includes(v.slice(4)), s.vault.valueOf(1) === v]).toEqual([text.length, door[0], false, true])
  }
})

test('what goes back in the place of a placeholder is the token, without the backslashes', () => {
  const v = fake.token('npm_', 36)
  for (const x of [written(v), json(written(v))]) {
    const s = new SessionValues(1), out = run(`use ${x} here`, s)
    expect([x.length, out.masked.length, restore(out.text, s.vault) === `use ${v} here`, out.masked[0]!.length]).toEqual([x.length, 1, true, x.length])
  }
})

test('a value of My secrets that comes as Markdown writes it is told by its name there and counts as listed', () => {
  const v = `${fake.alnum(6)}_${fake.alnum(6)}`
  for (const text of [v, written(v)]) {
    const s = new SessionValues(1)
    s.setMine([{ name: 'MADE_UP', value: v }])
    expect([text === v, run(`it is ${text} here`, s).masked.map((m) => m.type), s.listed().map((t) => t === v)]).toEqual([text === v, ['your MADE_UP'], [true]])
  }
})

test('what a longer find holds is learned as the value that was meant', () => {
  const v = `K${fake.alnum(6)}_${fake.alnum(6)}7`, command = `curl -u admin:${v} https://api.corp-internal.net/x`
  // the longer find is the hit of a value that the session knows, and one of a rule
  for (const [name, first, text] of [['a known value', `credentials: admin:${v}`, command], ['a rule', '', `password: "${command}"`]] as const) for (const x of [text, written(text)]) {
    const s = new SessionValues(1)
    run(first, s)
    run(x, s)
    expect([name, x === text, s.vault.keyOf(v) !== undefined, s.vault.keyOf(written(v)), run(`${v} does not work for me`, s).masked.map((m) => m.n), s.vault.valueOf(2) === v]).toEqual([name, x === text, true, undefined, [2], true])
  }
})

test('a value that he lets go between the look and the mask passes as Markdown writes it too', () => {
  const v = `K${fake.alnum(6)}_${fake.alnum(6)}7`
  for (const x of [v, written(v)]) {
    const s = new SessionValues(1)
    run(`password: ${v}`, s)
    const text = `see ${x} here`, found = findIn(text, 'typed', TYPED, s)
    s.release(1)
    expect([x === v, found.findings.length, applyMask(found, s).text === text]).toEqual([x === v, 1, true])
  }
})

test('a value of My secrets with a backslash of its own before an underscore stays as his file has it', () => {
  const v = `${fake.alnum(6)}\\_${fake.alnum(6)}`
  for (const text of [`it is ${v} here`, JSON.stringify({ it: v })]) {
    const s = new SessionValues(1)
    s.setMine([{ name: 'MADE_UP', value: v }])
    const out = run(text, s)
    expect([text.length, out.masked.map((m) => [m.n, m.type]), s.vault.valueOf(1) === v, out.text.includes(v.slice(-6))]).toEqual([text.length, [[1, 'your MADE_UP']], true, false])
  }
})

// Texts in which a backslash before an underscore is something else, or stands beside what is no secret.
const STAYS: readonly [string, () => string][] = [
  ['a path of Windows', () => `cd C:\\proj\\_build\\_tmp and D:\\x\\_y.txt`], ['a path behind a word for a key', () => `private_key=C:\\keys\\_a1b2c3d4\\origin_ca.pem`], ['a path behind a word for a token', () => `token_file: D:\\my\\_secret\\_1\\token.txt`],
  ['a path with a dot', () => 'IdentityFile C:\\Users\\dana\\.ssh\\id_rsa and key: .\\certs\\.private\\origin.pem'], ['a host in an expression', () => 'http.host matches "^www\\.example\\.com$" or the path matches "/api\\-v[0-9]+\\.example\\.com/key"'], ['the same path in JSON', () => JSON.stringify({ key: 'C:\\keys\\_a1b2c3d4\\origin.pem', dir: 'C:\\dir\\_x' })], ['a regular expression', () => 'if (/^[a-z]+\\_[0-9]{3}\\_key$/.test(name)) return'], ['LaTeX', () => 'let $x\\_i = \\alpha\\_j$ and \\texttt{api\\_key}'],
  ['an account', () => written(`account_id: ${fake.hex(32)} and zone_id=${fake.hex(32)}`)], ['a session of the app', () => written(`session local_${fake.uuid()}`)], ['a hash', () => written(`sha_256 ${fake.hex(64)}, commit_id ${fake.hex(40)}, ray_id: ${fake.hex(16)}`)],
  ['the name of a variable', () => written('token: CF_API_TOKEN and password: DB_PASSWORD_PROD')], ['a list of names', () => written('* api_key\n* client_secret\n* db_password')],
]
test('a path, a regular expression, LaTeX, an ID and a hash go on as they came', () => {
  for (const [name, make] of STAYS) for (const door of DOORS) {
    const text = make()
    for (const x of [text, JSON.stringify({ text: `${text} and so on` })]) expect([name, door[0], x === text, run(x, new SessionValues(1), door).text === x]).toEqual([name, door[0], x === text, true])
  }
})
