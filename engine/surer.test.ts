// What a value carries that is known more surely: a token of the catalog, or the secret of another
// value, however each of the two is written. Every value is made up at run time from a fixed seed, and
// a failing assertion prints names, counts and booleans.
import { expect, test } from 'claude-code/testing'

import { seeded } from './gen/megabytes'
import { timed } from './gen/timing'
import { KnownValues, type KnownEncoding } from './known'
import { scanCopy } from './normalize'
import { applyMask, findIn, SessionValues, TYPED } from './pipeline'
import { PREFIX_RULES } from './rules-prefix'
import { drawFrom, fake, index } from './samples'
import { carriesSurer, hasRoomFor, ROOM } from './surer'

drawFrom(seeded(44))

// ---------- one secret in two texts ----------

const bytesOf = (s: string): number[] => [...new TextEncoder().encode(s)]
const b64 = (s: string): string => btoa(String.fromCharCode(...bytesOf(s)))
const unit = (c: string, width: number): string => c.charCodeAt(0).toString(16).padStart(width, '0')
const ENTITY: Record<string, string> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }

// The ways of writing a value that the matcher of known values reads, each with its name for them.
const READ: [string, KnownEncoding, (v: string) => string][] = [
  ['as it is', 'plain', (v) => v],
  ['percent-encoded', 'url', encodeURIComponent],
  ['quotes and slashes escaped', 'escaped', (v) => v.replace(/[/"'\\]/g, '\\$&')],
  ['unicode escapes', 'escaped', (v) => v.replace(/[^A-Za-z0-9]/g, (c) => `\\u${unit(c, 4)}`)],
  ['hex escapes', 'escaped', (v) => v.replace(/[^A-Za-z0-9]/g, (c) => `\\x${unit(c, 2)}`)],
  ['unicode escapes with a capital U', 'escaped', (v) => v.replace(/[^A-Za-z0-9]/g, (c) => `\\U${unit(c, 4)}`)],
  ['hex escapes with a capital X', 'escaped', (v) => v.replace(/[^A-Za-z0-9]/g, (c) => `\\X${unit(c, 2)}`)],
  ['HTML entities', 'escaped', (v) => v.replace(/[&<>"']/g, (c) => ENTITY[c]!)],
  ['base64', 'base64', b64],
  ['base64url with no padding', 'base64', (v) => b64(v).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')],
  ['base64 after a user name', 'base64', (v) => b64(`app:${v}`)],
  ['base64 one byte further, more after it', 'base64', (v) => b64(`x${v}yz`)],
  ['base64 two bytes further', 'base64', (v) => b64(`xy${v}`)],
  ['base64 with a line break after it, as echo makes it', 'base64', (v) => b64(`${v}\n`)],
  ['quotes and slashes escaped, a line break after it', 'escaped', (v) => `${v.replace(/[/"'\\]/g, '\\$&')}\\n`],
]
// One of them inside another, and one the matcher does not read. Every byte is written as an escape, so
// no level can be read past the one before it.
const everyByte = (v: string): string => bytesOf(v).map((b) => `%${b.toString(16).padStart(2, '0')}`).join('')
const NESTED: [string, (v: string) => string][] = [
  ['percent-encoded, every byte', everyByte],
  ['base64, percent-encoded', (v) => everyByte(b64(`app:${v}`))],
  ['percent-encoded, in a string', (v) => everyByte(v).replace(/%/g, '\\u0025')],
  ['base64 in base64', (v) => b64(b64(v))],
  ['base64, percent-encoded, in a string', (v) => everyByte(b64(`app:${v}`)).replace(/%/g, '\\u0025')],
  ['base64 over lines of eight, indented', (v) => b64(`app:${v}`).replace(/.{8}/g, '$&\n  ')],
]
const WAYS: [string, (v: string) => string][] = [...READ.map(([name, , write]): [string, (v: string) => string] => [name, write]), ...NESTED]

// A password with signs that the ways above write differently, no eight characters of it without one.
const SIGNS = `/+&"'<@#%=`
const strong = (): string => `${fake.alnum(6)}/${fake.alnum(5)}${SIGNS.charAt(index(SIGNS.length))}&${fake.alnum(4)}"${fake.alnum(3)}`
// Seven characters: they count only when the other text holds them whole, so every sign must be read.
const short = (): string => `${fake.base32(1)}/${fake.digits(1)}&${fake.base32(1)}"${fake.digits(1)}`

// n values of width characters, small letters and digits, no two alike.
const numbered = (n: number, width = 4): string[] => Array.from({ length: n }, (_, i) => (36 ** (width - 1) + 7 * i).toString(36))

// Whether two texts are found to hold one secret, asked of each about the other.
const isOne = (a: string, b: string): boolean => carriesSurer([a], [b])[0] === true && carriesSurer([b], [a])[0] === true

test('a secret is known again in every way of writing the matcher of known values reads, and in one inside another', () => {
  for (let i = 0; i < 20; i++) {
    const v = strong(), known = new KnownValues()
    known.add('v', v)
    // the matcher itself reads each of these, by this name
    expect(READ.map(([name, , write]) => [name, known.find(scanCopy(write(v)).text).map((h) => h.encoding)])).toEqual(READ.map(([name, encoding]) => [name, [encoding]]))
    for (const s of [v, short()]) expect(WAYS.filter(([, write]) => !isOne(s, write(s))).map(([name]) => name)).toEqual([])
  }
})

test('nor need one of the two be plain, or the other hold nothing more', { timeoutMs: 30_000 }, () => {
  const missed: string[] = []
  for (const [a, writeA] of WAYS) for (const [b, writeB] of WAYS) for (let i = 0; i < 2; i++) {
    const v = strong()
    if (!isOne(writeA(v), writeB(v))) missed.push(`${a} | ${b}`)
    if (!isOne(writeA(`svc/${v}!`), writeB(v))) missed.push(`${a}, with more around it | ${b}`)
  }
  expect(missed).toEqual([])
  for (let i = 0; i < 20; i++) {
    const v = strong()
    // what is glued before a base64 text moves it
    const texts = [`user1:${v}`, `${v}@host`, `x${b64(v)}`, `xy${b64(v)}`, `xyz${b64(v)}`, `svc-${b64(v)}`, encodeURIComponent(`${v}#`)]
    expect(texts.every((a) => texts.every((b) => isOne(a, b)))).toBe(true)
    // eight characters in a row are enough
    const eight = fake.alnum(8)
    expect([isOne(`svc/${eight}!`, `x${eight}yz`), isOne(`svc/${eight}!`, b64(`x${eight}yz`))]).toEqual([true, true])
  }
})

test('a blank written as a plus, letters of another script, full width ones and bytes that are no text are compared too', () => {
  const wide = (s: string) => s.replace(/[!-~]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 0xfee0))
  for (let i = 0; i < 20; i++) {
    const he = fake.scriptPassword('hebrew'), p = fake.password(), words = [5, 5, 4].map((n) => fake.alnum(n)).join(' ')
    expect([isOne(he, encodeURIComponent(he)), isOne(he, b64(`app:${he}`)), isOne(wide(p), encodeURIComponent(wide(p))), isOne(p, encodeURIComponent(wide(p))), isOne(words, words.replace(/ /g, '+')), isOne(p, `${everyByte(p)}%e9`)])
      .toEqual([true, true, true, true, true, true])
  }
})

test('a secret under eight characters counts whole, also behind a user name, and one under four not at all', () => {
  const v = `K${fake.digits(1)}!${fake.digits(1)}w`
  const rows: [string, string, string, boolean][] = [
    ['in a longer value', `zz${v}zz${fake.digits(6)}`, v, true],
    ['with a sign after it, and behind a user name in base64', `${v}!!!!`, b64(`app:${v}`), true],
    ['with a sign after it, and behind a user name, percent-encoded', `${v}!!!!`, encodeURIComponent(`longname:${v}`), true],
    ['with a sign after it, and behind a host, a port and a user name', `${v}!!!!`, `db.corp-internal.net:5432:a:${v}`, true],
    ['with a sign after it, and in base64 with a slash after it', `${v}w!`, `${b64(`${v}w`)}/`, true],
    // its base64 is written with a minus and an underscore
    ['with a sign after it, and in base64url', `K?~${v.slice(0, 1)}??!`, b64(`K?~${v.slice(0, 1)}??`).replace(/\+/g, '-').replace(/\//g, '_'), true],
    ['only a part of it', v, `${v.slice(1)}${'Q'.repeat(9)}`, false],
    ['three characters', 'K9!', 'K9!', false],
  ]
  expect(rows.map(([name, a, b]) => [name, carriesSurer([a], [b])[0]])).toEqual(rows.map(([name, , , is]) => [name, is]))
})

test('a credential of four to seven characters counts wherever the other text holds it whole, however few characters stand beside it there', () => {
  const beside: [string, (v: string) => string][] = [
    ['one after it', (v) => `${v}!`], ['two after it', (v) => `${v}?!`], ['three after it', (v) => `${v}...`], ['one before it', (v) => `'${v}`], ['one on each side', (v) => `(${v})`], ['three on each side', (v) => `>> ${v} <<`],
  ]
  // the ways that leave the credential alone, or a user name before it
  const ways = WAYS.filter(([name]) => !name.includes('further'))
  const missed: string[] = []
  for (const n of [4, 5, 6, 7]) for (const [place, write] of beside) for (const [way, encode] of ways) for (let i = 0; i < 3; i++) {
    const v = fake.alnum(n)
    if (!isOne(write(v), encode(v))) missed.push(`${n} characters, ${place} | ${way}`)
  }
  expect([ways.length, [...new Set(missed)]]).toEqual([19, []])
})

test('an ordinary value passes beside short credentials it does not hold', () => {
  const values = [() => fake.password(), () => `${fake.alnum(4)}!`, () => fake.alnum(6), () => `${fake.alnum(7)}#1`, () => fake.digits(6), () => fake.scriptPassword('hebrew')]
  let held = 0
  for (let i = 0; i < 100; i++) {
    const surer = Array.from({ length: 40 }, () => fake.alnum(4 + index(4))), own = values.map((make) => make())
    // one that begins as a token does by chance is held back by itself, and one in some thousands holds one of them
    const alone = carriesSurer(own, [])
    held += carriesSurer(own, surer).filter((x, k) => x && alone[k] !== true && !surer.some((c) => own[k]!.includes(c))).length
  }
  expect(held).toBe(0)
})

test('two secrets that have nothing to do with each other share nothing', { timeoutMs: 30_000 }, () => {
  const makes = [
    () => fake.password(), () => fake.password() + fake.alnum(8), strong, () => fake.alnum(6), () => fake.alnum(40), () => fake.hex(37), () => fake.hex(64), () => `${fake.b64(43)}=`, () => fake.uuid(),
    () => fake.jwt().signature, () => fake.digits(8), () => encodeURIComponent(fake.password()), () => fake.scriptPassword('hebrew'),
  ]
  let shared = 0
  for (let i = 0; i < 400; i++) {
    const surer = Array.from({ length: 30 }, () => makes[index(makes.length)]!()), values = makes.map((make) => make())
    // one that begins as a token does by chance is held back by itself, which the test of passwords counts
    const alone = carriesSurer(values, [])
    shared += carriesSurer(values, surer).filter((x, k) => x && alone[k] !== true).length
  }
  expect(shared).toBe(0)
})

// ---------- a token of the catalog ----------

const TOKENS: [string, () => string][] = [
  ['GitHub', () => fake.token(['gh', 'p_'].join(''), 36)],
  ['Cloudflare', () => fake.token(['cf', 'ut_'].join(''), 48)],
  ['a JWT', () => fake.jwt().token],
  ['a tunnel token', () => fake.tunnelToken()],
  ['Anthropic', () => `${['sk', 'ant', 'api03'].join('-')}-${fake.alnum(60)}`],
  ['a format of a known prefix the catalog does not hold', () => `${['sk', 'or', 'v1'].join('-')}-${fake.hex(64)}`],
  ['Stripe', () => fake.token(['sk', 'live', ''].join('_'), 24)],
  ['an AWS access key ID', () => `${['AK', 'IA'].join('')}${fake.base32(16)}`],
  ['Telegram, whose mark stands in its middle', () => `${fake.digits(9)}:AA${fake.alnum(33)}`],
  ['a private key', () => fake.pem(['PRIVATE', 'KEY'].join(' ')).block],
]

test('a token is known by itself, also glued to a word and in another way of writing', () => {
  const glues: [string, (t: string) => string][] = [
    ['alone', (t) => t],
    ['after a Hebrew letter and a hyphen', (t) => `\u05dc-${t}`],
    ['after words and hyphens', (t) => `my-svc-${t}`],
    ['after a word and an underscore', (t) => `svc_${t}`],
    ['after a path', (t) => `svc/${t}`],
    ['after a user name', (t) => `app:${t}`],
    ['a sign after it', (t) => `${t}!`],
    ['percent-encoded', encodeURIComponent],
    ['in base64', b64],
    ['in base64 after a user name', (t) => b64(`app:${t}`)],
  ]
  const missed: string[] = []
  for (const [kind, make] of TOKENS) for (const [glue, write] of glues) {
    for (let i = 0; i < 10; i++) if (!carriesSurer([write(make())], [])[0]) missed.push(`${kind}, ${glue}`)
  }
  expect([...new Set(missed)]).toEqual([])
})

test('a value that begins with any mark of the catalog is taken for a token, whatever comes after it', () => {
  // every rule has a mark: a text with none is not given to the certain rules at all
  expect(PREFIX_RULES.filter((r) => r.keywords.length === 0).map((r) => r.id)).toEqual([])
  const marks = [...PREFIX_RULES.flatMap((r) => r.keywords), 'sk_live_', 'rk_test_']
  const missed = marks.filter((m) => !carriesSurer([`${m}${fake.alnum(4)}!`], [])[0] || !carriesSurer([`${m.toUpperCase()}${fake.alnum(4)}!`], [])[0])
  // and the first line of a private key, in plain and in base64
  const key = `${['-----BEGIN', 'RSA', 'PRIVATE', 'KEY-----'].join(' ')}${fake.b64(20)}`
  expect(carriesSurer([key], []).concat(carriesSurer([b64(key)], []))).toEqual([true, true])
  // behind a sign it takes sixteen characters after it, but for a mark of letters alone, which may be the start of a word
  const behind = marks.filter((m) => !carriesSurer([`a+${m}${fake.alnum(16)}!`], [])[0])
  // and behind a user name each of them counts
  const named = marks.filter((m) => !carriesSurer([`app:${m}${fake.alnum(16)}!`], [])[0])
  expect([marks.length > 80, missed, behind.filter((m) => !/^[a-z]+$/.test(m)), named]).toEqual([true, [], [], []])
})

test('a mark behind a sign may be a plain word: a made-up value with one is no token, and a token glued to the same words is', () => {
  const words = ['my_secret_', 'test-secret_', 'demo_client_secret_', 'not_a_secret_', 'cluster_pk_', 'run_npm_', 'lab.hf_', 'db-sg.prod-', 'build-1000.', 'app/glc_']
  const taken = words.filter((w) => [`${w}${fake.digits(3)}`, `${w}${fake.digits(4)}!`, `${w}${fake.alnum(6)}`].some((v) => carriesSurer([v], [])[0]))
  const missed = words.filter((w) => !carriesSurer([`${w}${fake.alnum(43)}`], [])[0] || !carriesSurer([`${w}${fake.token(['gh', 'p_'].join(''), 36)}`], [])[0])
  expect([taken, missed]).toEqual([[], []])
})

test('passwords, IDs, names and addresses are no token, but for one in some ten thousand that begins as one by chance', () => {
  const makes: [string, () => string][] = [
    ['a password', () => fake.password()], ['a long password', () => fake.password() + fake.password()], ['40 letters and digits', () => fake.alnum(40)], ['37 hex', () => fake.hex(37)], ['44 base64', () => `${fake.b64(43)}=`],
    ['a UUID', () => fake.uuid()], ['a Hebrew password', () => fake.scriptPassword('hebrew')], ['a mixed password', () => fake.scriptPassword('mixed')], ['words and a number', () => `my-lab_pass-${fake.digits(4)}`],
    ['words that hold a mark', () => `desk-lamp_path-${fake.digits(3)}`], ['an address', () => `https://db.corp-internal.net/${fake.digits(5)}`], ['a password in base64', () => b64(fake.password())],
  ]
  const taken = makes.map(([name, make]): [string, number] => [name, carriesSurer(Array.from({ length: 200 }, make), []).filter((x) => x).length])
  expect(taken.filter(([, n]) => n > 2)).toEqual([])
})

// ---------- the answers ----------

test('each value gets its own answer, and one that holds a token speaks for the others', () => {
  const [a, b, c, d] = [strong(), strong(), strong(), strong()]
  expect(carriesSurer([a, b, c], [b64(`app:${c}`), encodeURIComponent(a), d])).toEqual([true, false, true])
  const token = TOKENS[5]![1](), part = token.slice(-24)
  expect([carriesSurer([b, token, part], []), carriesSurer([part], [])]).toEqual([[false, true, true], [false]])
  expect([carriesSurer([], [a]), carriesSurer([a, b], [])]).toEqual([[], [false, false]])
})

test('more than there is room for is a doubt, and a doubt is a yes', () => {
  const v = strong(), long = (n: number) => fake.alnum(256).repeat(Math.ceil(n / 256))
  expect([
    carriesSurer([v], [long(ROOM / 20)]), carriesSurer([v], [long(ROOM)]), carriesSurer([v, long(ROOM)], []), carriesSurer([v, `${'a-'.repeat(2_000)}pat`], []),
  ]).toEqual([[false], [true], [true, true], [true, true]])
  // the most findings a message can hold, and as many as an ordinary one never has
  const all = (values: readonly string[]) => carriesSurer(values, []).filter((x) => x).length
  expect([all(numbered(125_000)), all(numbered(1_500)), all(Array.from({ length: 1_000 }, () => `k${fake.password()}`))]).toEqual([125_000, 0, 0])
  expect([hasRoomFor(numbered(125_000)), hasRoomFor(numbered(5_000)), hasRoomFor([long(ROOM)]), hasRoomFor(numbered(1_500))]).toEqual([false, false, false, true])
})

test('all the work of a call is counted: the same shape is a doubt when it is long, and none when it is a third as long', () => {
  const v = 'pass1234', fill = (unit: string) => (n: number): string => unit.repeat(n)
  // each long one only by the steps it is there for: without them it would be read to its end
  const rows: [string, number, (n: number) => [readonly string[], readonly string[]]][] = [
    ['characters', 130_000, (n) => [[v], ['. '.repeat(n / 2)]]],
    ['texts', 3_000, (n) => [[v], numbered(n)]],
    ['letters outside ASCII', 70_000, (n) => [[v], [fill('\u00e9')(n)]]],
    ['letters that fold to eighteen', 7_000, (n) => [[v], [fill('\ufdfa')(n)]]],
    ['runs of base64', 6_000, (n) => [[v], [numbered(n, 6).join('.')]]],
    ['texts in base64', 5_500, (n) => [[v], [b64(fill('abcd\0')(n))]]],
    ['escapes', 9_000, (n) => [[v], [fill('\\x41')(n)]]],
    ['entities', 9_000, (n) => [[v], [fill('&lt;')(n)]]],
    ['percent escapes that are no text', 3_600, (n) => [[v], [fill('%ffx')(n)]]],
    ['the pieces of a value', 40_000, (n) => [[fake.alnum(200).repeat(n / 200)], []]],
    ['what begins as a piece does', 9_000, (n) => [[v], [fill('pass')(n)]]],
    ['values the certain rules are asked about', 900, (n) => [numbered(n).map((x) => `k${x}pat`), []]],
    ['what follows a hyphen', 450, (n) => [[`${'a-'.repeat(n)}pat`], []]],
  ]
  const answers = (n: number, make: (n: number) => [readonly string[], readonly string[]]) => [...new Set(carriesSurer(...make(n)))]
  expect(rows.map(([name, n, make]) => [name, answers(n, make), answers(n / 3, make)])).toEqual(rows.map(([name]) => [name, [true], [false]]))
})

test('what the session holds is read in its order as far as its room goes, and holds back no ordinary value', () => {
  const v = strong(), other = strong(), written = encodeURIComponent(v), tokens = Array.from({ length: 3_000 }, () => fake.alnum(50))
  expect([
    carriesSurer([v, other], [], [written, ...tokens]), carriesSurer([v, other], [], [...tokens.slice(0, 1_000), written, ...tokens.slice(1_000)]),
    // one that would take the whole room alone is passed over
    carriesSurer([v, other], [], [fake.alnum(256).repeat(400), written, ...tokens]),
  ]).toEqual([[true, false], [true, false], [true, false]])
})

test('the time of one call is bounded, whatever is asked', { timeoutMs: 60_000 }, () => {
  const texty = (n: number): string => Array.from({ length: Math.ceil(n / 10) }, () => fake.alnum(9)).join(' ')
  const upper = (values: readonly string[]) => values.map((v) => v.toUpperCase()), tokens = Array.from({ length: 1_500 }, () => fake.alnum(50))
  const rows: [string, readonly string[], readonly string[], (readonly string[])?][] = [
    ['a password beside a full session of tokens', [fake.password()], [], tokens],
    // every value short, on both sides: once a look at each pair
    ['35,000 short values on each side', numbered(35_000), upper(numbered(35_000))],
    ['1,000 short values on each side, beside a full session', numbered(1_000), upper(numbered(1_000)), tokens],
    ['the most findings a message can hold', numbered(125_000), []],
    ['as many short values as there is room for, beside a full session', numbered(1_800), [], tokens],
    ['short values that all begin alike', Array.from({ length: 1_500 }, (_, i) => `pass${i % 1_000}`), ['pass'.repeat(20_000)]],
    ['runs of six characters', [fake.password()], [numbered(6_000, 6).join('.')], [numbered(6_000, 6).join('.')]],
    ['escapes', [fake.password()], ['\\u0041x'.repeat(5_000)], ['\\u0041x'.repeat(7_000)]],
    ['a password beside base64 of base64 of text', [fake.password()], Array.from({ length: 20 }, () => btoa(btoa(texty(1_400))))],
    ['three thousand passwords', Array.from({ length: 3_000 }, () => fake.password()), [fake.alnum(40)]],
    ['a value of hyphens', ['a-'.repeat(2_000)], []],
    ['a value of percent signs', ['%41'.repeat(30_000)], ['%2541'.repeat(8_000)]],
    ['a value of backslashes', ['\\'.repeat(60_000)], ['\\u005c'.repeat(7_000)]],
    ['a megabyte', [fake.alnum(256).repeat(4_000)], []],
  ]
  for (const [name, values, surer, held] of rows) {
    const { ms, bound, threw } = timed(1_000, () => void carriesSurer(values, surer, held))
    expect([name, ms < bound, threw]).toEqual([name, true, false])
  }
})

// ---------- what the session holds of a surer find ----------

// Places where a rule surer than a keyword rule finds a credential, alone or behind a word that a keyword rule reads.
const secret = (): string => fake.alnum([5, 7, 12, 24][index(4)]!)
const PLACES: (() => string)[] = [
  () => `curl -u admin:${secret()} https://api.corp-internal.net/x`, () => `postgres://app:${secret()}@db.corp-internal.net:5432/prod`, () => `Authorization: Basic ${btoa(`admin:${secret()}`)}`,
  () => `mysql -u root -p${secret()} app`, () => `sshpass -p ${secret()} ssh root@10.0.0.1`, () => `https://api.corp-internal.net/x?password=${secret()}&token=${secret()}`, () => `Authorization: Bearer ${fake.alnum(32)}`,
  () => `Cookie: session=${secret()}; id=${secret()}`, () => fake.token('ghp_', 36), () => `Authorization: Bearer ${fake.jwt().token}`, () => `jdbc:mysql://db:3306/app?user=root&password=${secret()}`,
]
const LEADS = ['', '', 'password: ', 'DB_SECRET=', 'credentials: ', 'the password is ', 'secret="', '- ']

test('whatever parts of a text a keyword rule taught the session before, it holds what surer rules find in that text', { timeoutMs: 30_000 }, () => {
  const seen = { finds: 0, hidden: 0, lost: 0 }
  for (let i = 0; i < 600; i++) {
    const text = Array.from({ length: 1 + index(3) }, () => LEADS[index(LEADS.length)]! + PLACES[index(PLACES.length)]!()).join(['\n', ' ', ', '][index(3)]!)
    const surer = findIn(text, 'typed', TYPED, new SessionValues(1)).findings.filter((f) => f.tier !== 'suspected')
    const s = new SessionValues(1)
    const teach = (value: string): void => {
      const raw = `x ${value}`, finding = { rule: 'assign-password', slug: 'password', type: 'Password', tier: 'suspected', start: 2, end: raw.length, value, reason: 'a test finding', notify: false } as const
      applyMask({ raw, door: 'typed', policy: TYPED, findings: [finding], limits: undefined, epoch: s.epoch, marked: new Set() }, s)
    }
    // parts cut anywhere: around a find, in the middle of one, across two, side by side
    for (let k = surer.length === 0 ? 0 : 1 + index(4); k > 0; k--) {
      const f = surer[index(surer.length)]!, from = Math.max(0, f.start - index(12))
      const to = [f.end + index(12), f.start + 1 + index(Math.min(256, f.value.length)), from + 8 + index(30)][index(3)]!
      for (const part of [text.slice(from, to).trim(), text.slice(to, to + 8 + index(8)).trim()]) if (part.length >= 8) teach(part)
    }
    const found = findIn(text, 'typed', TYPED, s)
    seen.hidden += found.findings.filter((f) => f.surer !== undefined).length
    applyMask(found, s)
    for (const { value } of surer) {
      seen.finds++
      // a short one counts with one more sign beside it too
      if (carriesSurer(value.length < 8 ? [value, `${value}!`] : [value], [], s.vault.surerTexts()).includes(false)) seen.lost++
    }
  }
  expect([seen.finds > 900, seen.hidden > 600, seen.lost]).toEqual([true, true, 0])
})
