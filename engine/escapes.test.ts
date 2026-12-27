import { expect, test } from 'claude-code/testing'
import { signAt } from './escapes'
import { edgeText } from './gen/combos'
import { drawn } from './gen/drawn'
import { seeded } from './gen/megabytes'
import { PREFIX_SAMPLES, STRUCTURAL_SAMPLES, type TokenSample } from './gen/tokens'
import { KnownValues } from './known'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import { restore } from './mask'
import { applyMask, findIn, OUTPUT, SessionValues, TYPED } from './pipeline'
import { fake } from './samples'
import { scanWith, SOURCES } from './scan'
import type { Finding } from './types'

// A sign that JSON writes as an escape, and the two readers of a value: the keyword rules and the slot rules know
// nothing of it, on both doors. What is exact, a token with a known prefix and a value the session knows, has it
// for an edge (edges.test.ts). A failure shows labels, rule ids, spans and booleans, never a value.

type Door = 'typed' | 'tool-result'
const DOORS: readonly Door[] = ['typed', 'tool-result']
type Read = { findings: Finding[]; text: string; isRestored: boolean }

// The findings the door masks, and the text it sends on.
function read(door: Door, t: string, s = new SessionValues(1)): Read {
  const found = findIn(t, door, door === 'typed' ? TYPED : OUTPUT, s)
  const keep = found.findings.map((f) => door === 'typed' || outputAnswer(f, DEFAULT_OUTPUT_RULES) === 'mask')
  const text = applyMask(found, s, keep).text
  return { findings: found.findings.filter((_, i) => keep[i]), text, isRestored: restore(text, s.vault) === t }
}

const escape = (hex: string): string => '\\u00' + hex
const QUOTE = escape('27'), DOUBLE = escape('22'), AND = escape('26'), LESS = escape('3c'), EQUAL = escape('3d'), MORE = escape('3e')
const SIGNS: ReadonlyArray<[sign: string, escape: string]> = [["'", QUOTE], ['"', DOUBLE], ['&', AND], ['<', LESS], ['>', MORE], ['=', EQUAL]]
const password = (): string => fake.password(), token = (): string => fake.alnum(40)

// ---------- the module ----------

test('an escape of a sign is read as the sign in both letter cases, and any other escape is none', () => {
  expect([...SIGNS.map(([, e]) => signAt('x' + e, 1)), signAt('\\u003C', 0), signAt('\\u003E', 0), signAt('\\u003D', 0)]).toEqual([...SIGNS.map(([s]) => s), '<', '>', '='])
  expect(['\\u0041', '\\u05d0', '\\u002', 'u0027', '\\n', '\\\\', ''].map((t) => signAt(t, 0))).toEqual(['', '', '', '', '', '', ''])
})

// ---------- the keyword rules and the slot rules know nothing of an escape ----------

// Every lead of the slot rules and the leads of the keyword rules, with a maker of its value and what its rule
// does beside an escape. The answers are those of version 8, written down.
// stops: the value ends at a backslash. Any other value runs on through the escape, up to the next blank.
// starts: the lead is found right behind an escape too. The others ask for an edge there, and an escape is none.
// takes: a value between two escapes is read, and both are a part of it. Where a rule asks for no path, letters
// and digits alone between two backslashes are one, so a token there is not taken.
// watched: tool output only counts it (output.ts).
const HEADER = 'X-Auth-Key', KNOWN = 'a word the session knows'
type Row = { name: string; lead: string; make: () => string; tail?: string; stops?: true; starts?: true; takes?: true; watched?: true }
const READS: readonly Row[] = [
  { name: 'Authorization', lead: 'Authorization: Token ', make: token, stops: true },
  { name: 'Bearer', lead: 'Bearer ', make: token, stops: true },
  { name: HEADER, lead: 'X-Auth-Key: ', make: () => fake.hex(37), starts: true },
  { name: 'the password of a URL', lead: 'https://ronen:', make: password, tail: '@h.example.com', stops: true, starts: true },
  { name: 'a cookie', lead: 'Cookie: sessionid=', make: token, stops: true },
  { name: 'cloudflared', lead: 'cloudflared service install ', make: () => fake.alnum(60), stops: true },
  ...['mytool --password ', 'mytool --password=', '7z a x.7z -p'].map((lead): Row => ({ name: lead, lead, make: password, starts: true, takes: true })),
  ...['mytool --token ', 'Connect-X -ApiToken ', 'mytool --api-key ', 'az keyvault secret set --name x --value '].map((lead): Row => ({ name: lead, lead, make: token, starts: true })),
  ...['docker login -u ronen -p ', 'curl -u ronen:', 'curl --user ronen:', 'sshpass -p ', 'mysql -u root -p', 'net use X: \\\\\\\\h\\\\s ', 'net user ronen ', 'username ronen password ', 'enable secret ', 'neighbor 10.0.0.1 password ', 'pre-shared-key ',
    'snmp-server community ', 'tacacs-server key ', 'isakmp key ', 'key-string ', 'set password ', 'machine h.example.com login ronen password '].map((lead): Row => ({ name: lead, lead, make: password, takes: true })),
  { name: 'aws', lead: 'aws configure set aws_secret_access_key ', make: token, takes: true },
  { name: 'setx', lead: 'setx API_TOKEN ', make: token },
  ...['API_TOKEN=', 'token: ', 'client_secret=', 'https://h.example.com/x?token='].map((lead): Row => ({ name: lead, lead, make: token, starts: true, watched: true })),
  ...['password: ', 'DB_PASSWORD=', 'the password is ', 'הסיסמה היא ', 'https://h.example.com/x?password='].map((lead): Row => ({ name: lead, lead, make: password, starts: true, takes: true, watched: true })),
]
type Span = readonly [start: number, end: number]
// A text around a lead and its value, and the span found in it against the value, or null for none. e: an escape.
type Form = readonly [label: string, build: (lead: string, value: string, id: string, e: string) => string, want: (l: Row, e: string) => Span | null]
const past = (l: Row, n: number): Span => [0, l.stops === true ? 0 : n]
const READ_FORMS: readonly Form[] = [
  ['an escape behind the value', (l, v, _, e) => `"a":"x ${l}${v}${e} y"`, (l, e) => past(l, e.length)],
  // A known limit: such a value runs over an ID that no blank parts from it.
  ['an escape and an ID behind it', (l, v, id, e) => `"a":"x ${l}${v}${e},${e}${id}${e} y"`, (l, e) => past(l, 3 * e.length + 33)],
  ['a name and a value behind an &', (l, v, id) => `"a":"x ${l}${v}${AND}zone${EQUAL}${id} y"`, (l) => past(l, 48)],
  ['a lead right behind an escape', (l, v, _, e) => `"a":"${e}${l}${v}${e} y"`, (l, e) => (l.starts === true ? past(l, e.length) : null)],
  ['a lead right behind a tag', (l, v) => `"a":"${LESS}b${MORE}${l}${v}${LESS}/b${MORE} y"`, (l) => (l.starts === true ? past(l, 14) : null)],
  ['a hyphen and a Hebrew word written as escapes behind the value', (l, v) => `"a":"x ${l}${v}-\\u05e9\\u05dc\\u05d9 y"`, (l) => [0, l.stops !== true ? 19 : l.tail === undefined ? 1 : 0]],
  ['a value behind an escape that nothing closes', (l, v, _, e) => `"a":"x ${l}${e}${v} y"`, (l, e) => (l.stops === true ? null : [-e.length, 0])],
  ['a value between two escapes', (l, v, _, e) => `"a":"x ${l}${e}${v}${e} y"`, (l, e) => (l.takes === true ? [-e.length, e.length] : null)],
]

test('behind every lead a value beside an escape is read as in version 8, through the escape and up to the next blank', { timeoutMs: 60_000 }, () => {
  READS.forEach((l, k) => READ_FORMS.forEach(([form, build, want], i) => {
    for (const [j, e] of [...SIGNS.map(([, x]) => x), '\\' + QUOTE, '\\u003C'].entries()) for (const door of DOORS) {
      const [v, t] = drawn(seeded(1000 * k + 10 * i + j), () => { const v = l.make(); return [v, build(l.lead, v + (l.tail ?? ''), fake.hex(32), e)] as const })
      const at = t.indexOf(v), whole = want(l, e)
      // The rule of a header stops at a backslash too. What it does not begin a keyword rule reads alone.
      const isWatched = l.watched === true || (l.name === HEADER && whole !== null && whole[0] < 0)
      const span = door === 'tool-result' && isWatched ? null : whole
      expect({ lead: l.name, form, e, door, found: read(door, t).findings.map((f) => [f.start - at, f.end - at - v.length]) }).toEqual({ lead: l.name, form, e, door, found: span === null ? [] : [span] })
    }
  }))
})
test('no part of a lead is read when it is written as an escape: not a quote, not an =, not a < or a >', () => {
  const q = QUOTE, d = DOUBLE
  const rows: ReadonlyArray<[label: string, build: (v: string) => string, make: () => string]> = [
    ['a name in quotes', (v) => `{${d}password${d}:${d}${v}${d}}`, password], ['a name and an =', (v) => `x token${EQUAL}${v} y`, token], ['a flag and an =', (v) => `mytool --token${EQUAL}${v}`, token],
    ['a parameter of a URL', (v) => `https://h.example.com/x?a${EQUAL}1${AND}token${EQUAL}${v}`, token], ['an element', (v) => `${LESS}password${MORE}${v}${LESS}/password${MORE}`, password],
    ['a comparison', (v) => `if password == ${q}${v}${q} then`, password], ['a default', (v) => `getenv(${q}DB_PASSWORD${q}, ${q}${v}${q})`, password], ['two fields', (v) => `{${d}name${d}:${d}DB_PASSWORD${d},${d}value${d}:${d}${v}${d}}`, password],
    ['a header in quotes', (v) => `{${d}X-Auth-Key${d}:${d}${v}${d}}`, () => fake.hex(37)], ['a header in a call', (v) => `$h.Add(${q}X-Auth-Key${q}, ${q}${v}${q})`, () => fake.hex(37)], ['a cookie in a call', (v) => `System.Net.Cookie(${q}sessionid${q}, ${q}${v}${q})`, token],
    ['a secure string', (v) => `ConvertTo-SecureString ${q}${v}${q} -AsPlainText -Force`, password], ['an ID and a value in a hashtable', (v) => `KEY=${q}{zone_id =${MORE} ${d}${fake.hex(32)}${d}, api_key =${MORE} ${d}${v}${d}}${q}`, token],
    ['an ID and a value as Gson prints them', (v) => `secrets ${EQUAL} {zone_id${EQUAL}${fake.hex(32)}; api_key${EQUAL}${v}}`, token],
  ]
  for (const [i, [label, build, make]] of rows.entries()) for (const door of DOORS) {
    const t = drawn(seeded(i), () => `"a":"x ${build(make())} y"`)
    expect([label, door, read(door, t).findings.map((f) => f.rule)]).toEqual([label, door, []])
  }
})
// An escape of a sign or of a Hebrew letter with a letter in the place of its u, which no JSON holds: \w0027.
const asNone = (t: string): string => t.replace(/\\u(?=00(?:2[267]|3[c-e])|05[0-9a-f]{2})/gi, '\\w')
test('to the keyword rules and to the slot rules an escape is what any other six characters behind a backslash are', { timeoutMs: 60_000 }, () => {
  const alone = (ids: readonly string[], t: string): Array<[string, number, number]> => scanWith(t, { door: 'typed', known: new KnownValues() }, SOURCES.filter((x) => ids.includes(x.id ?? ''))).map((f) => [f.rule, f.start, f.end])
  let texts = 0
  for (let seed = 1; texts < 1500; seed++) {
    const rand = seeded(seed), { text } = drawn(rand, () => edgeText(rand)), none = asNone(text)
    if (none === text) continue
    texts++
    for (const ids of [['keyword'], ['slot', 'cookie-query']]) expect([seed, ids, alone(ids, text)]).toEqual([seed, ids, alone(ids, none)])
  }
})

// ---------- a password that holds a sign, and what is no secret ----------

test('a password that holds signs itself is masked whole, wherever they stand and whatever sign stands before it on the line', { timeoutMs: 60_000 }, () => {
  const before = ['x ', `${LESS}b${MORE}x${LESS}/b${MORE} `, `don${QUOTE}t: `, `${DOUBLE}a${DOUBLE} `, `a ${AND}${AND} b `, `a=${LESS}x `]
  const behind = [' y"', '"', ` ${QUOTE}y${QUOTE}"`, ` ${MORE} f"`]
  READS.forEach((l, k) => {
    if (l.stops === true) return // it stops at any backslash
    for (let i = 0; i < 60; i++) for (const door of DOORS) {
      // In tool output the rule of a header alone reads that value, and it stops at a backslash.
      if (door === 'tool-result' && (l.watched === true || l.name === HEADER)) continue
      const rand = seeded(100 * k + i), one = <T>(list: readonly T[]): T => list[Math.floor(rand() * list.length)]!
      const [t, at, n] = drawn(rand, () => {
        let v = l.make()
        // One to three signs, and at an end of the value more often than elsewhere. A value that begins with one and
        // holds a second reads as a path to some rules, in version 8 too.
        for (let j = i % 3; j >= 0; j--) {
          const place = one([i % 3 === 0 ? 0 : 1, v.length, 1 + Math.floor(rand() * (v.length - 1))])
          v = v.slice(0, place) + one(SIGNS)[1] + one(['', '', place < v.length ? ',' : '', '!', '$!']) + v.slice(place)
        }
        const lead = `"Cmd":"${one(before)}${l.lead}`
        return [lead + v + (l.tail ?? '') + one(behind), lead.length, v.length] as const
      })
      const left = read(door, t).findings.reduce((s, f) => s - Math.max(0, Math.min(f.end, at + n) - Math.max(f.start, at)), n)
      expect({ lead: l.name, i, door, readable: left }).toEqual({ lead: l.name, i, door, readable: 0 })
    }
  })
})
test('code, a name, a stand-in and an empty value between two escapes are no value', () => {
  const q = QUOTE, d = DOUBLE
  for (const t of [`password=config[${q}db${q}]`, `password = get(${q}DB_PASSWORD${q})`, `password=lines[0].split(${d}:${d})[1]`, `password: ${d}${d}, ${d}zone${d}: ${d}prod${d}`, `${d}password${d}:${d}process.env.DB_PASSWORD${d}`,
    `Key = ${q}SomeRegistryName${q}`, `key: ${q}some_setting_name${q}`, `token = ${q}access_granted_type${q}`, `mytool --password ${q}${q} --user ronen`, `mytool --password ${LESS}password${MORE}`, `token: ${LESS}token${MORE}`]) {
    for (const door of DOORS) expect([t, door, read(door, `"a":"x ${t} y"`).findings.length]).toEqual([t, door, 0])
  }
})
const IDS: ReadonlyArray<() => string> = [() => fake.hex(32), () => fake.uuid(), () => fake.hex(16), () => fake.hex(16) + '-TLV', () => fake.hex(32).toUpperCase(), () => 'sha256:' + fake.hex(64), () => fake.hex(40)]
test('an ID stays in plain behind an = written as an escape, whatever the name says, and on the line below a label in quotes', { timeoutMs: 30_000 }, () => {
  const leads = ['token', 'x_key', 'cache_key', 'client_secret', 'password', 'mytool --token', 'mytool --api-key', 'Authorization', 'https://h.example.com/x?token', `https://h.example.com/x?a=1${AND}key`, 'Cookie: sessionid']
  const rows = [
    ...leads.flatMap((lead) => [['', ''], ['-', ''], ['', '-'], ['', DOUBLE], [QUOTE, QUOTE], ['', '_שלי'], ['', '%26a']].map(([before, behind]) => (v: string) => `${lead}${EQUAL}${before}${v}${behind} b`)),
    (v: string) => `Write-Host ${QUOTE}Password: ${QUOTE} -NoNewline\\r\\n$zone = \\"${v}\\"\\r\\nInvoke-Thing -Name ${QUOTE}x${QUOTE}`,
    (v: string) => `read -s -p ${QUOTE}Password: ${QUOTE} PW\\nZONE=${v}\\ncurl -s ${QUOTE}https://x${QUOTE}`,
    (v: string) => `label: ${QUOTE}password:${QUOTE}\\nzone_id: ${v}\\nname: ${QUOTE}x${QUOTE}`,
  ]
  rows.forEach((build, i) => IDS.forEach((make, j) => {
    const [t, id] = drawn(seeded(10 * i + j), () => { const id = make(); return [`"a":"${build(id)}"`, id] as const }), at = t.indexOf(id)
    for (const door of DOORS) expect([i, j, door, read(door, t).findings.filter((f) => f.start < at + id.length && f.end > at).map((f) => f.rule)]).toEqual([i, j, door, []])
  }))
})

// ---------- a token beside an escape, inside the run of a keyword rule ----------

test('where a keyword rule reads on through the sign before a token, a typed text is masked whole and tool output for the token alone', () => {
  const kinds: ReadonlyArray<[label: string, make: () => string]> = [
    ['a Telegram token', () => fake.digits(9) + ':AA' + fake.alnum(33)], ['an Azure secret', () => fake.alnum(3) + '8Q~' + fake.alnum(34)], ['a tunnel token', () => fake.tunnelToken()], ['a Cloudflare token', () => fake.token('cfut_', 48)],
    [KNOWN, () => 'horse' + fake.digits(4)],
  ]
  // The run begins at from and ends at the blank behind the ID. isMasked: another token in the run needs no sign, so
  // the rules mask the whole run in tool output too, as in version 8.
  const forms: ReadonlyArray<[label: string, build: (v: string, id: string) => string, from: string, isMasked: boolean]> = [
    ['an escape before it', (v, id) => `"a":"x password: ${QUOTE}${v},${id} y"`, QUOTE, false],
    ['letters and an escape before it, and one behind it', (v, id) => `"a":"x API_TOKEN=ab${DOUBLE}${v}${DOUBLE}${id} y"`, 'ab' + DOUBLE, false],
    ['a hyphen that stands alone before it', (v, id) => `x the password is -${v},${id} y`, '-', false],
    ['a Hebrew letter written as an escape before it', (v, id) => `"a":"x password: \\u05dc${v},${id} y"`, '\\u05dc', false],
    ['a hyphen and a Hebrew word behind it', (v) => `x password: ${v}-שלי!b7 y`, '', false],
    ['an escape before it, and the same token behind a sign as it is', (v, id) => `"a":"x password: ${QUOTE}${v};${id};${v} y"`, QUOTE, true],
  ]
  for (const [i, [kind, make]] of kinds.entries()) for (const [j, [form, build, from, isMasked]] of forms.entries()) {
    const [t, v] = drawn(seeded(10 * i + j), () => { const v = make(); return [build(v, fake.hex(32)), v] as const })
    const at = t.indexOf(v), whole = [from === '' ? at : t.indexOf(from), t.lastIndexOf(' y')]
    const found = DOORS.map((door) => {
      const s = new SessionValues(1)
      if (kind === KNOWN) s.setMine([{ name: 'horse', value: v }])
      return read(door, t, s).findings.map((f) => [f.start, f.end])
    })
    // The rule of a tunnel token asks for an edge before it alone, so with one behind it the token takes the run in.
    const isWhole = isMasked || (from === '' && kind === 'a tunnel token')
    expect({ kind, form, typed: found[0], output: found[1] }).toEqual({ kind, form, typed: [whole], output: [isWhole ? whole : [at, at + v.length]] })
  }
})
test('in tool output what a keyword rule read around such a token is still counted, and a value found at any place takes the run in', () => {
  const [id, long] = drawn(seeded(1), () => [fake.hex(32), fake.password() + fake.alnum(12)] as const), s = new SessionValues(1), t = drawn(seeded(2), () => `"a":"x password: Summer2024!${QUOTE}${fake.token('cfut_', 48)}${QUOTE}!${id} y"`)
  const watched = findIn(t, 'tool-result', OUTPUT, s).findings.filter((f) => outputAnswer(f, DEFAULT_OUTPUT_RULES) === 'watch')
  expect(watched.map((f) => [f.rule, f.value === 'Summer2024!' || f.value === `!${id}`])).toEqual([['assign-password', true], ['assign-password', true]])
  // The value of a URL parameter is only watched there too, and it runs on through a hyphen.
  const [url, token] = drawn(seeded(3), () => { const v = fake.token('cfut_', 48); return [`x https://h.example.com/x?token=${fake.hex(32)}.${v}- y`, v] as const }), at = url.indexOf(token)
  expect(read('tool-result', url).findings.map((f) => [f.start - at, f.end - at - token.length])).toEqual([[0, 0]])
  // A known value that is no plain word needs no edge, and version 8 finds it there too.
  s.setMine([{ name: 'long', value: long }])
  const u = `"a":"x password: ${QUOTE}${long},${id} y"`, from = u.indexOf(QUOTE)
  expect(read('tool-result', u, s).findings.map((f) => [f.start, f.end])).toEqual([[from, u.lastIndexOf(' y')]])
})
// Tokens of a fixed shape that hold a sign of their own. They cannot end before that sign, so their rules ask for an edge behind.
const FIXED: ReadonlyArray<[label: string, make: () => string]> = [
  ['a Telegram token', () => fake.digits(9) + ':AA' + fake.alnum(33)], ['an Azure secret', () => fake.alnum(3) + '8Q~' + fake.alnum(34)], ['a Zoho token', () => '1000.' + fake.hex(32) + '.' + fake.hex(32)],
  ['an Airtable token', () => fake.token('pat', 14) + '.' + fake.hex(64)], ['a Doppler token', () => 'dp.' + 'pt.' + fake.alnum(43)], ['an Origin CA key', () => 'v1' + '.0-' + fake.hex(24) + '-' + fake.hex(146)],
]
test('in tool output a token of a fixed shape with a sign of its own needs the hyphen or the underscore behind it, so an ID in the run stays readable', () => {
  const behinds = ['-', '-\n', '-\\n', '-שלי', '-\\u05e9\\u05dc\\u05d9', '_שלי']
  for (const [i, [kind, make]] of FIXED.entries()) for (const [j, behind] of behinds.entries()) for (const isBefore of [true, false]) {
    if (!isBefore && (behind === '-' || behind === '-\n')) continue // a hyphen before a comma does not stand alone, and a run ends with its line
    const [v, id] = drawn(seeded(10 * i + j), () => [make(), fake.hex(32)] as const), t = isBefore ? `x password: ${id},${v}${behind} y` : `x password: ${v}${behind},${id} y`, at = t.indexOf(v)
    expect({ kind, behind, isBefore, found: read('tool-result', t).findings.map((f) => [f.start - at, f.end - at - v.length]) }).toEqual({ kind, behind, isBefore, found: [[0, 0]] })
  }
})
// The door masks a watched finding when the owner's file lists its rule, and covers every other one with stars in the pane. So
// what is left of a run is a finding, a short or a weak piece of it too (ruling 52).
test('in tool output every piece of a run around a token is in the list of findings, however short or weak, so a rule file that masks its rule masks it', () => {
  const rules = { mask: new Set(['assign-password']), watch: new Set<string>() }
  const forms: ReadonlyArray<[label: string, build: (p: string, v: string) => string]> = [
    ['before a hyphen that stands alone', (p, v) => `{"password":"${p} -${v}"}`], ['before an escape', (p, v) => `"a":"password: ${p}${QUOTE}${v}"`], ['behind a comma', (p, v) => `password: -${v},${p}`],
  ]
  for (const [i, [kind, make]] of KINDS.entries()) for (const [j, [form, build]] of forms.entries()) for (const p of ['Rex7!x', 'hunter', 'ab', '7']) {
    const { text: v, value } = drawn(seeded(10 * i + j), make), t = build(p, v), at = form === 'behind a comma' ? t.lastIndexOf(p) : t.indexOf(p, t.indexOf('password') + 9)
    const found = findIn(t, 'tool-result', OUTPUT, new SessionValues(1)).findings, holds = (f: Finding): boolean => f.start <= at && at + p.length <= f.end
    expect({ kind, form, length: p.length, listed: found.some(holds), masked: found.some((f) => outputAnswer(f, rules) === 'mask' && holds(f)), token: found.some((f) => f.tier === 'certain' && f.value.includes(value)) }).toEqual({ kind, form, length: p.length, listed: true, masked: true, token: true })
  }
})
test('in tool output a tunnel token whose hyphens are no base64 of its own leaves an ID in the run readable, and any other takes the run in', () => {
  // To its rule the hyphens behind it are base64. With them the token decodes, unless they make a byte more of it.
  const isRead = (length: number, hyphens: number): boolean => Math.floor(((length + hyphens) * 3) / 4) === Math.floor((length * 3) / 4)
  const seen = new Set<string>()
  for (let seed = 0; seed < 24; seed++) for (const hyphens of [1, 2]) {
    const [v, id] = drawn(seeded(seed), () => [btoa(JSON.stringify({ a: fake.hex(32), t: fake.uuid(), s: btoa(fake.alnum(30 + (seed % 3))).replace(/=+$/, '').slice(0, 40 + (seed % 3)) })).replace(/=+$/, ''), fake.hex(32)] as const)
    const t = `x password: ${id},${v}${'-'.repeat(hyphens)} y`, at = t.indexOf(v), isWhole = isRead(v.length, hyphens)
    seen.add(`${hyphens} ${isWhole}`)
    expect([seed, hyphens, read('tool-result', t).findings.map((f) => [f.start - at, f.end - at - v.length])]).toEqual([seed, hyphens, [isWhole ? [-33, hyphens] : [0, 0]]])
  }
  expect([...seen].sort()).toEqual(['1 false', '1 true', '2 false'])
})
test('in tool output a token that needs no such sign takes in the run of a keyword rule around it, as in version 8', () => {
  for (const before of ['', 'ab,', '(', 'x/']) {
    const [t, v] = drawn(seeded(before.length), () => { const v = fake.token('cfut_', 48); return [`"a":"x password: ${before}${v}${QUOTE}!Rest7 y"`, v] as const }), at = t.indexOf(v)
    for (const door of DOORS) expect([before, door, read(door, t).findings.map((f) => [f.start - at, f.end - at - v.length])]).toEqual([before, door, [[0 - before.length, 12]]])
  }
  // The rule of a private key in base64 asks for an edge before it alone, so the hyphen behind is no such sign. The end of a
  // percent escape before it is one, for it is base64 to that rule.
  const [w, k, i] = drawn(seeded(8), () => { const k = STRUCTURAL_SAMPLES['private-key-wrapped']![0]!().text, i = fake.hex(32); return [`x api_key: ${i},%27${k} y`, k, i] as const })
  expect([read('tool-result', w).findings.map((f) => [f.start - w.indexOf(k), f.end - w.indexOf(k) - k.length]), w.includes(i)]).toEqual([[[0, 0]], true])
  const [t, v] = drawn(seeded(9), () => { const v = fake.hex(37); return [`x api_key: ${v},${STRUCTURAL_SAMPLES['private-key-wrapped']![0]!().text}- y`, v] as const })
  for (const door of DOORS) expect([door, read(door, t).findings.map((f) => [f.start, f.end])]).toEqual([door, [[t.indexOf(v), t.lastIndexOf(' y')]]])
  // A token with a sign of its own may end before that sign, so it is found with no edge behind it.
  const u = drawn(seeded(10), () => `x password: ab,${fake.token('whsec_', 30)}+${fake.alnum(12)}- y`)
  for (const door of DOORS) expect([door, read(door, u).findings.map((f) => [f.start, f.end])]).toEqual([door, [[u.indexOf('ab,'), u.lastIndexOf(' y')]]])
})
test('in tool output a token the session knows already leaves an ID behind it readable too, and takes any other run in as in version 8', () => {
  const kinds: ReadonlyArray<() => string> = [() => fake.digits(9) + ':AA' + fake.alnum(33), () => fake.alnum(3) + '8Q~' + fake.alnum(34), () => fake.tunnelToken()]
  const firsts: ReadonlyArray<(v: string) => string> = [(v) => `use ${v} here`, (v) => `"a":"use ${QUOTE}${v}${QUOTE} here"`, (v) => `ל-${v} here`]
  for (const [i, make] of kinds.entries()) for (const [j, first] of firsts.entries()) {
    const s = new SessionValues(1), [v, id] = drawn(seeded(10 * i + j), () => [make(), fake.hex(32)] as const)
    read('tool-result', first(v), s)
    for (const [rest, isAlone] of [[`${QUOTE},${QUOTE}${id}${QUOTE}`, true], [`,${id}`, true], [`${QUOTE}!Rest7x9`, false]] as const) {
      const t = `"a":"x password: ${QUOTE}${v}${rest} y"`, at = t.indexOf(v)
      expect([i, j, rest, read('tool-result', t, s).findings.map((f) => [f.start - at, f.end - at - v.length])]).toEqual([i, j, rest, [isAlone ? [0, 0] : [-6, rest.length]]])
    }
  }
})

// ---------- a run around a token the session knows, with an ID and another secret in it ----------

// Every kind of token but three: a key block and the path of a webhook need no edge at all, and the session learns no
// signature of a JWT.
const KINDS: ReadonlyArray<[id: string, make: () => TokenSample]> = [...Object.entries(PREFIX_SAMPLES), ...Object.entries(STRUCTURAL_SAMPLES)].filter(([id]) => !['slack-webhook', 'private-key-block', 'jwt'].includes(id)).flatMap(([id, makes]) => makes.map((make): [string, () => TokenSample] => [id, make]))
const known = (v: string): SessionValues => { const s = new SessionValues(1); read('tool-result', `use ${v} here`, s); return s }
// How many characters of a part of the text can be read in what the door sends on.
const left = (r: Read, t: string, part: string): number => {
  const at = t.lastIndexOf(part)
  return r.findings.reduce((n, f) => n - Math.max(0, Math.min(f.end, at + part.length) - Math.max(f.start, at)), part.length)
}
type Parts = { v: string; id: string; other: string; p: string }
const drawParts = (seed: number, make: () => TokenSample): Parts & { secret: string } => drawn(seeded(seed), () => { const { text, value } = make(); return { v: text, secret: value, id: fake.hex(32), other: fake.uuid(), p: fake.password() } })
// What tools print in one string: a token, one ID or two and a password. named: the ID with what it is called.
const RUNS: ReadonlyArray<[label: string, build: (x: Parts) => string, named: (x: Parts) => string]> = [
  ['JSON in JSON as .NET prints it', ({ v, id, p }) => `{"secret":"{${DOUBLE}zone_id${DOUBLE}:${DOUBLE}${id}${DOUBLE},${DOUBLE}api_token${DOUBLE}:${DOUBLE}${v}${DOUBLE},${DOUBLE}db_password${DOUBLE}:${DOUBLE}${p}${DOUBLE}}"}`, ({ id }) => `{${DOUBLE}zone_id${DOUBLE}:${DOUBLE}${id}`],
  ['a query as Gson prints it', ({ v, id, other, p }) => `{"password":"zone${EQUAL}${id}${AND}account${EQUAL}${other}${AND}token${EQUAL}${v}${AND}pw${EQUAL}${p}"}`, ({ id, other }) => `zone${EQUAL}${id}${AND}account${EQUAL}${other}`],
  ['a list as PowerShell prints it', ({ v, id, p }) => `{"Cmd":"password: ${QUOTE}${p}${QUOTE},${QUOTE}${v}${QUOTE},${QUOTE}${id}${QUOTE} y"}`, ({ id }) => `${id}${QUOTE}`],
  ['a list behind a hyphen', ({ v, id, p }) => `password: -${v},${id},${p}`, ({ id }) => `,${id}`],
  ['a password between two IDs', ({ v, id, other, p }) => `"a":"password: ${id},${p},${other},${QUOTE}${v}${QUOTE} y"`, ({ id }) => id],
]
test('in tool output the IDs of a run around a token the session knows stay readable, and every other secret of it is masked as in version 8', { timeoutMs: 60_000 }, () => {
  for (const [i, [kind, make]] of KINDS.entries()) for (const [j, [form, build, named]] of RUNS.entries()) {
    const x = drawParts(100 * i + j, make), t = build(x), s = known(x.v), r = read('tool-result', t, s)
    expect({ kind, form, token: left(r, t, x.secret), password: left(r, t, x.p), id: left(r, t, named(x)), isRestored: r.isRestored }).toEqual({ kind, form, token: 0, password: 0, id: named(x).length, isRestored: true })
    // The same output once more reads the same.
    expect([kind, form, read('tool-result', t, s).text === r.text]).toEqual([kind, form, true])
  }
  // With no other secret in the run the token alone is masked, and what the two are called stays readable.
  for (const [i, [kind, make]] of KINDS.entries()) {
    const { v, secret, id } = drawParts(5000 + i, make), t = `{"secret":"{${DOUBLE}zone_id${DOUBLE}:${DOUBLE}${id}${DOUBLE},${DOUBLE}api_token${DOUBLE}:${DOUBLE}${v}${DOUBLE}}"}`, at = t.indexOf(secret)
    expect([kind, read('tool-result', t, known(v)).findings.map((f) => [f.start - at, f.end - at - secret.length])]).toEqual([kind, [[0, 0]]])
  }
})
// A plain word is found beside a sign alone, as a token is. But an escape beside it may be its own last or first sign, which the
// reader of a plain text left out (edges.ts), so the piece of the run that holds it is masked whole.
test('in tool output a password in such a run that the session knows without its own last or first sign is masked with that sign', () => {
  for (const [i, sign] of [MORE, LESS, QUOTE, DOUBLE].entries()) for (const isLast of [true, false]) {
    const { v, id, word } = drawn(seeded(i), () => ({ v: fake.token('cfut_', 48), id: fake.hex(32), word: 'Horse' + fake.digits(4) })), s = known(v), whole = isLast ? word + sign : sign + word
    s.setMine([{ name: 'a word', value: word }])
    const t = `{"password":"{${DOUBLE}token${DOUBLE}:${DOUBLE}${v}${DOUBLE},${DOUBLE}zone_id${DOUBLE}:${DOUBLE}${id}${DOUBLE},${DOUBLE}password${DOUBLE}:${DOUBLE}${whole}${DOUBLE}}"}`, r = read('tool-result', t, s)
    expect({ i, isLast, token: left(r, t, v), id: left(r, t, id), password: left(r, t, whole) }).toEqual({ i, isLast, token: 0, id: 32, password: 0 })
  }
})
test('in tool output every shape of an ID stays whole beside a token the session knows, and signs that a text is not built of are masked', () => {
  const shapes: ReadonlyArray<() => string> = [...IDS, () => 'md5:' + fake.hex(32), () => 'SHA1:' + fake.hex(40).toUpperCase(), () => fake.hex(16) + '-FRA', () => fake.hex(128)]
  for (const [i, make] of shapes.entries()) for (const [j, build] of [
    (v: string, id: string, p: string) => `password: ${id},${p},${QUOTE}${v} y`,
    (v: string, id: string, p: string) => `password: -${v},${id},${p}`,
    (v: string, id: string, p: string) => `{"secret":"{${DOUBLE}id${DOUBLE}:${DOUBLE}${id}${DOUBLE},${DOUBLE}token${DOUBLE}:${DOUBLE}${v}${DOUBLE},${DOUBLE}pw${DOUBLE}:${DOUBLE}${p}${DOUBLE}}"}`,
  ].entries()) {
    const [v, id, p] = drawn(seeded(10 * i + j), () => [fake.token('cfut_', 48), make(), fake.password()] as const), t = build(v, id, p), r = read('tool-result', t, known(v))
    if (j === 1 && id.includes(':')) continue // version 8 reads no run in such a text
    expect({ i, j, token: left(r, t, v), id: left(r, t, id), password: left(r, t, p) }).toEqual({ i, j, token: 0, id: id.length, password: 0 })
  }
  // An escape before the ID ends in a letter or a digit, and is no part of it. A written line break ends a bare run, so
  // those rows are lines of a diff in a string of JSON.
  for (const [i, escaped] of ['%2F', '%3d', '\\u05dc', '\\u002F', '%', '\\n-', '\\r\\n-'].entries()) for (const isAlone of [true, false]) {
    const [v, id, other, p] = drawn(seeded(300 + i), () => [fake.token('cfut_', 48), fake.hex(32), fake.uuid(), fake.password()] as const), before = isAlone ? [] : [other]
    const t = escaped.endsWith('-') ? `{"token":"${['x', v, ...before, id, p].join(escaped)}"}` : `"a":"password: -${[v, ...before, 'x' + escaped + id, p].join(',')} y"`, r = read('tool-result', t, known(v))
    expect([escaped, isAlone, left(r, t, v), left(r, t, id), left(r, t, p)]).toEqual([escaped, isAlone, 0, 32, 0])
  }
  // A password may begin with signs alone and go on past the end of the run.
  for (const signs of ['#!^', '$%', '*~+', '@_']) {
    const [v, id] = drawn(seeded(signs.length), () => [fake.token('cfut_', 48), fake.hex(32)] as const), t = `password: ${id},${QUOTE}${v}${signs} y`, r = read('tool-result', t, known(v))
    expect([signs, left(r, t, signs), left(r, t, id)]).toEqual([signs, 0, 32])
  }
})
// The value of a URL parameter is a run of its own rule, and inside a keyword run it may hold the ID and what stands beside it.
test('in tool output two rules that read the same place are cut as one run, so neither takes an ID in and no secret of either is left', () => {
  for (const [i, make] of [() => fake.token('cfut_', 48), () => fake.digits(9) + ':AA' + fake.alnum(33), () => fake.tunnelToken()].entries()) for (const [j, build] of [
    ({ v, id, p }: Parts): string => `x https://h.example.com/x?api_key=${id}.${p}${QUOTE}${v}${QUOTE} y`,
    ({ v, id, p }: Parts): string => `x https://h.example.com/x?api_key=${p}.${id}${QUOTE}${v}${QUOTE} y`,
    ({ v, id, other, p }: Parts): string => `x https://h.example.com/x?a=1&token=${id}.${p}.${other}${QUOTE}${v}${QUOTE} y`,
  ].entries()) {
    const x: Parts = { ...drawParts(10 * i + j, () => ({ text: make(), value: '' })), p: 'Rest7' + drawn(seeded(70 + j), () => fake.alnum(9)) }, t = build(x), r = read('tool-result', t, known(x.v))
    expect({ i, j, token: left(r, t, x.v), password: left(r, t, x.p), ids: [left(r, t, x.id), t.includes(x.other) ? left(r, t, x.other) : 36] }).toEqual({ i, j, token: 0, password: 0, ids: [32, 36] })
  }
})
test('in tool output an ID that is left out of a run stays a finding of its rule, so a rule file that masks the rule masks it, as in version 8', () => {
  const rules = { mask: new Set(['assign-password']), watch: new Set<string>() }
  for (const [i, build] of [({ v, id, p }: Parts): string => `password: -${v},${id},${p}`, ({ v, id }: Parts): string => `password: -${v},${id}`].entries()) {
    const x = drawParts(i, () => ({ text: fake.token('cfut_', 48), value: '' })), t = build(x), at = t.indexOf(x.id), found = findIn(t, 'tool-result', OUTPUT, known(x.v)).findings
    const holds = (f: Finding): boolean => f.start <= at && at + 32 <= f.end
    expect([i, found.filter(holds).map((f) => [f.rule, outputAnswer(f, DEFAULT_OUTPUT_RULES), outputAnswer(f, rules)])]).toEqual([i, [['assign-password', 'watch', 'mask']]])
  }
})
test('in tool output the hex of a second token in such a run is no ID, whatever is glued to that token', { timeoutMs: 60_000 }, () => {
  for (const [i, [kind, make]] of KINDS.entries()) for (const [j, glue] of ['-', 'my-', 'x_', 'x'].entries()) {
    if (kind === 'telegram-bot-token' && glue !== '-') continue // version 8 reads no run in such a text
    const { v, id } = drawParts(100 * i + j, () => ({ text: fake.token('cfut_', 48), value: '' })), second = drawn(seeded(100 * i + j + 50), () => make().text)
    const t = `x password: -${v},${glue}${second} y`, from = t.indexOf('-'), s = known(v)
    expect([kind, glue, read('tool-result', t, s).findings.map((f) => [f.start - from, t.length - f.end])]).toEqual([kind, glue, [[0, 2]]])
    const u = `x password: -${v},${id},${glue}${second}_x y`, r = read('tool-result', u, known(v))
    expect([kind, glue, left(r, u, glue + second), left(r, u, id)]).toEqual([kind, glue, 0, 32])
  }
})
// The next output of the same tool holds the plain words of a run too, beside another ID. Version 8 masks nothing in these
// but the token of the last one.
test('in tool output what was masked beside an ID takes no ID of a later output in, and it is not learned, nor is what an ID is called', () => {
  const D = DOUBLE, json = (fields: ReadonlyArray<[string, string]>): string => `{"secret":"{${fields.map(([k, v]) => `${D}${k}${D}:${D}${v}${D}`).join(',')}}"}`
  type Next = [label: string, build: (id: string, v: string) => string, isAsItCame: boolean]
  const rows: ReadonlyArray<[label: string, first: (x: Parts) => string, next: readonly Next[]]> = [
    ['the ID first', ({ v, id, p }) => json([['zone_id', id], ['token', v], ['pw', p]]), [
      ['no secret', (id) => json([['zone_id', id], ['status', 'active']]), true], ['another token', (id, v) => json([['zone_id', id], ['token', v]]), false], ['two IDs in a list', (id) => `"a":"password: ${QUOTE}${id}${QUOTE},${QUOTE}${id}${QUOTE} y"`, true],
    ]],
    ['the ID last', ({ v, id, p }) => json([['token', v], ['pw', p], ['zone_id', id]]), [['no secret', (id) => json([['token', 'none'], ['zone_id', id]]), true]]],
    ['a query', ({ v, id, p }) => `{"token":"zone${EQUAL}${id}${AND}token${EQUAL}${v}${AND}pw${EQUAL}${p}"}`, [['no secret', (id) => `{"token":"zone${EQUAL}${id}${AND}page${EQUAL}2"}`, true]]],
    // What stands beside the ID may be a secret, so it is masked, and it may be none, so it is not learned.
    ['a word before the ID', ({ v, id, p }) => json([['name', 'production'], ['zone_id', id], ['token', v], ['pw', p]]), [
      ['no secret', (id) => json([['name', 'production'], ['zone_id', id], ['status', 'active']]), true], ['another token', (id, v) => json([['name', 'production'], ['zone_id', id], ['token', v]]), false],
    ]],
    ['a word behind the ID', ({ v, id }) => `password: -${v},${id},production-eu y`, [['no secret', (id) => `password: x,${id},production-eu y`, true]]],
  ]
  for (const [i, [label, first, next]] of rows.entries()) for (const [j, [then, build, isAsItCame]] of next.entries()) for (const [k, make] of [() => fake.token('cfut_', 48), () => fake.digits(9) + ':AA' + fake.alnum(33), () => fake.tunnelToken()].entries()) {
    const x = drawParts(1000 * i + 10 * j + k, () => ({ text: make(), value: '' })), s = known(x.v), r = read('tool-result', first(x), s)
    const [id, v] = drawn(seeded(9000 + i + j + k), () => [fake.hex(32), make()] as const), t = build(id, v), later = read('tool-result', t, s)
    expect({ label, then, k, password: left(r, first(x), x.p), id: left(later, t, id), token: t.includes(v) ? left(later, t, v) : 0, isAsItCame: later.text === t }).toEqual({ label, then, k, password: first(x).includes(x.p) ? 0 : x.p.length, id: 32, token: 0, isAsItCame })
  }
})
