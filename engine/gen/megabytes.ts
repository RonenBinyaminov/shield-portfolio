// Crafted megabyte shapes from the reviewers of plan 1, each a text that once held the scan for
// seconds or aims at a reader that could: a lead, then a megabyte with no white space, or a unit
// repeated to a megabyte. megabytes.test.ts scans each one under its bound of 5,000 ms and checks
// it does not throw. Each shape is built when it runs, so the list holds no text. The values are
// letters and punctuation, no token shapes.
//
// Also seeded(), the generator that drives the structure of a draw in nested.ts and combos.ts.

import { KnownValues } from '../known'
import { PREFIX } from '../rules-keyword-say'
import { PREFIX_RULES } from '../rules-prefix'
import { fake } from '../samples'

// mulberry32: a number in [0, 1) per call, the same sequence for the same seed. It drives which
// shape, glue or outer name a draw takes, so the structure of a draw reruns from its seed. The
// values in a draw come from samples.ts and stay random.
export function seeded(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const SIZE = 1_000_000

// unit repeated to n characters.
const rep = (unit: string, n = SIZE): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n)
// lead, then unit repeated, a megabyte in all.
const after = (lead: string, unit: string): string => lead + rep(unit, SIZE - lead.length)

const L401 = 'a'.repeat(401)
const BLANKS = ' '.repeat(2000)

type Shape = { id: string; build: () => string }

// Final review C1 (plan 1), with the minified forms of its measurement: an operator, a quote and
// 401 or more characters with no closer, repeated. Each lead once read the rest of the text again.
const C1: Shape[] = [
  { id: 'C1 comparison, unclosed quote of 401 letters', build: () => rep('/password=="' + L401) },
  { id: 'C1 comparison, backtick and 201 commas', build: () => rep('>api_key!=`' + 'a,'.repeat(201)) },
  { id: 'C1 name and value pair, unclosed quote of 401 letters', build: () => rep('/name="password"value="' + L401) },
  { id: 'C1 minified comparison, quote of 450 letters', build: () => rep('if(e.password==="' + 'x'.repeat(450) + '"+f){g()}') },
  { id: 'minified comparison closed within 400', build: () => rep('if(e.password==="' + 'x'.repeat(40) + '"){g()}') },
  { id: 'default operator, unclosed quote of 401 letters', build: () => rep('/token||"' + L401) },
  { id: 'getenv, unclosed quote of 401 letters', build: () => rep('("DB_PASSWORD","' + L401) },
]

// Final review C2 and the last fix round of plan 1: names inside the value of a secret-named
// outer key, at any depth. The I2 row (one finding that merges tens of thousands) stays in
// scan.test.ts, at the 300,000 characters plan 1 ruled for it.
const C2: Shape[] = [
  { id: 'C2 key inside key', build: () => rep('key:{"key":') },
  { id: 'C2 secrets inside secrets', build: () => rep('secrets:{"secrets":') },
  { id: 'C2 password after password', build: () => rep('password=password=') },
  { id: 'C2 hashtables before password', build: () => rep('@{@{@{password=') },
  { id: 'secrets, db, k repeated', build: () => rep('secrets:{"db":{"k":') },
  { id: 'one password then a, b, c repeated', build: () => after('password:', '{"a":{"b":{"c":') },
]

// The re-review's megabytes on the readers and leads of the last fix wave.
const READERS: Shape[] = [
  { id: '25 pairs before one unclosed value', build: () => rep('key:"pw"'.repeat(25) + 'value="' + L401) },
  { id: 'pair, value far, unclosed', build: () => rep('name="password" ' + 'x'.repeat(150) + ' value="' + L401) },
  { id: 'inner name then 2000 blanks', build: () => rep('pw=key' + BLANKS) },
  { id: 'inner name, =, 2000 blanks, newline', build: () => rep('pw=key=' + BLANKS + '\n') },
  { id: 'inner name, 2000 blanks, =, 2000 blanks, x', build: () => rep('pw=key' + BLANKS + '=' + BLANKS + 'x') },
  { id: 'inner quoted name then blanks', build: () => rep('pw="key"' + BLANKS + ':' + BLANKS) },
  { id: 'openers then name', build: () => rep('pw=@{[(pw=@{[(') },
  { id: 'escaped quotes around a name', build: () => rep('secret:\\"secret\\":') },
  { id: '61 name characters then =', build: () => rep('pw=' + 'a'.repeat(61) + '=') },
  { id: '61 name characters then blank', build: () => rep('pw=' + 'a'.repeat(61) + ' ') },
  { id: 'quote, 61 name chars, no closing quote', build: () => rep('pw="' + 'a'.repeat(61) + '=') },
  { id: 'getenv unclosed', build: () => rep('("PASSWORD", "' + L401) },
  { id: 'getenv dense', build: () => rep('("PW","') },
  { id: 'compare three quote kinds', build: () => rep('pw=="' + 'a'.repeat(130) + "pw=='" + 'a'.repeat(130) + 'pw==`' + 'a'.repeat(130)) },
  { id: 'Authorization= lead', build: () => rep('Authorization=') },
  { id: 'Authorization=" lead', build: () => rep('Authorization="') },
  { id: 'Authorization=Basic lead', build: () => rep('Authorization=Basic ') },
  { id: 'Authorization= scheme-length words', build: () => rep('Authorization=' + 'a'.repeat(31) + ' ') },
  { id: 'Authorization= then 3999 value characters and a comma', build: () => rep('Authorization=' + 'a1'.repeat(1999) + 'b,') },
  { id: 'Authorization=x; pairs', build: () => rep('Authorization=x;') },
  { id: 'cookie line with ? and & names', build: () => rep('Cookie: a=1 ' + '?token=abcde1&key=abcde1'.repeat(20) + '\n') },
  { id: 'curl -b then a megabyte URL', build: () => after('curl -b sid=abcdef123456 https://h/x?', 'token=abcde1&') },
  // Task 1C: & before a name ends a keyword run, so this run ends after its first letter.
  { id: 'secret= then a&b=1 repeated', build: () => after('secret=', 'a&b=1') },
  // Fix round 1: a dense form body, 30 secret-named pairs per line, every value read on its own.
  { id: 'a form body of 30 pairs per line', build: () => rep('body: ' + Array.from({ length: 30 }, (_, i) => `pw${i}=abcde1`).join('&') + '\n') },
]

// The final review's one-megabyte values: a lead, then a megabyte of one short unit with no white
// space. The review ran all 2,280 pairs of 38 leads and 60 units (worst 100 ms in node, no throw).
// The suite holds 60 of them: unit k after lead k mod 38, so every unit and every lead runs.
const VALUE_LEADS: readonly string[] = [
  'password=', 'password: "', 'token=', 'key: ', 'api_key=', 'the password is ', 'the token is ', 'הסיסמה היא ',
  'Authorization: Bearer ', 'X-Auth-Key: ', 'Cookie: sid=', '--password ', '--token "', 'curl -u u:', 'https://u:',
  'https://h/?token=', 'sshpass -p ', 'enable secret ', 'cfoat_', 'glpat-', 'ya29.', 'sk-ant-api03-', 'tskey-a-', 'xoxb-',
  'eyJ', 'JWT header.eyJ', '-----BEGIN PRIVATE KEY-----\n', 'base64 of -----BEGI', 'env.', 'process.env.', '$', '<',
  '| password | ', '<password>', 'name="password" value="', 'password == "', 'ConvertTo-SecureString "', 'echo ',
]
const VALUE_UNITS: readonly string[] = [
  'a', 'a1', 'aB3', 'a-', 'a_', 'a.', 'a/', 'a\\', 'a:', 'a,', 'a;', 'a=', 'a&', 'a%', 'a+', 'a@', 'a#', 'a$', 'a(', 'a)',
  'a[', 'a]', 'a{', 'a}', 'a<', 'a>', 'a"', "a'", 'a`', 'a|', 'a*', 'a!', 'a?', 'a~', 'a^', '.', '-', '_', '=', '/', ':',
  '(', '[', '{', '<', '"', '*', 'a.b', 'a->b', 'a::b', 'a[0]', 'a()', '%41', '\\n', '\\"', '&amp;', 'eyJ.', 'a1B2c3D4+/',
  'ab\u00a0cd', 'a\u200b',
]
// Two leads are built at run time, not written here: a JWT header from samples.ts followed by
// the start of a payload, and the base64 of a PEM opening line.
function valueLead(name: string): string {
  if (name === 'JWT header.eyJ') return fake.jwt().head.split('.')[0]! + '.eyJ'
  if (name === 'base64 of -----BEGI') return btoa('-----BEGIN ').slice(0, 14)
  return name
}
// A unit or lead as a test name shows it: quoted, with every character outside printable ASCII
// and Hebrew letters as an escape, so an invisible one is seen.
const shown = (s: string): string =>
  JSON.stringify(s).replace(/[^\x20-\x7e\u05d0-\u05ea]/g, (c) => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
const VALUES: Shape[] = VALUE_UNITS.map((unit, k) => {
  const lead = VALUE_LEADS[k % VALUE_LEADS.length]!
  return { id: `value ${shown(unit)} after ${shown(lead)}`, build: () => after(valueLead(lead), unit) }
})

// Task 1B review: a megabyte URL of distinct secret-named parameters, so every name is judged on
// its own (no verdict is reused). The value is drawn once at run time from samples.ts.
export function distinctParams(param: (i: number) => string): string {
  const v = fake.alnum(24), parts = ['https://h.example.com/api?a=1']
  let size = parts[0]!.length
  for (let i = 0; size < SIZE; i++) {
    const p = `&${param(i)}=${v}`
    parts.push(p)
    size += p.length
  }
  return parts.join('').slice(0, SIZE)
}
export const DISTINCT_PARAMS: readonly Shape[] = [
  { id: 'URL of distinct parameter names ending in key', build: () => distinctParams((i) => `n${i}_key`) },
  { id: 'URL of distinct camelCase password parameter names', build: () => distinctParams((i) => `n${i}UserPassValue`) },
  { id: 'URL of distinct token parameter names', build: () => distinctParams((i) => `n${i}_token`) },
]

// Task 1D review: walks between the scan copy and the first source, over a megabyte of text
// outside ASCII. One callback per run of capitals, and a fold to three letters per character.
const COPY_WALKS: Shape[] = [
  { id: 'one capital and one Hebrew letter in turn', build: () => rep('A\u05d0') },
  { id: 'U+3392 after a Hebrew letter', build: () => after('\u05d0', '\u3392') },
]

// Version 5, Task 1: the space form and a misspelled word for password. Every word is a lead of
// its own, a value read after each, or one lead and a megabyte of short runs after it.
const NEAR_WORDS: Shape[] = [
  { id: 'pasword and a space repeated', build: () => rep('pasword ') },
  { id: 'pasword=pasword= repeated', build: () => rep('pasword=pasword=') },
  { id: 'passworn x1 and a space repeated', build: () => rep('passworn x1 ') },
  { id: 'password, a space and 401 letters repeated', build: () => rep('password ' + L401) },
  { id: 'one password and a space, then a1 and a space repeated', build: () => after('password ', 'a1 ') },
]

// Version 8, Task 3: a password value read on through letters of any script. One run of Hebrew
// letters after a password name, the Hebrew word for a password before a Hebrew word with two
// digits again and again (a value judged after each), and Hebrew letters with a comma before each
// tenth one. The letters are drawn at run time, a unit of them repeated.
// The fix wave of version 8 (final review I4): after a change word and the Hebrew lead, a run with
// no white space of ל, a hyphen and 60 Cyrillic letters, again and again, each step of the walk a
// judge of the same run. Runs of 600, 6,000 and 60,000 units, each line repeated to a megabyte.
const changedTo = (len: number): string => {
  const unit = 'ל-' + fake.letters('cyrillic', 60)
  return `שיניתי את הסיסמה ${unit.repeat(Math.ceil(len / unit.length)).slice(0, len)} `
}
export const SCRIPTS: readonly Shape[] = [
  { id: 'password: and one run of Hebrew letters', build: () => after('password: ', fake.letters('hebrew', 997)) },
  { id: 'the Hebrew word for a password and a Hebrew word with two digits, repeated', build: () => rep(`סיסמה ${fake.letters('hebrew', 4)}${fake.digits(2)} `) },
  { id: 'password: and Hebrew letters with a comma before each tenth', build: () => after('password: ', fake.letters('hebrew', 9) + ',') },
  { id: 'I changed the password to, then a run of 600 of ל, a hyphen and 60 Cyrillic letters', build: () => rep(changedTo(600)) },
  { id: 'I changed the password to, then a run of 6,000 of ל, a hyphen and 60 Cyrillic letters', build: () => rep(changedTo(6000)) },
  { id: 'I changed the password to, then a run of 60,000 of ל, a hyphen and 60 Cyrillic letters', build: () => rep(changedTo(60000)) },
  // The re-review of the fix wave: the short Hebrew word for a PIN as the lead, a walk per unit.
  // The letters are no prefix letter, so every draw pays the row's real cost.
  { id: 'the Hebrew word for a PIN, ל, 2 Hebrew letters with 2 digits and a Hebrew word, repeated', build: () => rep(`פין ל${plainLetters(2)}${fake.digits(2)} ${plainLetters(2)} `) },
  { id: 'the Hebrew word for a PIN, ב, 2 Hebrew letters with 2 digits and a Hebrew word, repeated', build: () => rep(`פין ב${plainLetters(2)}${fake.digits(2)} ${plainLetters(2)} `) },
  { id: 'the Hebrew word for a PIN and ab with 2 digits, repeated', build: () => rep(`פין ab${fake.digits(2)} `) },
  // The last round (ruling 34): a run of hyphens inside a value of another script.
  { id: 'password: a Hebrew letter, a, 60,000 hyphens, a1, repeated', build: () => rep(`password: ${plainLetters(1)}a${'-'.repeat(60_000)}a1 `) },
  { id: 'password, a space, a Hebrew letter, a, 60,000 hyphens, a1, repeated', build: () => rep(`password ${plainLetters(1)}a${'-'.repeat(60_000)}a1 `) },
]

// n Hebrew letters, none of them a prefix letter of the walk (PREFIX of rules-keyword-say.ts).
function plainLetters(n: number): string {
  let out = ''
  while (out.length < n) {
    const c = fake.letters('hebrew', 1)
    if (!PREFIX.includes(c)) out += c
  }
  return out
}

// The last round (rulings 35 and 37): megabytes of the densest password sentences, one finding
// in every 9 or 10 characters, or two judged values and two findings a walk. Version 7 judges
// nothing there (about 35 ms), and the English twin of such a sentence takes about 240 ms. Their
// time, 260 to 325 ms for the two single-finding rows and about 346 ms for the row of two findings
// a walk, is at or over the bench's 300 ms row budget by the nature of judging that many values, a
// cost the owner is told. They join MEGABYTES, so the suite proves them linear, and not SCRIPTS, so
// the bench does not run them against its 300 ms.
export const DENSEST: readonly Shape[] = [
  { id: 'the Hebrew word for a PIN and 2 Hebrew letters with 2 digits, repeated', build: () => rep(`פין ${plainLetters(2)}${fake.digits(2)} `) },
  { id: 'the Hebrew word for a PIN, ל, a Hebrew letter with 2 digits and alef, repeated', build: () => rep(`פין ל${plainLetters(1)}${fake.digits(2)} א `) },
  { id: 'the Hebrew word for a PIN, ל, a Hebrew letter with 2 digits, ab with 2 digits, repeated', build: () => rep(`פין ל${plainLetters(1)}${fake.digits(2)} ab${fake.digits(2)} `) },
]

// Version 9, Task 8: tokens beside Hebrew words. Both edges of a token look over a few signs for a
// letter outside English (edges.ts), so these hold Hebrew letters and hyphens everywhere. The
// second starts with a prefix of every rule of the catalog, so each of its rules reads the text. The
// last five hold a hyphen that stands alone, or a sign written as an escape, everywhere: in the last two
// each value runs through escapes, up to the next blank.
const EVERY_PREFIX = PREFIX_RULES.map((r) => r.keywords[0]!)
const ESCAPE_LEADS = ['sshpass -p ', 'curl -u a:', 'x --token ', 'net user a ', 'X-Auth-Key: ', 'set password ', 'password=', 'token: ']
export const EDGES: readonly Shape[] = [
  { id: 'every token prefix after ל and a hyphen, repeated', build: () => rep(EVERY_PREFIX.map((k) => 'ל-' + k).join(' ') + '\n') },
  { id: 'every token prefix once, then Hebrew letters with five hyphens each', build: () => after(EVERY_PREFIX.join(' ') + '\n', 'ל-----') },
  { id: 'one token of letters and hyphens to a megabyte, joined to a Hebrew word on both sides', build: () => after('ל-' + fake.token('sk-ant-api03-', 20), '-a1B').slice(0, SIZE - 4) + '-שלי' },
  { id: 'tokens of 37 characters joined to a Hebrew word on both sides, repeated', build: () => rep(`ל-${fake.token('hf_', 34)}-שלי `) },
  { id: 'tokens of 26 characters with a hyphen that stands alone on both sides, repeated', build: () => rep(`-${fake.token('glpat-', 20)}- `) },
  { id: 'every token prefix once, then a blank and a hyphen, repeated', build: () => after(EVERY_PREFIX.join(' ') + '\n', ' -') },
  { id: 'every token prefix between two quotes written as escapes, repeated', build: () => rep(EVERY_PREFIX.map((k) => '\\u0027' + k + '\\u0027').join(' ') + '\n') },
  { id: 'a lead and its value between two quotes written as escapes, repeated', build: () => rep(ESCAPE_LEADS.map((l) => `\\u0027${l}${fake.password()}\\u0027`).join(',') + '\n') },
  { id: 'values of a > written as an escape and a comma, 7,000 times each', build: () => rep(['password=', 'x --token '].map((l) => l + 'a\\u003e,'.repeat(7000)).join('\n') + '\n') },
]

export const MEGABYTES: readonly Shape[] = [...C1, ...C2, ...READERS, ...VALUES, ...DISTINCT_PARAMS, ...COPY_WALKS, ...NEAR_WORDS, ...SCRIPTS, ...DENSEST, ...EDGES]

// ---------- shapes with stored values ----------

// Task 1D review: shapes that need stored values, each built with its own list. build(size)
// gives the text, a megabyte by default, and the KnownValues it is scanned with.
export type KnownShape = { id: string; build: (size?: number) => { text: string; known: KnownValues } }

const LINES = [
  '  const total = items.reduce((sum, item) => sum + item.price * item.qty, 0)',
  '2026-12-17T10:15:32.456Z WARN origin slow upstream=10.0.3.17:443 elapsed=2380ms retry=1',
  '{"status": 200, "colo": "TLV", "cache": "HIT", "bytes": 48213, "path": "/api/v1/items"}',
]

// n stored values of mixed shapes, as the owner's list would hold them.
export function storedValues(n: number): KnownValues {
  const shapes = [() => fake.alnum(40), () => fake.token('cfut_', 48), () => fake.password(), () => fake.b64(44), () => fake.b64url(43)]
  const known = new KnownValues()
  for (let i = 0, k = 0; k < n; i++) if (known.add(`STORED_${i}`, shapes[i % shapes.length]!())) k++
  return known
}

// One stored value, and a text of its start up to a line break, then blanks to size.
function startThenBlanks(value: string, head: string, size: number): { text: string; known: KnownValues } {
  const known = new KnownValues()
  known.add('LINES', value)
  return { text: head + ' '.repeat(Math.max(0, size - head.length)), known }
}

// The start of a value up to and including the first line break after its anchor (the first
// longest run of letters and digits), where the known-values matcher walks forward from.
function upToBreakAfterAnchor(value: string): string {
  let best = '', at = 0
  for (const m of value.matchAll(/[A-Za-z0-9]+/g)) if (m[0].length > best.length) { best = m[0]; at = m.index }
  const nl = value.indexOf('\n', at + best.length)
  return nl < 0 ? value : value.slice(0, nl + 1)
}

export const MEGABYTES_KNOWN: readonly KnownShape[] = [
  // Critical 1: the base64 core search, one pass over the text per core.
  { id: 'ordinary lines with 340 stored values', build: (size = SIZE) => ({ text: rep(LINES.join('\n') + '\n', size), known: storedValues(340) }) },
  // Critical 2: a line break of a stored value, then a long run of blanks.
  { id: 'two lines indented 8, the first line then blanks', build: (size = SIZE) => { const first = 'tok' + fake.alnum(30); return startThenBlanks(first + '\n        ' + fake.alnum(20), first + '\n', size) } },
  { id: 'four lines indented 4, the first line then blanks', build: (size = SIZE) => { const first = 'tok' + fake.alnum(30); return startThenBlanks([first, fake.alnum(20), fake.alnum(20), fake.alnum(20)].join('\n    '), first + '\n', size) } },
  { id: 'two lines, no indent, the first line then blanks', build: (size = SIZE) => { const first = 'tok' + fake.alnum(30); return startThenBlanks(first + '\n' + fake.alnum(20), first + '\n', size) } },
  { id: 'a PEM block, its start to a line break then blanks', build: (size = SIZE) => { const v = fake.pem('PRIVATE KEY').block; return startThenBlanks(v, upToBreakAfterAnchor(v), size) } },
  {
    id: 'two lines, the longer second line after a line break and blanks', build: (size = SIZE) => {
      const known = new KnownValues(), second = 'tok' + fake.alnum(40)
      known.add('LINES', fake.alnum(12) + '\n' + second)
      return { text: 'x\n' + ' '.repeat(Math.max(0, size - second.length - 2)) + second, known }
    },
  },
  // Important 2: one stored value found again and again, one known finding per place.
  { id: 'one stored value repeated', build: (size = SIZE) => { const known = new KnownValues(), v = fake.password(); known.add('MANY', v); return { text: rep(v + ' ', size), known } } },
]

// ---------- shapes for the pipeline ----------

// Task 1E fix round 2: values the feed rule lets in whose walk is long, each after --password. The
// pipeline rows run each through findIn and applyMask, then the same text again under EXACT in the
// same session. A unit of 65, a unit of 1,024 (a= 508 times and 8 other characters), and a broken
// period (a= 1,990 times, 8 other characters, a space, a= 100,000 times).
const TAIL = 'b#c$d%e^'
export const PIPELINE_MEGABYTES: readonly Shape[] = [
  { id: 'a unit of 65 repeated after --password', build: () => '--password ' + rep('a='.repeat(29) + 'b#c$d%e', SIZE - 11) },
  { id: 'a unit of 1,024 repeated after --password', build: () => '--password ' + rep('a='.repeat(508) + TAIL, SIZE - 11) },
  { id: 'a broken period after --password', build: () => '--password ' + 'a='.repeat(1990) + TAIL + ' ' + 'a='.repeat(100_000) },
]
