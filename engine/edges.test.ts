import { expect, test } from 'claude-code/testing'
import { ownEnd, TOKEN_END, TOKEN_START, unjoined } from './edges'
import { drawn } from './gen/drawn'
import { seeded } from './gen/megabytes'
import { PREFIX_SAMPLES, STRUCTURAL_SAMPLES, type TokenSample } from './gen/tokens'
import { KnownValues } from './known'
import { restore } from './mask'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import { applyMask, findIn, KEYS, OUTPUT, SessionValues, TYPED } from './pipeline'
import { placeholder } from './placeholder'
import { PREFIX_RULES, WHOLE_LENGTHS } from './rules-prefix'
import { fake } from './samples'
import { scanWith } from './scan'
import type { Candidate, Finding } from './types'

// A token beside a word outside English, on either side, alone or with a hyphen between, and in any
// language beside a hyphen that stands alone or a sign written as an escape. Every check of a text runs
// on both doors: a text the owner typed, and what a tool printed, where a finding counts only when it is
// masked there. A failure shows rule ids, labels, spans and booleans, never a value.

type Door = 'typed' | 'tool-result'
const DOORS: readonly Door[] = ['typed', 'tool-result']
// again: how many findings a second reading of the text that goes on gives.
type Read = { findings: Finding[]; text: string; isRestored: boolean; again: number }

// The text as the door reads it in a session: the findings it masks, and the text it sends on.
function read(door: Door, t: string, s = new SessionValues(1)): Read {
  const policy = door === 'typed' ? TYPED : OUTPUT, found = findIn(t, door, policy, s)
  const keep = found.findings.map((f) => door === 'typed' || outputAnswer(f, DEFAULT_OUTPUT_RULES) === 'mask')
  const text = applyMask(found, s, keep).text
  return { findings: found.findings.filter((_, i) => keep[i]), text, isRestored: restore(text, s.vault) === t, again: findIn(text, door, policy, s).findings.length }
}

// Every rule that knows a token by its shape alone, with its makers.
type Makes = ReadonlyArray<() => TokenSample>
const RULES: ReadonlyArray<[id: string, makes: Makes]> = [...Object.entries(PREFIX_SAMPLES), ...Object.entries(STRUCTURAL_SAMPLES)]

// The marks that give a line its direction. They leave the scan copy, and one right behind a token
// stays inside its finding.
const RLM = '\u200F', LRM = '\u200E'

type Shape = [label: string, neighbour: string]
// What stands right before a token. In the first list the character beside it is a hyphen or an
// underscore, both of which a token may hold.
const JOINED_BEFORE: readonly Shape[] = [
  ['a letter and a hyphen', 'תעביר ל-'],
  ['a word and a hyphen', 'קובץ-'],
  ['a letter with a vowel point and a hyphen', 'ל\u05B0-'],
  ['a letter, a hyphen and a right-to-left mark', `ל-${RLM}`],
  ['a letter, a hyphen and a left-to-right mark', `ל-${LRM}`],
  ['a letter, a right-to-left mark and a hyphen', `ל${RLM}-`],
  ['a letter, an apostrophe and a hyphen', "קובץ א'-"],
  ['a word in quotes and a hyphen', 'ל"ייצור"-'],
  ['a word in brackets and a hyphen', '(ייצור)-'],
  ['a word, a space and a hyphen', 'הקובץ -'],
  ['a word, a colon, a space and a hyphen', 'הקובץ: -'],
  ['a word and two hyphens', 'קובץ--'],
  ['a word and an underscore', 'קובץ_'],
  ['an Arabic letter and a hyphen', '\u0644-'],
  ['a Cyrillic letter and a hyphen', '\u043A-'],
  ['a Latin letter with an accent and a hyphen', 'caf\u00E9-'],
  ['a letter as a JSON escape', '"\\u05dc'],
  ['a letter as a JSON escape and a hyphen', '"\\u05DC-'],
]
const APART_BEFORE: readonly Shape[] = [
  ['a space', 'הנה '], ['a letter', 'ל'], ['a word', 'קובץ'], ['a letter and a maqaf', 'ל\u05BE'], ['a letter and an apostrophe', "ל'"],
  ['a letter and a quote', 'ל"'], ['a letter, a hyphen and a quote', 'ל-"'], ['a colon with no space', 'קובץ:'], ['a right-to-left mark', `ל${RLM}`], ['an emoji', 'ל\u{1F44D}'],
  ['a letter and an en dash', 'ל\u2013'],
]
// What stands right behind a token.
const JOINED_BEHIND: readonly Shape[] = [
  ['a hyphen and a word', '-שמור'],
  ['a hyphen and a letter', '-ה'],
  ['a right-to-left mark, a hyphen and a word', `${RLM}-שמור`],
  ['a hyphen, a right-to-left mark and a word', `-${RLM}שמור`],
  ['a hyphen, a left-to-right mark and a word', `-${LRM}שמור`],
  ['a hyphen, a space and a word', '- שמור'],
  ['a hyphen and a word in quotes', '-"שמור"'],
  ['a hyphen and a word in brackets', '-(שמור)'],
  ['two hyphens and a word', '--שמור'],
  ['a hyphen and an Arabic letter', '-\u0644'],
  ['a hyphen and a Cyrillic letter', '-\u043A'],
  ['a hyphen and a word in JSON escapes', '-\\u05e9\\u05de\\u05d5\\u05e8'],
]
const APART_BEHIND: readonly Shape[] = [
  ['a space and a word', ' שמור'], ['a letter', 'ה'], ['a word', 'שמור'], ['a maqaf and a word', '\u05BEשמור'], ['a full stop', '.'], ['a comma', ','],
  ['a full stop and a word', '.שמור'], ['a comma and a word', ',שמור'], ['an apostrophe and a word', "'שמור"], ['a quote and a word', '"שמור'], ['a right-to-left mark', RLM],
  ['an emoji', '\u{1F44D}'], ['a word in JSON escapes', '\\u05e9\\u05de\\u05d5\\u05e8'],
]

// What stands right before a token in a text of any language: a hyphen that stands alone, with a
// blank or the start of a line before it (a list item, a removed line of a diff, a dash), and a plus
// sign in the same places.
const ALONE_BEFORE: readonly Shape[] = [
  ['a hyphen at the start of the text', '-'],
  ['a hyphen at the start of a line', 'files:\n-'],
  ['a hyphen at the start of a line, after a carriage return', 'files:\r\n-'],
  ['blanks and a hyphen at the start of a line', 'files:\n \t-'],
  ['a second list item', 'files:\n-one\n-'],
  ['a word, a space and a hyphen', 'see -'],
  ['a word, a tab and a hyphen', 'see\t-'],
  ['a word, a no-break space and a hyphen', 'see\u00A0-'],
  ['a written line break and a hyphen', '"a\\n-'],
  ['a color code and a hyphen', 'files:\n\x1b[31m-'],
  ['a plus sign at the start of a line', 'files:\n+'],
  ['a word, a space and a plus sign', 'see +'],
  ['a written line break and a plus sign', '"a\\n+'],
]
// What stands right behind one: a hyphen with a blank, the end of the line or of the text behind it.
const ALONE_BEHIND: readonly Shape[] = [
  ['a hyphen at the end of the text', '-'],
  ['a hyphen, a space and a word', '- and'],
  ['a hyphen and a line break', '-\nnext'],
  ['a hyphen, a carriage return and a line feed', '-\r\nnext'],
  ['a hyphen and a tab', '-\tnext'],
  ['a hyphen and a written line break', '-\\nnext"'],
  ['a hyphen and a color code', '-\x1b[m'],
]
// The signs that PowerShell 5.1, .NET, Go or Gson write as an escape in JSON, in both letter cases.
const SIGN_ESCAPES: readonly Shape[] = ['0027', '0022', '003c', '003e', '0026', '003d', '003C', '003E', '003D'].map((h): Shape => ['the escape u' + h, '\\u' + h])

// Whether a rule takes a hyphen right behind this token for a part of it: its body holds hyphens and has no
// end of its own. Read from the rule with the edges of version 8.
const isOpen = (id: string, v: string): boolean => {
  const rule = PREFIX_RULES.find((r) => r.id === id)
  return id === 'jwt' || (rule !== undefined && with8(rule.re).exec(v + '-')?.[1] === v + '-')
}
// How many of the hyphens right behind a token go into its mask. The one that a word outside English is
// glued to stays out. Of any other nothing tells whether it is the token's own, so an open rule takes it in.
function takenBehind(id: string, v: string, behind: string): number {
  const n = /^-*/.exec(behind)![0].length
  if (n === 0 || !isOpen(id, v)) return 0
  return /^-+[\u200E\u200F]*(?:[\u00C0-\u1FFF]|\\u05)/.test(behind) ? n - 1 : n
}

// The one finding of a text that holds one sample: its rule, its tier, its place against the
// value, and whether the text that goes on is the text around the value, untouched, with a
// placeholder in its place and nothing left to find. A direction mark right behind the value goes
// with it, and a hyphen that may be the value's own.
function expectOne(label: string, id: string, before: string, s: TokenSample, behind: string): void {
  const t = before + s.text + behind, inside = s.text.lastIndexOf(s.value), start = before.length + inside, end = start + s.value.length
  const more = /^[\u200E\u200F]*/.exec(behind)![0].length + takenBehind(id, s.text, behind)
  for (const door of DOORS) {
    const r = read(door, t), f = r.findings
    const wanted = f.length === 1 && r.text === before + s.text.slice(0, inside) + placeholder(f[0]!.slug, 1) + s.text.slice(inside + s.value.length) + behind.slice(more)
    expect({ label, id, door, found: f.map((x) => [x.rule, x.tier, x.start - start, x.end - end]), wanted, restored: r.isRestored, again: r.again })
      .toEqual({ label, id, door, found: [[id, 'certain', 0, more]], wanted: true, restored: true, again: 0 })
  }
}

// Every rule in every shape: a catalog rule with its makers in turn, a structural rule with each of
// them, since what stands behind its padding differs.
function everyRule(shapes: readonly Shape[], side: 'before' | 'behind'): void {
  shapes.forEach(([label, n], k) => {
    for (const [id, makes] of RULES) for (const make of id in STRUCTURAL_SAMPLES ? makes : [makes[k % makes.length]!]) {
      if (side === 'before') expectOne(label, id, n, make(), ' סוף')
      else expectOne(label, id, 'הנה ', make(), n)
    }
  })
}

test('every rule finds its token joined to a Hebrew word before it, and the word and the hyphen stay readable', { timeoutMs: 60_000 }, () => {
  everyRule(JOINED_BEFORE, 'before')
})
test('every rule finds its token joined to a Hebrew word behind it, and the word and the hyphen it is glued to stay readable', { timeoutMs: 60_000 }, () => {
  everyRule(JOINED_BEHIND, 'behind')
})
test('every rule finds its token with an underscore and a Hebrew word behind it, and takes in at most the underscore', () => {
  for (const [id, makes] of RULES) for (const make of makes) for (const door of DOORS) {
    const s = make(), end = 4 + s.text.length, f = read(door, `הנה ${s.text}_שמור`).findings
    expect({ id, door, rules: f.map((x) => x.rule), whole: f.length === 1 && f[0]!.start === end - s.value.length && (f[0]!.end === end || f[0]!.end === end + 1) }).toEqual({ id, door, rules: [id], whole: true })
  }
})
test('every rule still finds its token beside a Hebrew word with no hyphen between', { timeoutMs: 60_000 }, () => {
  everyRule(APART_BEFORE, 'before')
  everyRule(APART_BEHIND, 'behind')
})
test('two tokens in one Hebrew line, each joined to and, to or of, are two findings', () => {
  for (const [id, makes] of RULES) {
    const a = makes[0]!(), b = fake.token('ghp_', 36), t = `תעביר את ה-${a.text} ו-${b}-שלי`
    for (const door of DOORS) {
      const r = read(door, t), left = r.text.includes(b) || r.text.includes(a.value)
      expect({ id, door, rules: r.findings.map((f) => f.rule), left }).toEqual({ id, door, rules: [id, 'github-token'], left: false })
    }
  }
})
test('in a row the model wrote, read for private keys alone, a wrapped key is found wherever a token may start and end', () => {
  const places: ReadonlyArray<[before: string, behind: string]> = [
    ['ל-', ''], ['המפתח -', ' שלי'], ['ל/', ''], ['', '-שלי'],
    ['-', ''], ['key\n+', '\n'], ['the key -', '- old'], ['"\\u0022', '\\u0022"'], ['key%3D', '%26a'], ['\x1b[32m', '\x1b[m'],
  ]
  for (const make of STRUCTURAL_SAMPLES['private-key-wrapped']!) for (const [before, behind] of places) {
    const s = make(), t = before + s.text + behind, f = findIn(t, 'other', KEYS, new SessionValues(1)).findings
    expect([before, behind, f.map((x) => [x.rule, x.start - before.length, x.end - before.length - s.text.length])]).toEqual([before, behind, [['private-key-wrapped', 0, 0]]])
  }
})
test('a wrapped key behind a plus sign or a slash of a longer run is not looked at, as in version 8', () => {
  for (const make of STRUCTURAL_SAMPLES['private-key-wrapped']!) for (const before of ['abcd+', 'dir/', '/', 'a my-', 'a++']) {
    expect([before, findIn(before + make().text, 'other', KEYS, new SessionValues(1)).findings.length]).toEqual([before, 0])
  }
})

// ---------- a hyphen that stands alone, and a sign written as an escape ----------

test('every rule finds its token behind a hyphen or a plus sign that stands alone, and the sign stays readable', { timeoutMs: 60_000 }, () => {
  for (const [label, before] of ALONE_BEFORE) for (const [id, makes] of RULES) for (const make of makes) expectOne(label, id, before, make(), ' end')
})
test('every rule finds its token before a hyphen that stands alone, and only a rule whose token may end in one takes it in', { timeoutMs: 60_000 }, () => {
  for (const [label, behind] of ALONE_BEHIND) for (const [id, makes] of RULES) for (const make of makes) expectOne(label, id, 'see ', make(), behind)
})
test('every rule finds its token right behind, right before and between signs written as escapes', { timeoutMs: 60_000 }, () => {
  for (const [label, sign] of SIGN_ESCAPES) for (const [id, makes] of RULES) for (const make of makes) {
    expectOne(label + ' before', id, '{"a":"x ' + sign, make(), ' end"}')
    // Two letters only: behind a token that reads as a password name an = gives them no value.
    expectOne(label + ' behind', id, '{"a":"', make(), sign + 'ab"}')
    expectOne(label + ' on both sides', id, '{"a":"' + sign, make(), sign + '","b":1}')
  }
})
test('a run that begins at a sign and is no token hides no token behind a plus sign in it', () => {
  // Two runs of base64 with a + between them are one run. Behind a blank version 8 reads them so too.
  for (const before of ['ל-', '-', '"\\u0027', 'הקובץ -']) for (const door of DOORS) {
    const [first, second] = [fake.tunnelToken().replace(/=+$/, ''), fake.tunnelToken()], t = `${before}${first}+${second} end`, at = t.indexOf(second)
    expect([before, door, read(door, t).findings.map((f) => [f.rule, f.start - at, f.end - at - second.length])]).toEqual([before, door, [['cloudflare-tunnel-token', 0, 0]]])
  }
})
test('a tunnel token whose padding was left out is found before the hyphens that are not its own', () => {
  for (const [behind, n] of [['- and', 1], ['-', 1], ['-- and', 2], ['-שלי', 1], ['--שלי', 2]] as const) for (const make of STRUCTURAL_SAMPLES['cloudflare-tunnel-token']!) {
    const text = make().text.replace(/=+$/, '')
    expectOne(`${n} hyphens, then ${behind}`, 'cloudflare-tunnel-token', 'see ', { text, value: text }, behind)
  }
})

test('a name in code that starts like a token is refused beside hyphens too, on either side or on both', () => {
  const NAMES = ['vcr_cassette_library_dir', 'sk-admin-dashboard-production-01', 'sb_secret_store_name_of_the_app', 'glpat-token-for-the-build-server', 'sk-proj-settings-page-for-the-team'], SHAPES: ReadonlyArray<[before: string, behind: string]> = [
    ['', ''], ['-', ''], ['', '-'], ['-', '-'], ['see ', '- and'], ['ל-', ''], ['', '-שלי'], ['ל-', '-שלי'], ['', '--שלי'], ['הקובץ ', '- שלי'], ['\\u0027', '\\u0027'],
  ]
  for (const name of NAMES) for (const [before, behind] of SHAPES) for (const door of DOORS) expect([name, before, behind, door, read(door, `${before}${name}${behind}`).findings.map((f) => f.rule)]).toEqual([name, before, behind, door, []])
})

// ---------- a value the session knows ----------

// Values that look like a word or a number. The known list asks for an edge on both sides of these
// (known.ts), so that one is not found inside a longer name.
const letters = (n: number): string => fake.alnum(n).replace(/[0-9]/g, 'q')
const WORD_LIKE: ReadonlyArray<[label: string, make: () => string]> = [
  ['a word and four digits', () => letters(6) + fake.digits(4)], ['letters alone', () => letters(12)], ['digits alone', () => fake.digits(9)],
]
// The known values a session that holds v masks in a text.
function known(door: Door, v: string, t: string): Read {
  const s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: v }])
  return read(door, t, s)
}

test('a word-like value on the known list is found beside a Hebrew word in every shape, and the word and the hyphen stay readable', { timeoutMs: 60_000 }, () => {
  for (const [label, make] of WORD_LIKE) for (const door of DOORS) {
    for (const [shape, left] of [...JOINED_BEFORE, ...APART_BEFORE]) {
      const v = make(), r = known(door, v, `${left}${v} סוף`)
      expect({ label, shape, door, rules: r.findings.map((f) => f.rule), wanted: r.text === `${left}${placeholder('mine', 1)} סוף` }).toEqual({ label, shape, door, rules: ['known-value'], wanted: true })
    }
    for (const [shape, right] of [...JOINED_BEHIND, ...APART_BEHIND]) {
      const v = make(), r = known(door, v, `הנה ${v}${right}`)
      expect({ label, shape, door, rules: r.findings.map((f) => f.rule), wanted: r.text === `הנה ${placeholder('mine', 1)}${right.replace(/^[\u200E\u200F]+/, '')}` }).toEqual({ label, shape, door, rules: ['known-value'], wanted: true })
    }
  }
})
test('a word-like value on the known list is found beside a sign that stands alone and beside one written as an escape, and the sign stays readable', () => {
  const shapes: ReadonlyArray<[shape: string, left: string, right: string]> = [
    ...ALONE_BEFORE.map(([shape, left]): [string, string, string] => [shape, left, ' end']),
    ...ALONE_BEHIND.map(([shape, right]): [string, string, string] => [shape, 'see ', right]),
    ...SIGN_ESCAPES.map(([shape, sign]): [string, string, string] => [shape, '{"a":"x ' + sign, sign + '"}']),
    ['a keyword rule reads the hyphen too', 'the password is -', ' now'], ['a keyword rule reads the escapes too', 'password: \\u0027', '\\u0027 now'],
  ]
  for (const [label, make] of [...WORD_LIKE, ['a mixed password', () => fake.password()] as const]) for (const door of DOORS) for (const [shape, left, right] of shapes) {
    // To a keyword rule a word between two backslashes is a path. A mixed password it reads with the escapes (the next test).
    if (label === 'a mixed password' && shape === 'a keyword rule reads the escapes too') continue
    const v = make(), r = known(door, v, left + v + right)
    expect({ label, shape, door, rules: r.findings.map((f) => f.rule), wanted: r.text === left + placeholder('mine', 1) + right, again: r.again }).toEqual({ label, shape, door, rules: ['known-value'], wanted: true, again: 0 })
  }
})
// In plain text the reader leaves a quote or a > at either end of a password out, so the session may know one without
// that sign. In JSON the sign is an escape, and a value that runs through it is masked whole, as in version 8.
test('an escape beside a known value is a part of the longer value that holds both, on either side, as in version 8', () => {
  const leads = ['sshpass -p ', 'curl -u ronen:', 'mytool --password ', 'net user ronen ', 'enable secret ', 'password: ', 'DB_PASSWORD=']
  for (const door of DOORS) for (const [i, lead] of leads.entries()) for (const [j, [shape, sign]] of SIGN_ESCAPES.entries()) for (const [left, right] of [['', sign], [sign, ''], [sign, sign]] as const) {
    const v = drawn(seeded(100 * i + j), () => fake.password()), before = `{"Cmd":"${lead}`, value = left + v + right, r = known(door, v, before + value + ' y"}')
    expect({ lead, shape, door, found: r.findings.map((f) => [f.rule, f.start - before.length, f.end - before.length - value.length]) }).toEqual({ lead, shape, door, found: [['known-value', 0, 0]] })
  }
})
test('a password the session learned in plain without its own last or first sign keeps that sign under the mask in JSON', () => {
  for (const door of DOORS) for (const [i, sign] of ['>', "'", '"'].entries()) for (const lead of ['sshpass -p ', 'curl -u ronen:']) for (const isLast of [true, false]) {
    const v = drawn(seeded(i), () => fake.password()), whole = isLast ? v + sign : sign + v, s = new SessionValues(1)
    read('typed', `the password is ${whole}`, s)
    const escaped = whole.replace(sign, '\\u00' + sign.charCodeAt(0).toString(16)), before = `{"Cmd":"${lead}`, r = read(door, before + escaped + ' y"}', s)
    expect({ sign, lead, isLast, door, found: r.findings.map((f) => [f.start - before.length, f.end - before.length - escaped.length]) }).toEqual({ sign, lead, isLast, door, found: [[0, 0]] })
  }
})
test('the base64 form of a known value keeps its number beside a Hebrew word, and the hyphen the word is glued to stays readable', () => {
  for (const door of DOORS) for (const n of [30, 31, 32]) for (const [shape, left, right] of [['before', 'תעביר ל-', ' סוף'], ['before, two', 'קובץ--', ' סוף'], ['behind', 'הנה ', '-שלי'], ['behind, a space', 'הנה ', '- שלי'], ['both', 'ל-', '-שלי']] as const) {
    const v = fake.alnum(n), text = btoa(v).replace(/=+$/, ''), r = known(door, v, left + text + right)
    expect({ shape, n, door, wanted: r.text === left + placeholder('mine', 1) + right.replace(/^- /, ' '), again: r.again }).toEqual({ shape, n, door, wanted: true, again: 0 })
  }
  // in English the run is taken whole, as in version 8: 30 characters are 40 in base64
  const v = fake.alnum(30), spans = (t: string) => known('typed', v, t).findings.map((f) => [f.start, f.end])
  expect([spans(`my-${btoa(v)}-x`), spans(`a -${btoa(v)}- b`)]).toEqual([[[0, 45]], [[2, 44]]])
})
test('a word-like value on the known list is no part of a longer English name, as in version 8', () => {
  for (const [label, make] of WORD_LIKE) for (const door of DOORS) for (const [left, right] of [['my-', ''], ['my_', ''], ['3-', ''], ['x', ''], ['קובץ my-', ''], ['ל-', '-file'], ['', '-file'], ['', '_file'], ['', '-3'], ['', 'x'], ['-my-', ''], ['-p', ''], ['', '-x-']] as const) {
    const v = make()
    expect({ label, left, right, door, found: known(door, v, `use ${left}${v}${right} now`).findings.length }).toEqual({ label, left, right, door, found: 0 })
  }
})

// ---------- a keyword rule reads the same token ----------

// Sentences whose own words make a keyword rule read the token too, with the hyphen or the escape
// beside it. The token's rule gives the finding, and it does not grow over the sign.
const SENTENCES: ReadonlyArray<[label: string, before: string, behind: string]> = [
  ['the token, a hyphen', 'הטוקן-', ' עובד'],
  ['the token, a space and a hyphen', 'הטוקן -', ' עובד'],
  ['put the token in', 'שים את הטוקן ב-', ' בקובץ'],
  ['I changed the token to', 'שיניתי את הטוקן ל-', ' אתמול'],
  ['I changed the password to', 'שיניתי את הסיסמה ל-', ' אתמול'],
  ['the token is, mine', 'הטוקן הוא ', '-שלי'],
  ['the token and a dash', 'הטוקן: ', '- תבדוק אותו'],
  ['token colon, mine', 'token: ', '-שלי'],
  ['a name and =, mine', 'API_TOKEN=', '-שלי'],
  ['the password is, mine', 'הסיסמה היא ', '-שלי'],
  ['the token is, a hyphen', 'the token is -', ' now'],
  ['the token is, a hyphen behind', 'the token is ', '- and it works'],
  ['token colon, a hyphen on both sides', 'token: -', '- old'],
  ['token colon, a plus sign', 'token: +', ' now'],
  ['password colon, a hyphen at the end', 'password: ', '-'],
  ['a name and =, in quotes written as escapes', 'API_TOKEN=\\u0027', '\\u0027 next'],
  ['a name in JSON inside JSON', '{"a":"{\\u0022token\\u0022:\\u0022', '\\u0022}"}'],
  ['a name and =, in angle brackets written as escapes', '"token=\\u003c', '\\u003e"'],
]
// A Slack webhook is left out: the keyword rule takes the whole address, not only its path.
const TOKENS = RULES.filter(([id]) => id !== 'slack-webhook')

test('in a sentence with a word for a token or a password the finding is the one of the token rule', { timeoutMs: 60_000 }, () => {
  SENTENCES.forEach(([label, before, behind], k) => {
    for (const [id, makes] of TOKENS) expectOne(label, id, before, makes[k % makes.length]!(), behind)
  })
})
test('a token met again in the same session keeps its number, joined to a Hebrew word or not', () => {
  for (const door of DOORS) for (const [label, before, behind] of SENTENCES) {
    const v = fake.token('ghp_', 36), s = new SessionValues(1), texts = [before + v + behind, before + v + behind, `ok ${v} ok`]
    const isFirst = texts.map((t) => { const r = read(door, t, s); return r.findings.length === 1 && r.text === t.replace(v, placeholder('github-token', 1)) })
    expect({ label, door, isFirst }).toEqual({ label, door, isFirst: [true, true, true] })
  }
})
test('a value that only a keyword rule reads keeps the hyphen behind it, as in version 8', () => {
  for (const [id, lead, make] of [['assign-password', 'password: ', () => fake.password()], ['assign-secret', 'token: ', () => fake.alnum(40)]] as const) {
    const v = make(), f = read('typed', `${lead}${v}-שלי`).findings
    expect({ id, found: f.map((x) => [x.rule, x.start - lead.length, x.end - lead.length - v.length]) }).toEqual({ id, found: [[id, 0, 1]] })
  }
})
test('the masked form of a JWT is opaque from its eyJ on wherever a JWT may start, and not behind an English word', () => {
  const head = fake.jwt().head, whole: Candidate = { rule: 'test-rule', slug: 'k', type: 'K', tier: 'suspected', start: 0, end: 0, reason: 'r', notify: false }
  for (const [before, want] of [['ל-', 0], ['הטוקן -', 0], ['"\\u05dc-', 0], ['-', 0], ['the token is -', 0], ['"\\u0027', 0], ['"a\\n', 0], ['my-', 1], ['3-', 1], ['a my-', 1], ['x', 1]] as const) {
    const t = `${before}${head}.${placeholder('jwt-signature', 1)}`
    const f = scanWith(t, { door: 'typed', known: new KnownValues() }, [{ run: () => [{ ...whole, start: before.length, end: t.length }] }])
    expect([before, f.length]).toEqual([before, want])
  }
})

// ---------- English text ----------

// Both edges as version 8 had them, the measure of "nothing else moved in English text".
const START_8 = String.raw`(?:(?<![A-Za-z0-9_\-])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})|(?<=\x1b\[[0-9;]*[A-Za-z]))`
const END_8 = String.raw`(?![A-Za-z0-9_\-])`
// The characters of English text, with the signs, dashes, quotes and emoji it holds.
const ENGLISH = [...'abcxyzABCXYZ0123456789', ...'-----____     ..,,::;;==//\\\\""\'\'`()[]{}<>|&%?!#@*+~\n\r\t\x1b', '\u2013', '\u2014', '\u2019', '\u201C', '\u201D', '\u2026', '\u2022', '\u20AC', '\u00A3', '\u00D7', '\u{1F44D}', '\\n', '%2F', '\\u0027']
const english = (rand: () => number, max: number): string => Array.from({ length: Math.floor(rand() * (max + 1)) }, () => ENGLISH[Math.floor(rand() * ENGLISH.length)]!).join('')
// What version 9 adds, read by hand: right before the place i a sign written as an escape or a hyphen
// that stands alone, and right behind it such a hyphen.
// Version 10 adds the italics of Markdown: up to three underscores with nothing of a token's alphabet on their other
// side.
const isNewStart = (t: string, i: number): boolean => /\\u00(?:22|26|27|3c|3d|3e)$/i.test(t.slice(0, i)) || (t[i - 1] === '-' && /(?:^|\s|\\[nrt]|\x1b\[[\d;]*m)$/.test(t.slice(0, i - 1))) || /(?:^|[^\w-]|\\[nrt])_{1,3}$/.test(t.slice(0, i))
const isNewEnd = (t: string, i: number): boolean => (t[i] === '-' && /^(?:$|\s|\\[nrt]|\x1b\[)/.test(t.slice(i + 1))) || /^_{1,3}(?:$|[^\w-])/.test(t.slice(i))
type Span = readonly [start: number, end: number]
// A rule with the edges of version 8, and the spans of a rule in a text.
const with8 = (re: RegExp): RegExp => new RegExp(re.source.split(TOKEN_START).join(START_8).split(TOKEN_END).join(END_8), 'gd')
const spansOf = (re: RegExp, t: string): Span[] => [...t.matchAll(re)].map((m) => m.indices![1]!)

test('in English text every rule of the catalog finds what it found with the edges of version 8, and beside the new edges more', { timeoutMs: 60_000 }, () => {
  for (const rule of PREFIX_RULES) {
    const re8 = with8(rule.re)
    // the webhook rule has no edge of its own
    expect([rule.id, re8.source === rule.re.source]).toEqual([rule.id, rule.id === 'slack-webhook'])
    const rand = seeded(9), makes = PREFIX_SAMPLES[rule.id]!
    let moved = 0, found = 0, fresh = 0
    for (let i = 0; i < 400; i++) {
      const t = english(rand, 6) + makes[i % makes.length]!().text + english(rand, 6), a = spansOf(re8, t), b = spansOf(rule.re, t)
      const isIn = (x: Span, l: Span[]) => l.some((y) => y[0] === x[0] && y[1] === x[1])
      const news = b.filter((x) => !isIn(x, a)), isFresh = (x: Span) => isNewStart(t, x[0]) || isNewEnd(t, x[1])
      moved += news.filter((x) => !isFresh(x)).length + a.filter((x) => !isIn(x, b) && !news.some((y) => isFresh(y) && y[0] < x[1] && y[1] > x[0])).length
      fresh += news.length
      if (b.length > 0) found++
    }
    expect({ id: rule.id, moved, some: found > 30, fresh: fresh > 5 }).toEqual({ id: rule.id, moved: 0, some: true, fresh: rule.id !== 'slack-webhook' })
  }
})
test('a hyphen, an underscore or a dot between a token and an English letter or a digit keeps the answer of version 8', () => {
  const before = ['my', 'v2', '3', 'token', '-my', 'see -my', 'a\n-3', '"\\u0027my'], behind = ['prod', 'x', '3', 'v2', 'prod end', '3, end']
  for (const rule of PREFIX_RULES) for (const make of PREFIX_SAMPLES[rule.id]!) for (const sign of ['-', '_', '.']) {
    const re8 = with8(rule.re), v = make().text
    for (const t of [...before.map((w) => w + sign + v + ' end'), ...behind.map((w) => 'see ' + v + sign + w)]) {
      expect([rule.id, sign, t.replace(v, 'T'), JSON.stringify(spansOf(rule.re, t)) === JSON.stringify(spansOf(re8, t))]).toEqual([rule.id, sign, t.replace(v, 'T'), true])
    }
  }
})
test('a token glued to a command flag keeps its answer: nothing for its own rule, the whole value for the rule of the command', () => {
  for (const [id, makes] of TOKENS) for (const door of DOORS) {
    for (const before of ['tool -p', 'a\n-p', 'tool --p', 'tool -u']) expect({ id, before, door, touches: read(door, before + makes[0]!().text + ' x').findings.filter((f) => f.rule === id).length }).toEqual({ id, before, door, touches: 0 })
  }
  for (const [rule, before] of [['cli-positional', 'mysql -u root -p'], ['cli-positional', 'sshpass -p'], ['cli-flag', '7z a x.7z -p']] as const) for (const door of DOORS) {
    const v = fake.token('ghp_', 36), f = read(door, before + v + ' x').findings
    expect({ rule, before, door, found: f.map((x) => [x.rule, x.start - before.length, x.end - before.length - v.length]) }).toEqual({ rule, before, door, found: [[rule, 0, 0]] })
  }
})
test('a hyphen between an English letter or a digit and a token is no edge, also behind a Hebrew word', () => {
  for (const [id, makes] of RULES) {
    if (id === 'slack-webhook') continue
    for (const before of ['my-', 'v2-', '3-', 'my_', '-my-', 'see -3-', 'תעביר ל-my-', 'קובץ-3-', 'לmy-', 'הקובץ my-', '\\u05dc-my-']) for (const door of DOORS) {
      const s = makes[0]!(), f = read(door, `${before}${s.text} end`).findings
      expect({ id, before, door, touches: f.filter((x) => x.rule === id).length }).toEqual({ id, before, door, touches: 0 })
    }
  }
})

// ---------- IDs and hashes ----------

const IDS: ReadonlyArray<[label: string, make: () => string]> = [
  ['a zone or account ID', () => fake.hex(32)], ['the same in capitals', () => fake.hex(32).toUpperCase()], ['a Ray ID', () => fake.hex(16)],
  ['a Ray ID with its colo', () => fake.hex(16) + '-TLV'], ['a UUID', () => fake.uuid()], ['a UUID after a prefix', () => 'local_' + fake.uuid()],
  ['a short commit hash', () => fake.hex(8)], ['a commit hash', () => fake.hex(40)], ['a SHA-256', () => fake.hex(64)], ['a SHA-256 with its name', () => 'sha256:' + fake.hex(64)],
  ['an MD5 with its name', () => 'MD5:' + fake.hex(32)], ['a SHA-512', () => fake.hex(128)], ['an SSH fingerprint', () => 'SHA256:' + fake.b64(43)],
]

test('an ID or a hash stays in plain with a Hebrew word on either side or on both', { timeoutMs: 60_000 }, () => {
  const before = [...JOINED_BEFORE, ...APART_BEFORE], behind = [...JOINED_BEHIND, ...APART_BEHIND]
  for (const [label, make] of IDS) for (let i = 0; i < before.length + behind.length; i++) {
    const [b, left] = before[i % before.length]!, [a, right] = behind[i % behind.length]!
    for (const t of [`${left}${make()} סוף`, `הנה ${make()}${right}`, `${left}${make()}${right}`]) for (const door of DOORS) {
      const r = read(door, t)
      expect({ label, before: b, behind: a, door, rules: r.findings.map((f) => f.rule), same: r.text === t }).toEqual({ label, before: b, behind: a, door, rules: [], same: true })
    }
  }
})
test('an ID or a hash stays in plain beside a hyphen or a plus sign that stands alone and beside a sign written as an escape', { timeoutMs: 60_000 }, () => {
  const before = [...ALONE_BEFORE, ...SIGN_ESCAPES], behind = [...ALONE_BEHIND, ...SIGN_ESCAPES]
  for (const [label, make] of IDS) for (let i = 0; i < before.length + behind.length; i++) {
    const [b, left] = before[i % before.length]!, [a, right] = behind[i % behind.length]!
    for (const t of [`${left}${make()} end`, `see ${make()}${right}`, `${left}${make()}${right}`]) for (const door of DOORS) {
      const r = read(door, t)
      expect({ label, before: b, behind: a, door, rules: r.findings.map((f) => f.rule), same: r.text === t }).toEqual({ label, before: b, behind: a, door, rules: [], same: true })
    }
  }
})
test('a certificate in base64 stays in plain at every place where a private key in base64 is found', () => {
  const wrapped = (label: string): string => btoa(fake.pem(label).block)
  for (const [shape, before] of [...ALONE_BEFORE, ...SIGN_ESCAPES]) for (const door of DOORS) {
    const rules = ['CERTIFICATE', 'PUBLIC KEY', 'PRIVATE KEY'].map((l) => read(door, before + wrapped(l) + '- end').findings.map((f) => f.rule))
    expect({ shape, door, rules }).toEqual({ shape, door, rules: [[], [], ['private-key-wrapped']] })
  }
})
test('an ID beside a token in one English line stays in plain, the token does not', () => {
  const lines: ReadonlyArray<(id: string, v: string) => string> = [
    (id, v) => `zone -${id}- and -${v}- of -${id}-`, (id, v) => `-${id}\n-${v}\n-${id}`,
    (id, v) => `"zone \\u0027${id}\\u0027 and \\u0027${v}\\u0027 of \\u0027${id}\\u0027"`,
    (id, v) => `{"a":"{\\u0022zone_id\\u0022:\\u0022${id}\\u0022,\\u0022token\\u0022:\\u0022${v}\\u0022,\\u0022ray\\u0022:\\u0022${id}\\u0022}"}`,
  ]
  for (const [label, make] of IDS) for (const door of DOORS) lines.forEach((line, i) => {
    const id = make(), v = fake.token('cfut_', 48), t = line(id, v), r = read(door, t)
    expect({ label, line: i, door, found: r.findings.map((f) => f.rule), wanted: r.text === t.replace(v, placeholder('cloudflare-api-token', 1)) })
      .toEqual({ label, line: i, door, found: ['cloudflare-token'], wanted: true })
  })
})
test('an ID beside a token in one Hebrew line stays in plain, the token does not', () => {
  for (const [label, make] of IDS) for (const door of DOORS) {
    const id = make(), v = fake.token('cfut_', 48), t = `ה-zone ${id} וגם ל-${v}-של ל-${id}-הזה`
    const r = read(door, t)
    expect({ label, door, found: r.findings.map((f) => f.rule), wanted: r.text === t.replace(v, placeholder('cloudflare-api-token', 1)) })
      .toEqual({ label, door, found: ['cloudflare-token'], wanted: true })
  }
})

// ---------- the slot rules ----------

test('a slot lead starts after a Hebrew word and signs, and its value ends before the hyphen that a word is glued to', () => {
  const rows: ReadonlyArray<[id: string, lead: string, make: () => string]> = [
    ['auth-header', 'Authorization: Bearer ', () => fake.alnum(40)],
    ['header-secret', 'X-Auth-Key: ', () => fake.hex(37)],
    ['bearer-bare', 'Bearer ', () => fake.alnum(40)],
    ['cookie-session', 'Cookie: sessionid=', () => fake.alnum(40)],
    ['cli-flag', 'curl -u ronen:', () => fake.password()],
    ['cli-positional', 'sshpass -p ', () => fake.password()],
  ]
  for (const [id, lead, make] of rows) for (const left of ['ל-', '(ייצור)-', 'ל"ייצור"-']) for (const [right, more] of [['-שלי', 0], ['- שלי', 1], ['--שלי', 1], [' שלי', 0]] as const) for (const door of DOORS) {
    const v = make(), t = left + lead + v + right, r = read(door, t), start = left.length + lead.length
    expect({ id, left, right, door, found: r.findings.map((f) => [f.rule, f.start - start, f.end - start - v.length]) }).toEqual({ id, left, right, door, found: [[id, 0, more]] })
  }
})
test('a slot lead starts behind the hyphen of a removed line, and not behind a sign or a Hebrew letter written as an escape', () => {
  const rows: ReadonlyArray<[id: string, lead: string, make: () => string, behind: string]> = [
    ['auth-header', 'Authorization: Token ', () => fake.alnum(40), ''],
    ['header-secret', 'X-Auth-Key: ', () => fake.hex(37), ''],
    ['bearer-bare', 'Bearer ', () => fake.alnum(40), ''],
    ['url-userinfo', 'https://ronen:', () => fake.password(), '@h.example.com'],
    ['cookie-session', 'Cookie: sessionid=', () => fake.alnum(40), ''],
    ['cli-flag', 'curl -u ronen:', () => fake.password(), ''],
    ['cli-positional', 'net user ronen ', () => fake.password(), ''],
    ['netcfg-snmp-community', 'snmp-server community ', () => fake.alnum(12), ''],
  ]
  for (const [id, lead, make, behind] of rows) for (const door of DOORS) {
    for (const left of ['-', '@@ -1 +1 @@\n-', '@@ -1 +1 @@\r\n-', '"@@ -1 +1 @@\\n-', '\n\x1b[31m-', '+']) {
      const v = make(), start = left.length + lead.length, r = read(door, left + lead + v + behind + ' end')
      expect({ id, left, door, found: r.findings.map((f) => [f.rule, f.start - start, f.end - start - v.length]) }).toEqual({ id, left, door, found: [[id, 0, 0]] })
    }
    // A header and an address have a start of their own, and an escape is one to it (escapes.test.ts).
    if (id === 'header-secret' || id === 'url-userinfo') continue
    for (const left of [...SIGN_ESCAPES.map(([, e]) => '"' + e), '"\\u05dc', '"\\u05dc-']) {
      const t = left + lead + make() + behind + ' end'
      expect([id, left, door, read(door, t).findings.filter((f) => f.rule === id && f.start >= left.length).length]).toEqual([id, left, door, 0])
    }
  }
})
test('behind a blank and a hyphen, and at the start of a line joined to the one before it, a word of a slot lead is a flag', () => {
  const before = ['qemu ', 'run it with ', 'תריץ את זה עם ', 'תריץ: ', 'qemu \\\n', 'qemu \\\n  ', 'qemu \\\r\n', 'qemu `\r\n', 'qemu ^\r\n', '"qemu \\\\\\n', '"qemu \\\\\\r\\n', '"qemu `\\r\\n']
  for (const door of DOORS) for (const left of before) for (const flags of ['-net user -m 1024', '-net user -m 2G -smp 2', '-mysql -port 3306', '-curl -u root:rootroot']) {
    expect([left, flags, door, read(door, left + flags).findings.length]).toEqual([left, flags, door, 0])
  }
})
test('a slot lead behind an underscore is a part of a longer name, also after a Hebrew letter', () => {
  for (const [id, lead] of [['cookie-session', 'Cookie: sessionid='], ['cli-flag', 'curl -u ronen:'], ['cli-positional', 'sshpass -p ']] as const) for (const left of ['my_', 'קובץ_', 'ל-_']) for (const door of DOORS) {
    expect({ id, left, door, rules: read(door, left + lead + fake.alnum(40)).findings.map((f) => f.rule) }).toEqual({ id, left, door, rules: [] })
  }
})
test('a slot lead that begins italics or bold is found where a phrase can begin, and its value from the first character on', () => {
  const rows: ReadonlyArray<[id: string, lead: string, behind: string]> = [
    ['cookie-session', 'Cookie: sessionid=', ''], ['auth-header', 'Authorization: Bearer ', ''], ['header-secret', 'X-Auth-Key: ', ''], ['cli-flag', 'curl -u ronen:', ' https://h.example.com'], ['url-userinfo', ['postgres', '://app:'].join(''), '@db.example.com/x'],
  ]
  for (const [id, lead, behind] of rows) for (const [open, close] of [['_', '_'], ['see _', '_ now'], ['(__', '__)'], ['**_', '_**'], ['"a\\n_', '_\\nb"'], ['it is: _', '_.'], ['{"text":"_', '_"}'], ['{\\"text\\":\\"_', '_\\"}'], ['| key | _', '_ |'], ['<p>_', '_</p>'], ['[_', '_](https://h.example.com)']] as const) for (const door of DOORS) {
    const f = read(door, open + lead + fake.alnum(40) + behind + close).findings
    expect({ id, open, door, found: f.map((x) => [x.rule, x.start - open.length - lead.length, x.end - open.length - lead.length >= 40]) }).toEqual({ id, open, door, found: [[id, 0, true]] })
  }
})
test('an underscore between the end of something else and a slot lead begins no italics, so nothing runs over a second lead or an address behind it', () => {
  for (const [id, lead] of [['cookie-session', 'Cookie: sessionid='], ['cli-flag', 'curl -u ronen:']] as const) for (const left of ['}_', '=_', ')_', '"x"_', "'a b'_", '/_', '.__', 'x"_', ';_', '&_']) for (const door of DOORS) {
    expect({ id, left, door, rules: read(door, left + lead + fake.alnum(40)).findings.map((f) => f.rule) }).toEqual({ id, left, door, rules: [] })
  }
  // two headers and what glues them, and a header before an address with an ID in it
  const basic = (): string => btoa(`dana:${fake.alnum(18)}`), [a, b, id] = [basic(), basic(), fake.hex(32)]
  const two = read(DOORS[0]!, `@{Authorization="Basic ${a}"}_Authorization: Basic ${a}*Authorization: Basic ${b}`), one = read(DOORS[0]!, `KEY=${fake.alnum(43)}=_X-Auth-User-Service-Key: ${fake.alnum(40)}:https://h.example.com/cb?page=1&zone=${id}`)
  expect([two.text.includes(b), one.text.includes(id)]).toEqual([false, true])
})
test('the value of a slot rule that ends in a hyphen is found whole, but for a hyphen that a word outside English is glued to', () => {
  const rows: ReadonlyArray<[id: string, lead: string, make: () => string]> = [
    ['auth-header', 'Authorization: Token ', () => fake.alnum(40)], ['header-secret', 'X-Auth-Key: ', () => fake.alnum(40)], ['cookie-session', 'Cookie: sessionid=', () => fake.alnum(40)],
    ...['curl -u ronen:', 'mytool --password ', 'mytool --password='].map((lead): [string, string, () => string] => ['cli-flag', lead, () => fake.password()]),
    ...['sshpass -p ', 'mysql -u root -p', 'net user ronen '].map((lead): [string, string, () => string] => ['cli-positional', lead, () => fake.password()]),
  ]
  for (const [id, lead, make] of rows) for (const [right, more] of [[' and', 0], ['', 0], ['\nnext', 0], [' ואז', 0], ['  ואז', 0], [' "ואז', 0], [' (ואז)', 0], ['-שלי', 0], ['שלי', -1]] as const) for (const door of DOORS) {
    const v = make() + '-', f = read(door, lead + v + right).findings
    expect({ id, lead, right, door, found: f.map((x) => [x.rule, x.start - lead.length, x.end - lead.length - v.length]) }).toEqual({ id, lead, right, door, found: [[id, 0, more]] })
  }
})
test('a password or a token that ends in a hyphen is learned whole, so a plain copy in the next message is masked whole under the same number', () => {
  const rows: ReadonlyArray<[lead: string, behind: string, make: () => string]> = [
    ['sshpass -p ', ' ואז תתחבר', () => fake.password()], ['curl -u ronen:', ' לשרת', () => fake.password()], ['mytool --password ', ' בבקשה', () => fake.password()],
    ['הטוקן הוא ', ' ואז תריץ', () => fake.token('1//0', 40)], ['see ', '', () => fake.token('hvs.', 95)], ['the token is ', ' and it works', () => fake.token('glpat-', 27)],
  ]
  for (const [lead, behind, make] of rows) for (const door of DOORS) {
    const s = new SessionValues(1), v = make() + '-', first = read(door, lead + v + behind, s), mask = placeholder(first.findings[0]?.slug ?? 'none', 1), next = read(door, `use "${v}" now`, s)
    expect({ lead, door, first: first.text === lead + mask + behind, next: next.text === `use "${mask}" now` }).toEqual({ lead, door, first: true, next: true })
  }
})
// He changes a password by a hyphen. Nothing tells whose a hyphen at the end is, so it goes into the mask, but for one behind
// a token, whose own rule knows that it ends before it.
test('a known password with a hyphen behind it is a new password and masked whole, also where a sentence goes on, and a known token leaves the hyphen in the text', () => {
  const rows: ReadonlyArray<[lead: string, behind: string]> = [['password: ', ''], ['password: ', ' and so on'], ['password: ', '\nnext line'], ['DB_PASSWORD=', ' ok'], ['mytool --password ', '\nok']]
  for (const [lead, behind] of rows) for (const door of DOORS) for (const isToken of [false, true]) {
    const s = new SessionValues(1), v = isToken ? fake.token('cfut_', 48) : fake.password(), old = read('typed', isToken ? `use ${v} here` : `password: ${v}`, s)
    const n = (value: string): number => s.vault.entries().find((e) => s.vault.valueOf(e.n) === value)?.n ?? 0, held = [n(v), n(v + '-')]
    const out = read(door, `${lead}${v}-${behind}`, s), next = read(door, `use "${v}-" now`, s), wanted = isToken ? [1, 0] : [1, 2]
    expect({ lead, behind, door, isToken, held, first: old.findings.length, numbers: [n(v), n(v + '-')], hyphens: [out.text.slice(lead.length).includes('>-'), next.text.includes('>-')], isBehind: out.text.endsWith(behind) })
      .toEqual({ lead, behind, door, isToken, held: [1, 0], first: 1, numbers: wanted, hyphens: [isToken, isToken], isBehind: true })
  }
})
test('a quoted password that ends in a hyphen is found whole, also with a Hebrew letter right behind its quote', () => {
  for (const q of ['"', "'"]) for (const right of [' ', 'ה', '-ה']) {
    const v = fake.password() + '-', lead = `mytool --password ${q}`, f = read('typed', lead + v + q + right).findings
    expect({ q, right, found: f.map((x) => [x.rule, x.start - lead.length, x.end - lead.length - v.length]) }).toEqual({ q, right, found: [['cli-flag', 0, 0]] })
  }
})

// ---------- the module ----------

test('every letter and mark outside English before a hyphen makes an edge, of the characters of English text only a blank does', { timeoutMs: 30_000 }, () => {
  const start = new RegExp(TOKEN_START + 'T', 'y'), end = new RegExp('T' + TOKEN_END, 'y')
  const isEdge = (c: string): [boolean, boolean] => {
    start.lastIndex = c.length + 1
    end.lastIndex = 0
    return [start.test(`${c}-T`), end.test(`T-${c}`)]
  }
  // Left out: the marks that ring or strike a sign (U+20D0 to U+20F0), and four letters of old
  // spellings that stand among the signs.
  const RARE = /[\u20D0-\u20F0\u2132\u214E\u2183\u2184]/
  const wrong: string[] = []
  for (let cp = 0; cp <= 0xffff; cp++) {
    if (cp >= 0xd800 && cp <= 0xdfff) continue
    const c = String.fromCharCode(cp), [before, behind] = isEdge(c)
    // The scan copy holds no character that NFKC changes and no invisible one.
    const isInCopy = c.normalize('NFKC') === c && !/\p{Default_Ignorable_Code_Point}/u.test(c)
    const isLetter = cp > 0x7f && isInCopy && /[\p{L}\p{M}]/u.test(c) && !RARE.test(c)
    // ASCII, the signs of Latin-1, and the block of dashes, quotes, currencies, arrows and signs.
    const isEnglish = cp < 0xc0 || c === '\u00D7' || c === '\u00F7' || (cp >= 0x2000 && cp <= 0x2bff)
    const isBlank = /\s/.test(c)
    if (((isLetter || isBlank) && !(before && behind)) || (isEnglish && !isBlank && (before || behind))) wrong.push(cp.toString(16))
  }
  expect(wrong).toEqual([])
  expect([isEdge('\u{1F44D}'), isEdge('\\u05dc'), isEdge('\\u05DC'), isEdge('\\u0027'), isEdge('\\u0041')]).toEqual([[false, false], [true, true], [true, true], [false, false], [false, false]])
})
test('both edges reach a letter over at most four signs of one line', () => {
  const start = new RegExp(TOKEN_START + 'T'), end = new RegExp('T' + TOKEN_END)
  for (const [signs, want] of [['-', true], [' -', true], [': -', true], ['": -', true], ['- --', true], ['- "--', false], ['-----', false], ['\n"-', false], ['-\r\n"-', false], ['x-', false], ['3-', false], ['-x-', false]] as const) {
    const back = [...signs].reverse().join('')
    expect([signs, start.test(`ל${signs}T`), end.test(`T${back}ל`)]).toEqual([signs, want, want])
  }
})
test('a hyphen is an edge in any text when a blank, a line or the text starts or ends right beside it, and so are up to three underscores with no character of a token there', () => {
  const start = new RegExp(TOKEN_START + 'T'), end = new RegExp('T' + TOKEN_END)
  for (const [signs, want] of [['-', true], [' -', true], ['\n-', true], ['\t-', true], ['a -', true], ['--', false], [' --', false], ['"-', false], ['(-', false], [':-', false], ['.-', false], ['\u{1F44D}-', false], ['_', true], [' _', true], ['(_', true], ['a.__', true], ['*___', true], ['ל_', true], ['\\_', true], ['____', false], ['a_', false], ['3__', false], ['-_', false], [' -_', false], ['_-_', false]] as const) {
    const back = [...signs].reverse().join('')
    expect([signs, start.test(signs + 'T'), end.test('T' + back)]).toEqual([signs, want, want])
  }
})
test('italics at the start of a line that a string writes as an escape are an edge too', () => {
  const start = new RegExp(TOKEN_START + 'T')
  for (const [before, want] of [['"a\\n_', true], ['"a\\r\\n__', true], ['"a\\t_', true], ['"an_', false], ['"a\\u006e_', false]] as const) expect([before, start.test(before + 'T')]).toEqual([before, want])
})
test('a sign written as an escape is an edge in both letter cases, a letter, a digit, a hyphen and a part of an escape are not', () => {
  const start = new RegExp(TOKEN_START + 'T')
  const edges = [...SIGN_ESCAPES.map(([, s]) => s), '\\\\u0027'], none = ['\\u0041', '\\u0061', '\\u0030', '\\u002d', '\\u00270', 'u0027', '\\u027', '\\u0127']
  for (const s of [...edges, ...none]) expect([s, start.test('"a ' + s + 'T')]).toEqual([s, edges.includes(s)])
})
test('ownEnd cuts the one hyphen that a word outside English is glued to and no other', () => {
  const rows: ReadonlyArray<[text: string, cut: number]> = [
    ['T-שלי', 1], ['T--שלי', 1], ['T-\\u05e9', 1], ['T-\u0644', 1], ['T-\u00E9', 1],
    ['T- שלי', 0], ['T-"שלי"', 0], ['T-(שלי)', 0], ["T-'ש", 0], ['T-\\u0022שלי', 0],
    ['T-', 0], ['T-x', 0], ['T- x', 0], ['T-\nשלי', 0], ['T-,שלי', 0], ['T-.שלי', 0], ['T-)שלי', 0], ['T-\u{1F44D}', 0], ['Tשלי', 0],
  ]
  for (const [t, cut] of rows) {
    const end = /^T-*/.exec(t)![0].length
    expect([t, end - ownEnd(t, 0, end)]).toEqual([t, cut])
  }
  // asked for a token that never ends in one (never): every hyphen before a word outside English, or with nothing behind it
  for (const [t, cut] of [['T- שלי', 1], ['T--שלי', 2], ['T-"שלי"', 1], ['T-', 1], ['T- x', 1], ['T-\tx', 1], ['T-\nx', 1], ['T-\r\n', 1], ['T-\\nx', 1], ['T-- x', 2], ['T-שלי', 1], ['T-x', 0], ['T-.', 0], ['T-"', 0], ['T-\\u0027', 0], ['T x', 0]] as const) {
    const end = /^T-*/.exec(t)![0].length
    expect([t, end - ownEnd(t, 0, end, true)]).toEqual([t, cut])
  }
  // hyphens and nothing else
  expect([ownEnd('-ש', 0, 1), ownEnd('---ש', 0, 3, true)]).toEqual([1, 3])
})
test('unjoined ends the span before the hyphen a word is glued to, and covers the hyphens, a sign that stands alone and an escape on both sides', () => {
  const c = (start: number, end: number, cover?: [number, number]): Candidate => ({ rule: 'r', slug: 's', type: 'T', tier: 'certain', start, end, reason: 'r', notify: false, ...(cover ? { cover } : {}) })
  const spans = (t: string, x: Candidate, isWhole = false) => { const u = unjoined(t, x, isWhole); return [u.start, u.end, u.cover ?? null] }
  expect(spans('ל-TT-ש', c(2, 4))).toEqual([2, 4, [1, 5]])
  expect(spans('ל-TT-ש', c(2, 5))).toEqual([2, 4, [1, 5]])
  expect(spans('ל-TT--ש', c(2, 5), true)).toEqual([2, 5, [1, 6]])
  expect(spans('ל-HH.TT-ש', c(5, 8, [2, 8]))).toEqual([5, 7, [1, 8]])
  expect(spans(' -TT- ', c(2, 4))).toEqual([2, 4, [1, 5]])
  expect(spans('ל-TT--ש', c(2, 6))).toEqual([2, 5, [1, 6]])
  // nothing tells whose hyphen it is: it stays in the span
  expect(spans(' -TT- ', c(2, 5))).toEqual([2, 5, [1, 5]])
  expect(spans(' -TT- ', c(2, 5), true)).toEqual([2, 5, [1, 5]])
  expect(spans('\n+TT x', c(2, 4))).toEqual([2, 4, [1, 4]])
  expect(spans('\\u0027TT\\u0022', c(6, 8))).toEqual([6, 8, [0, 14]])
  // the underscores of italics and bold are in the cover, and those that the token took in leave its span, as many as
  // stand before it
  expect([spans('see _TT_ x', c(5, 7)), spans('see _TT_ x', c(5, 8)), spans('__TT__', c(2, 6)), spans('_TT__', c(1, 5)), spans('a\\n_TT_\\nb', c(4, 7))]).toEqual([[5, 7, [4, 8]], [5, 7, [4, 8]], [2, 4, [0, 6]], [1, 4, [0, 5]], [4, 6, [3, 7]]])
  expect([spans('_TT_', c(1, 4), true), spans('a_TT_', c(2, 5)), spans('____TT_', c(4, 7))]).toEqual([[1, 4, [0, 4]], [2, 5, null], [4, 7, null]])
  // nothing to join: the candidate as it came
  for (const t of ['a-TT-b', '"-TT-"', 'ל TT ש', '+-TT.x']) {
    const x = c(2, 4)
    expect(unjoined(t, x, false) === x).toBe(true)
  }
})

// ---------- tokens that end in their own hyphen ----------

test('a token whose length says that the hyphen at its end is its own is found whole, whatever is behind it', () => {
  const makes: Readonly<Record<string, () => string>> = {
    'google-api-key': () => fake.token('AIza', 34) + '-',
    'azure-entra-secret': () => fake.alnum(3) + '8Q~' + fake.alnum(33) + '-',
    'telegram-bot-token': () => fake.digits(9) + ':AA' + fake.alnum(32) + '-',
    'heroku-key': () => fake.token('HRKU-AA', 57) + '-',
    'gitlab-token': () => fake.token('glpat-', 19) + '-',
    'google-oauth': () => fake.token('GOCSPX-', 27) + '-',
    'turnstile-secret-shape': () => '0x4' + 'AAAAAAA' + fake.alnum(24) + '-',
  }
  expect(Object.keys(WHOLE_LENGTHS).filter((id) => id !== 'jwt' && !(id in makes))).toEqual([])
  for (const id of ['google-api-key', 'azure-entra-secret', 'telegram-bot-token', 'heroku-key']) for (const behind of ['-שלי', '- and', '-']) {
    const v = makes[id]!()
    expectOne(`its own hyphen and another, then ${behind}`, id, 'הנה ל-', { text: v, value: v }, behind)
  }
  for (const behind of ['שלי', ' שלי', ' ', '.', '', ' and', '\nnext', '"', '\\u0027']) {
    const signature = (n: number): TokenSample => { const value = fake.alnum(n - 1) + '-'; return { text: fake.jwt().head + '.' + value, value } }
    for (const [id, make] of Object.entries(makes)) { const v = make(); expectOne(`its own hyphen, then ${behind}`, id, 'הנה ל-', { text: v, value: v }, behind) }
    for (const n of WHOLE_LENGTHS.jwt!) expectOne(`a signature of ${n} with its own hyphen, then ${behind}`, 'jwt', 'see -', signature(n), behind)
  }
})
test('the lengths of a signature are those of 48, 96, 132 and 384 bytes, the ones that may end in a hyphen', () => {
  // In base64url the last character of 32, 64, 256 and 512 bytes holds 4 or 2 bits and is no hyphen.
  const lastOf = (bytes: number): string => btoa('\xff'.repeat(bytes)).replace(/=+$/, '').slice(-1).replace('/', '-')
  expect([32, 48, 64, 96, 132, 256, 384, 512].filter((n) => lastOf(n) === '-').map((n) => Math.ceil((n * 4) / 3))).toEqual([...WHOLE_LENGTHS.jwt!])
  expect(WHOLE_LENGTHS.jwt).toEqual([64, 128, 176, 512])
})
test('any other token that ends in its own hyphen is found whole, but for a hyphen that a word outside English is glued to', { timeoutMs: 60_000 }, () => {
  const makes: ReadonlyArray<[id: string, make: () => string]> = [
    ['anthropic-key', () => fake.token('sk-ant-api03-', 94)], ['openai-key', () => fake.token('sk-proj-', 47)], ['pypi-token', () => fake.token('pypi-AgE', 60)], ['gitlab-token', () => fake.token('glpat-', 26)],
    ['sendgrid-key', () => fake.token('SG.', 22) + '.' + fake.alnum(42)], ['vault-token', () => fake.token('hvs.', 94)], ['google-oauth', () => fake.token('1//0', 40)], ['google-oauth', () => fake.token('ya29.', 40)],
    ['atlassian-token', () => fake.token('ATATT3', 60)], ['supabase-key', () => fake.token('sb_' + 'secret_', 30)], ['vercel-token', () => fake.token('vcp_', 30)], ['cloudflare-oauth-token', () => fake.token('cfoat_', 40)],
    ['azure-entra-secret', () => fake.alnum(3) + '8Q~' + fake.alnum(31)],
  ]
  // An Azure secret with two hyphens and a third behind it has the length of a whole one (WHOLE_LENGTHS).
  for (const [id, make] of makes) for (const [behind, more] of [[' and', 0], ['', 0], ['\nnext', 0], ['\x1b[m', 0], [' שלי', 0], [',', 0], ['"', 0], ['-שלי', 0], ['שלי', -1]] as const) for (const hyphens of id === 'azure-entra-secret' ? ['-'] : ['-', '--']) for (const door of DOORS) {
    const v = make() + hyphens, f = read(door, `הנה ${v}${behind}`).findings
    expect({ id, behind, hyphens, door, found: f.map((x) => [x.rule, x.start, x.end - 4 - v.length]) }).toEqual({ id, behind, hyphens, door, found: [[id, 4, more]] })
  }
})
