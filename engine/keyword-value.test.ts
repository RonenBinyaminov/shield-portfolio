import { expect, test } from 'claude-code/testing'
import { MEGABYTES } from './gen/megabytes'
import { MAX_QUOTED, quotedLimit, readValueAt, RUN_MAX, type ReadOptions, type ValueRead } from './keyword-value'
import { secretNameKind } from './names'
import { placeholder } from './placeholder'
import { fake } from './samples'

// The grammar of keyword-value.ts, one table per production, both directions. Each row gives a
// text, the position p, and what the read must give there: its kind, and for a value its start,
// end and next, and the value it must equal. A failure shows the label, kinds, positions,
// lengths and booleans, never a value.
const isSecretName = (n: string): boolean => secretNameKind(n) !== null
const OPTS: ReadOptions = { url: false, outerAt: 0, isSecretName }
const URL_OPTS: ReadOptions = { url: true, outerAt: 0, isSecretName }
const NO_OUTER: ReadOptions = { url: false, outerAt: -1, isSecretName }
const AMP_OPTS: ReadOptions = { url: false, outerAt: 0, isSecretName, amp: true }
const BS = '\\'

type Want =
  | { kind: 'structure' | 'inner-name' | 'none'; next: number }
  | { kind: 'quoted' | 'run'; start: number; end: number; next: number; value: string }
type Row = [label: string, make: () => { text: string; p: number; o?: ReadOptions; want: Want }]

// What a read shows in an assertion: positions and booleans, the value only as "equal to want".
function shown(r: ValueRead, want: Want): unknown {
  if (r.kind === 'quoted' || r.kind === 'run') {
    const equal = want.kind === r.kind && r.text === want.value
    return { kind: r.kind, start: r.start, end: r.end, next: r.next, length: r.text.length, equal }
  }
  return { kind: r.kind, next: r.next }
}
function wanted(want: Want): unknown {
  if (want.kind === 'quoted' || want.kind === 'run') return { kind: want.kind, start: want.start, end: want.end, next: want.next, length: want.value.length, equal: true }
  return { kind: want.kind, next: want.next }
}
function runTable(rows: Row[]): void {
  for (const [label, make] of rows) {
    for (let i = 0; i < 10; i++) {
      const { text, p, o, want } = make()
      expect([label, shown(readValueAt(text, p, o ?? OPTS), want)]).toEqual([label, wanted(want)])
    }
  }
}
// A value at p, read whole: lead + value + tail, the value from lead.length.
function valueRow(kind: 'quoted' | 'run', lead: string, open: string, v: string, close: string, tail: string, o?: ReadOptions) {
  const text = lead + open + v + close + tail, p = lead.length, start = p + open.length
  return { text, p, o, want: { kind, start, end: start + v.length, next: start + v.length + close.length, value: v } as Want }
}
const a20 = (): string => fake.alnum(20)
const pw = (): string => fake.password()

// ---------- structure ----------

const STRUCTURE_ROWS: Row[] = [
  ['JSON two deep, at the first {', () => { const lead = 'secret: '; return { text: `${lead}{"db":{"password":"${pw()}"}}`, p: lead.length, want: { kind: 'structure', next: lead.length } } }],
  ['a PowerShell hashtable', () => ({ text: `@{Password="${pw()}"}`, p: 0, want: { kind: 'structure', next: 0 } })],
  ['a list of objects', () => ({ text: `[{"token": "${a20()}"}]`, p: 0, want: { kind: 'structure', next: 0 } })],
  ['escaped quotes inside a JSON string', () => ({ text: `{${BS}"db${BS}":1}`, p: 0, want: { kind: 'structure', next: 0 } })],
  ['a neutral name and =>', () => ({ text: `(region => 1)`, p: 0, want: { kind: 'structure', next: 0 } })],
  ['a neutral name and :=', () => ({ text: `{a:=1}`, p: 0, want: { kind: 'structure', next: 0 } })],
]
const NOT_STRUCTURE_ROWS: Row[] = [
  ['an opener and a name with no operator', () => valueRow('run', '', '', '{abc}', '', ' x')],
  ['an opener, a name and ::', () => valueRow('run', '', '', '{a::b}', '', '')],
  ['an opener, a name and ==', () => valueRow('run', '', '', '{a==b}', '', ' x')],
  ['an opener with no outer name is never a structure', () => ({ ...valueRow('run', '', '', '{a:1}', '', ' x'), o: NO_OUTER })],
]
test('structure: openers, a name and an operator are not the outer value, the search goes on from p', () => {
  runTable(STRUCTURE_ROWS)
  runTable(NOT_STRUCTURE_ROWS)
})

// ---------- inner-name ----------

const INNER_ROWS: Row[] = [
  ['API_KEY then api_key', () => { const lead = 'API_KEY: '; return { text: `${lead}api_key: ${a20()}`, p: lead.length, o: { ...OPTS, outerAt: 0 }, want: { kind: 'inner-name', next: lead.length } } }],
  ['token then password', () => { const lead = 'token = '; return { text: `${lead}password: ${pw()}`, p: lead.length, want: { kind: 'inner-name', next: lead.length } } }],
  ['a quoted secret name', () => { const lead = 'token = '; return { text: `${lead}"password": ${pw()}`, p: lead.length, want: { kind: 'inner-name', next: lead.length } } }],
  ['an escaped quoted secret name', () => { const lead = 'token = '; return { text: `${lead}${BS}"password${BS}":${BS}"${pw()}${BS}"`, p: lead.length, want: { kind: 'inner-name', next: lead.length } } }],
  ['a bare secret name and a value glued to =', () => ({ text: `key=${a20()}`, p: 0, want: { kind: 'inner-name', next: 0 } })],
]
// A value that ends in = and has text after it stays the outer value: letters only, so the
// value is no identifier shape when it holds Pw3, or no secret name.
const padded = (): string => fake.alnum(10).replace(/[0-9]/g, 'q') + 'Pw3' + fake.alnum(10).replace(/[0-9]/g, 'q') + '='
const NOT_INNER_ROWS: Row[] = [
  ['API_SECRET=X= && npm start', () => { const v = padded(); return valueRow('run', 'API_SECRET=', '', v, '', ' && npm start') }],
  ['API_SECRET=<alnum 31>= && npm start', () => { const v = fake.alnum(31) + '='; return valueRow('run', 'API_SECRET=', '', v, '', ' && npm start') }],
  ['a secret name, =, then & starts no value', () => valueRow('run', 'token=', '', 'password=&x', '', '')],
  ['a secret name, =, then the line end', () => valueRow('run', 'token=', '', 'password=', '', '\nx')],
  ['a secret name, =, then the text end', () => valueRow('run', 'token=', '', 'password=', '', '')],
  ['a quote that closes the quote before the outer name', () => {
    const text = '"API_SECRET=password="', p = '"API_SECRET='.length
    return { text, p, o: { ...OPTS, outerAt: 1 }, want: { kind: 'run', start: p, end: p + 'password='.length, next: p + 'password='.length, value: 'password=' } }
  }],
  ['a neutral inner name is the value', () => valueRow('run', 'token: ', '', 'region=eu', '', '')],
  ['a name with a digit inside a word', () => valueRow('run', 'token: ', '', 'pass2word=x', '', '')],
  ['a quoted random value glued to = stays quoted', () => { const v = padded().slice(0, -1); return valueRow('quoted', 'token = ', '"', v, '"', '=x') }],
  ['an inner name with no outer name is the value', () => ({ ...valueRow('run', '', '', 'password=abcdef1', '', ''), o: NO_OUTER })],
]
test('inner-name: a secret name in the shape of an identifier, with a value after its operator', () => {
  runTable(INNER_ROWS)
  runTable(NOT_INNER_ROWS)
})

// ---------- quoted and unclosed ----------

const QUOTED_ROWS: Row[] = [
  ['double quotes', () => valueRow('quoted', 'pw = ', '"', pw(), '"', ', next')],
  ['single quotes', () => valueRow('quoted', 'pw = ', "'", pw(), "'", '')],
  ['backticks', () => valueRow('quoted', 'pw = ', '`', a20(), '`', ' x')],
  ['escaped double quotes', () => valueRow('quoted', '{', BS + '"', a20(), BS + '"', '}')],
  ['curly quotes', () => valueRow('quoted', '', '\u201C', a20(), '\u201D', '')],
  ['an escaped quote inside the body is skipped', () => { const v = fake.alnum(6) + BS + '"' + fake.alnum(6); return valueRow('quoted', '', '"', v, '"', '') }],
  ['blanks inside are trimmed', () => { const v = a20(); const r = valueRow('quoted', '', '"  ', v, '  "', ''); return r }],
  ['a body of exactly MAX_QUOTED', () => valueRow('quoted', '', '"', fake.alnum(MAX_QUOTED), '"', '')],
]
const UNCLOSED_ROWS: Row[] = [
  ['no closer within MAX_QUOTED gives a run from after the quote', () => valueRow('run', '', '"', fake.alnum(MAX_QUOTED + 1), '', '" tail')],
  ['a closer after a line break gives a run', () => valueRow('run', '', '"', a20(), '', '\n"')],
  ['an unclosed quote then more than RUN_MAX gives none', () => ({ text: '"' + 'a'.repeat(RUN_MAX + 1), p: 0, want: { kind: 'none', next: RUN_MAX + 2 } })],
  ['quotedLimit: an unclosed quote is never read past p + MAX_QUOTED + 4', () => {
    const text = 'a'.repeat(10) + '"' + 'b'.repeat(5000), p = 10, end = quotedLimit(text, p)
    return { text, p, o: { ...NO_OUTER, limit: end }, want: { kind: 'run', start: p + 1, end, next: end, value: text.slice(p + 1, end) } }
  }],
]
test('quoted: a body on one line of at most MAX_QUOTED, and unclosed: a run after the quote', () => {
  runTable(QUOTED_ROWS)
  runTable(UNCLOSED_ROWS)
})

// ---------- run ----------

const RUN_ROWS: Row[] = [
  ['ends at a blank', () => valueRow('run', 'pw=', '', pw(), '', ' rest')],
  ['ends at a non-ASCII character', () => valueRow('run', 'pw=', '', a20(), '', '\u05e9\u05dc\u05d5\u05dd')],
  ['ends at the escape \\n', () => valueRow('run', 'pw=', '', a20(), '', BS + 'nnext')],
  ['ends at the escape \\"', () => valueRow('run', 'pw=', '', a20(), '', BS + '"')],
  ['a , before a blank ends it', () => valueRow('run', 'pw=', '', a20(), '', ', x')],
  ['a ; before name= ends it', () => valueRow('run', 'pw=', '', a20(), '', ';region=eu')],
  ['a , before a plain character stays', () => { const v = fake.alnum(6) + ',' + fake.alnum(6); return valueRow('run', 'pw=', '', v, '', ' x') }],
  ['a quote before a blank ends it', () => valueRow('run', 'pw=', '', a20(), '', '" x')],
  ['a quote inside stays', () => { const v = fake.alnum(6) + '"' + fake.alnum(6); return valueRow('run', 'pw=', '', v, '', '') }],
  ['in a URL, & ends it', () => valueRow('run', '?token=', '', a20(), '', '&b=1', URL_OPTS)],
  ['in a URL, # before name= ends it', () => valueRow('run', '?token=', '', a20(), '', '#state=1', URL_OPTS)],
  ['in a URL, # inside stays', () => { const v = fake.alnum(6) + '#' + fake.alnum(6); return valueRow('run', '?token=', '', v, '', '', URL_OPTS) }],
  ['in a form body, & before name= ends it', () => valueRow('run', 'pw=', '', a20(), '', '&grant_type=client_credentials', AMP_OPTS)],
  ['in a form body, & before name: stays', () => { const v = a20() + '&b:1'; return valueRow('run', 'pw=', '', v, '', '', AMP_OPTS) }],
  ['in a form body, & with no name= after it stays', () => { const v = fake.alnum(6) + '&' + fake.alnum(6); return valueRow('run', 'pw=', '', v, '', '', AMP_OPTS) }],
  ['outside a form body, & before name= stays', () => { const v = a20() + '&grant_type=client_credentials'; return valueRow('run', 'pw=', '', v, '', '') }],
  ['& at the end stays', () => { const v = fake.alnum(6) + '&'; return valueRow('run', 'pw=', '', v, '', '') }],
  ['outside a URL, & with no name after it stays', () => { const v = fake.alnum(6) + '&' + fake.alnum(6); return valueRow('run', 'pw=', '', v, '', '') }],
  ['exactly RUN_MAX characters is a run', () => valueRow('run', 'pw=', '', 'a'.repeat(RUN_MAX), '', ' x')],
  ['RUN_MAX + 1 characters gives none', () => ({ text: 'pw=' + 'a'.repeat(RUN_MAX + 1), p: 3, want: { kind: 'none', next: 3 + RUN_MAX + 1 } })],
  ['a megabyte with no white space gives none', () => ({ text: 'pw=' + 'a1'.repeat(500_000), p: 3, want: { kind: 'none', next: 3 + RUN_MAX + 1 } })],
  ['nothing at p gives none', () => ({ text: 'pw=', p: 3, want: { kind: 'none', next: 3 } })],
  ['a blank at p is an empty run', () => ({ text: 'pw= x', p: 3, want: { kind: 'run', start: 3, end: 3, next: 3, value: '' } })],
]
test('run: printable ASCII up to its end, at most RUN_MAX, a longer one gives none', () => {
  runTable(RUN_ROWS)
})

// ---------- then ----------

const THEN_ROWS: Row[] = [
  ['a trailing full stop', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: ' + v + '.', want: { kind: 'run', start: 4, end: 24, next: 25, value: v } } }],
  ['a trailing colon and backslash', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: ' + v + ':' + BS + '.', want: { kind: 'run', start: 4, end: 24, next: 27, value: v } } }],
  ['a closer whose opener the run lacks', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: ' + v + ')]', want: { kind: 'run', start: 4, end: 24, next: 26, value: v } } }],
  ['a closer whose opener the run holds stays', () => { const v = fake.alnum(6) + '(' + fake.alnum(6) + ')'; return valueRow('run', 'pw: ', '', v, '', '') }],
  ['round brackets around an unquoted value', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: (' + v + ')', want: { kind: 'run', start: 5, end: 25, next: 26, value: v } } }],
  ['markup ** pairs', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: **' + v + '**', want: { kind: 'run', start: 6, end: 26, next: 28, value: v } } }],
  ['markup <code></code>', () => { const v = a20(); return { ...valueRow('run', 'pw: ', '', v, '', ''), text: 'pw: <code>' + v + '</code>', want: { kind: 'run', start: 10, end: 30, next: 37, value: v } } }],
  ['round brackets inside quotes stay', () => { const v = '(' + a20() + ')'; return valueRow('quoted', 'pw: ', '"', v, '"', '') }],
]
test('then: the trim of trailing punctuation and lone closers, markup pairs and round brackets', () => {
  runTable(THEN_ROWS)
})

// ---------- op ----------

test('op: => := : = make a structure, :: and == do not', () => {
  const with_ = ['=>', ':=', ':', '=']
  for (const op of with_) expect([op, readValueAt(`{a${op}1}`, 0, OPTS).kind]).toEqual([op, 'structure'])
  for (const op of ['::', '==']) expect([op, readValueAt(`{a${op}1}`, 0, OPTS).kind]).toEqual([op, 'run'])
})

// ---------- id-pair (fix round 1, E1) ----------

const at = (lead: string, rest: string) => ({ text: lead + rest, p: lead.length, want: { kind: 'inner-name', next: lead.length } as Want })
const ID_PAIR_ROWS: Row[] = [
  ['an ID name, quoted 32 hex, then ;', () => at('secret: ', 'tag="' + fake.hex(32) + '"; api_key="' + a20() + '"')],
  ['an ID name, blanks around the operator, a quoted UUID', () => at('secret: ', 'id = \'' + fake.uuid() + '\', x')],
  ['an ID name, bare 32 hex, then ,', () => at('secret: ', 'zone_id=' + fake.hex(32) + ', api_key=' + a20())],
  ['an ID name, bare 64 hex at the end', () => at('password: ', 'hash=' + fake.hex(64))],
]
const NOT_ID_PAIR_ROWS: Row[] = [
  ['a neutral name over 32 hex', () => { const v = 'note="' + fake.hex(32); return valueRow('run', 'secret: ', '', v, '', '"') }],
  ['an ID name over 37 hex', () => { const v = 'id="' + fake.hex(37); return valueRow('run', 'secret: ', '', v, '', '"') }],
  ['an ID name over a value glued to more text', () => { const v = 'tag="' + fake.hex(32) + '"x'; return valueRow('run', 'secret: ', '', v, '', '') }],
  ['the quote closes the quote before the outer name', () => {
    const h = fake.hex(32), text = '"API_SECRET=tag="' + h + '"', p = '"API_SECRET='.length
    return { text, p, o: { ...OPTS, outerAt: 1 }, want: { kind: 'run', start: p, end: p + 5 + h.length, next: p + 5 + h.length, value: 'tag="' + h } }
  }],
  ['with no outer name an ID pair is the value', () => { const v = 'tag=' + fake.hex(32); return { ...valueRow('run', '', '', v, '', ''), o: NO_OUTER } }],
]
test('inner-name, id-pair: an ID shape under an ID name is not the outer value, anything else is', () => {
  runTable(ID_PAIR_ROWS)
  runTable(NOT_ID_PAIR_ROWS)
})

// ---------- every clause (fix round 1, review Important 4) ----------

// A value of letters that the name test takes for a secret name (it holds Pw), then =: the shape
// that reaches the start set of the bare inner name.
function nameLike(): string {
  for (;;) {
    const w = fake.alnum(9).replace(/[0-9]/g, 'q') + 'Pw' + fake.alnum(9).replace(/[0-9]/g, 'q').replace(/^./, (c) => c.toUpperCase())
    if (secretNameKind(w) !== null) return w + '='
  }
}
// The value, then a closer that the trim takes off: the run ends after the closer.
const closedRow = (open: string, close: string): Row[1] => () => {
  const v = nameLike(), lead = open + 'API_SECRET=', start = lead.length
  return { text: lead + v + close, p: start, want: { kind: 'run', start, end: start + v.length, next: start + v.length + 1, value: v } }
}
const START_SET_ROWS: Row[] = [
  ['the start set: | after the blanks', () => valueRow('run', 'API_SECRET=', '', nameLike(), '', ' | tee log')],
  ['the start set: ; after the blanks', () => valueRow('run', 'API_SECRET=', '', nameLike(), '', ' ; npm start')],
  ['the start set: # after the blanks', () => valueRow('run', 'API_SECRET=', '', nameLike(), '', ' # note')],
  ['the start set: , right after the =', () => valueRow('run', 'API_SECRET=', '', nameLike(), '', ', region=eu')],
  ['the start set: )', closedRow('(', ')')],
  ['the start set: ]', closedRow('[', ']')],
  ['the start set: }', closedRow('{', '}')],
  ['the start set: a backtick', () => valueRow('run', '`API_SECRET=', '', nameLike(), '', '` in the file')],
  ['the start set: anything else starts a value, an inner name', () => { const v = nameLike(); return { text: 'API_SECRET=' + v + ' next', p: 11, want: { kind: 'inner-name', next: 11 } } }],
  ['quoted inner: a quoted name that is no secret name stays a quoted value', () => valueRow('quoted', 'token = ', '"', 'abcdefghij', '"', ': next')],
  ['quoted inner: a quoted secret name with nothing after its operator stays a quoted value', () => valueRow('quoted', 'token = ', '"', 'password', '"', ':\nnext')],
]
test('inner-name: every character of the start set, and the quoted inner name in both directions', () => {
  runTable(START_SET_ROWS)
})

// Every opener of the closers table, with a body that holds a blank, so a run (which ends at the
// blank) cannot pass for the quoted value.
const blankBody = (): string => fake.alnum(12) + ' ' + fake.alnum(3)
const OPENER_ROWS: Row[] = ([
  ['double quotes', '"', '"'],
  ['single quotes', "'", "'"],
  ['backticks', '`', '`'],
  ['escaped double quotes', BS + '"', BS + '"'],
  ['escaped single quotes', BS + "'", BS + "'"],
  ['a curly double opening quote, closed by its mirror', '\u201C', '\u201D'],
  ['a curly double opening quote, closed by the same quote', '\u201C', '\u201C'],
  ['a curly double closing quote as the opener', '\u201D', '\u201D'],
  ['a curly single opening quote, closed by its mirror', '\u2018', '\u2019'],
  ['a curly single opening quote, closed by the same quote', '\u2018', '\u2018'],
  ['a curly single closing quote as the opener', '\u2019', '\u2019'],
  ['gershayim', '\u05F4', '\u05F4'],
  ['angle quotes', '\u00AB', '\u00BB'],
  ['reversed angle quotes, closed by their mirror', '\u00BB', '\u00AB'],
  ['reversed angle quotes, closed by the same quote', '\u00BB', '\u00BB'],
] as Array<[string, string, string]>).map(([label, open, close]): Row => [label, () => valueRow('quoted', 'pw = ', open, blankBody(), close, ' x')])
test('quoted: every opener of the closers table and its closers', () => {
  runTable(OPENER_ROWS)
})

const MORE_RUN_ROWS: Row[] = [
  ['ends at the escape \\t', () => valueRow('run', 'pw=', '', a20(), '', BS + 'tnext')],
  ['ends at the escape \\r', () => valueRow('run', 'pw=', '', a20(), '', BS + 'rnext')],
  ['a , before a quote ends it', () => valueRow('run', 'pw=', '', a20(), '', ',"x"')],
  ['a ; before a quote ends it', () => valueRow('run', 'pw=', '', a20(), '', ";'x'")],
  ['a quote before , ends it', () => valueRow('run', 'pw=', '', a20(), '', '",x')],
  ['a quote before ; ends it', () => valueRow('run', 'pw=', '', a20(), '', "';x")],
  ['then: a lone > is trimmed', () => { const v = a20(); return { text: 'pw=' + v + '>', p: 3, want: { kind: 'run', start: 3, end: 23, next: 24, value: v } } }],
]
test('run and then: the escapes \\t and \\r, a separator before a quote, a quote before a separator, a lone >', () => {
  runTable(MORE_RUN_ROWS)
})

test('structure: a name of 80 characters makes a structure, 81 do not', () => {
  for (const q of ['', '"']) {
    const at = `{${q}${'n'.repeat(80)}${q}:1}`, over = `{${q}${'n'.repeat(81)}${q}:1}`
    expect([q, 80, readValueAt('secret: ' + at, 8, OPTS).kind]).toEqual([q, 80, 'structure'])
    expect([q, 81, readValueAt('secret: ' + over, 8, OPTS).kind]).toEqual([q, 81, 'run'])
  }
})

// ---------- wide ----------

// Made-up letters of other scripts, drawn at run time: Hebrew, Cyrillic, Arabic.
const HEBREW: Array<[number, number]> = [[0x05d0, 0x05ea]]
const SCRIPTS: Array<[number, number]> = [...HEBREW, [0x0430, 0x044f], [0x0627, 0x063a]]
function letters(n: number, ranges: Array<[number, number]> = SCRIPTS): string {
  let s = ''
  for (let i = 0; i < n; i++) {
    const [lo, hi] = ranges[Math.floor(Math.random() * ranges.length)]!
    s += String.fromCodePoint(lo + Math.floor(Math.random() * (hi - lo + 1)))
  }
  return s
}
const ascii = (n: number): string => fake.alnum(n).replace(/[0-9]/g, 'q')
// ASCII letters, letters of other scripts, a combining mark (U+05B8), an Arabic-Indic digit
// (U+0663) and a currency sign (U+20AC), ending in ASCII letters.
const mixed = (): string => ascii(6) + letters(4, HEBREW) + '\u05B8' + letters(3) + '\u0663\u20AC' + ascii(4)
const W_OPT: ReadOptions = { url: false, outerAt: -1, isSecretName: () => false }
const WIDE: ReadOptions = { ...W_OPT, wide: true }
// What a read shows in an assertion: its kind and positions, never its text.
function pos(r: ValueRead): unknown {
  if (r.kind === 'quoted' || r.kind === 'run') return { kind: r.kind, start: r.start, end: r.end, next: r.next }
  return { kind: r.kind, next: r.next }
}

test('wide: a run goes on through letters, marks, numbers and symbols of any script', () => {
  for (let i = 0; i < 20; i++) {
    const r = mixed()
    expect(pos(readValueAt(r + ' tail', 0, WIDE))).toEqual({ kind: 'run', start: 0, end: r.length, next: r.length })
  }
})

test('without wide the same text ends at its first character outside ASCII', () => {
  for (let i = 0; i < 20; i++) {
    const r = mixed()
    let first = 0
    while (r.charCodeAt(first) <= 0x7f) first++
    expect(pos(readValueAt(r + ' tail', 0, W_OPT))).toEqual({ kind: 'run', start: 0, end: first, next: first })
  }
})

test('wide: these end a run', () => {
  const ends: Array<[string, string]> = [
    ['a no-break space', '\u00A0'],
    ['an em space', '\u2003'],
    ['a Hebrew maqaf', '\u05BE'],
    ['an Arabic comma', '\u060C'],
    ['an ideographic full stop', '\u3002'],
    ['a right-to-left mark', '\u200F'],
    ['a gershayim', '\u05F4'],
    ['a line break', '\n'],
  ]
  for (const [label, c] of ends) {
    const r = mixed()
    expect([label, pos(readValueAt(r + c + 'tail', 0, WIDE))]).toEqual([label, { kind: 'run', start: 0, end: r.length, next: r.length }])
  }
})

// Version 8, Task 3 (the controller's ruling 1): a run that began in ASCII does not walk into
// another script across punctuation, so these runs start with a letter outside ASCII.
test('wide: a comma before a letter outside ASCII stays in a run that started outside ASCII', () => {
  const t = letters(1) + ',' + letters(1) + '9 x'
  expect(pos(readValueAt(t, 0, WIDE))).toEqual({ kind: 'run', start: 0, end: 4, next: 4 })
  const u = 'ab,' + letters(1) + '9 x'
  for (const [label, o] of [['wide', WIDE], ['not wide', W_OPT]] as Array<[string, ReadOptions]>) {
    expect([label, pos(readValueAt(u, 0, o))]).toEqual([label, { kind: 'run', start: 0, end: 2, next: 2 }])
  }
})

test('wide: a semicolon, a quote and a # in a URL before a letter outside ASCII stay in a run that started outside ASCII', () => {
  for (const [label, sep, o] of [['a semicolon', ';', WIDE], ['a quote', '"', WIDE], ['a # in a URL', '#', { ...WIDE, url: true }]] as Array<[string, string, ReadOptions]>) {
    const t = letters(2) + sep + letters(3) + ' x'
    expect([label, pos(readValueAt(t, 0, o))]).toEqual([label, { kind: 'run', start: 0, end: 6, next: 6 }])
    const u = 'ab' + sep + letters(3) + ' x'
    expect([label, pos(readValueAt(u, 0, o))]).toEqual([label, pos(readValueAt(u, 0, { ...o, wide: false }))])
  }
})

test('wide: ASCII letters and digits, then Hebrew letters only, directly or after a sign, give the run they give without wide', () => {
  for (const sign of ['', '&', '/', '<', '>', ',', ';', '!', '`']) for (let i = 0; i < 20; i++) {
    const t = fake.alnum(6) + sign + letters(5, HEBREW) + ' x'
    expect([sign, i, pos(readValueAt(t, 0, WIDE))]).toEqual([sign, i, pos(readValueAt(t, 0, W_OPT))])
  }
})

test('wide: a digit or a sign in the part of another script keeps a run that began in English whole', () => {
  for (let i = 0; i < 20; i++) {
    const rows: Array<[string, string]> = [
      ['ASCII letters, Hebrew letters, digits', ascii(5) + letters(4, HEBREW) + fake.digits(2)],
      ['ASCII letters and digits, !, Hebrew letters, a digit', fake.alnum(6) + '!' + letters(4, HEBREW) + fake.digits(1)],
    ]
    for (const [label, t] of rows) expect([label, i, pos(readValueAt(t + ' x', 0, WIDE))]).toEqual([label, i, { kind: 'run', start: 0, end: t.length, next: t.length }])
  }
})

// The fix wave of version 8 (ruling 12): a symbol is plain too. A password begun in English with
// an emoji, a check mark, an arrow or a currency sign glued after it gives the run it gives without
// wide, so the session knows the password alone.
test('wide: ASCII letters and digits, then symbols or letters and symbols outside ASCII only, give the run they give without wide', () => {
  const tails: Array<[string, () => string]> = [
    ['an emoji', () => '\u{1F44D}'],
    ['a check mark', () => '\u2714'],
    ['an arrow', () => '\u2192'],
    ['a shekel sign', () => '\u20AA'],
    ['Hebrew letters and a check mark', () => letters(3, HEBREW) + '\u2714'],
  ]
  for (const [label, tail] of tails) for (let i = 0; i < 20; i++) {
    const t = fake.alnum(8) + tail() + ' x'
    expect([label, i, pos(readValueAt(t, 0, WIDE))]).toEqual([label, i, pos(readValueAt(t, 0, W_OPT))])
  }
  // A digit of another script among the symbols keeps the run whole.
  for (let i = 0; i < 20; i++) {
    const t = fake.alnum(8) + '\u2714\u0663'
    expect([i, pos(readValueAt(t + ' x', 0, WIDE))]).toEqual([i, { kind: 'run', start: 0, end: t.length, next: t.length }])
  }
})

test('wide: a run that starts outside ASCII, or with signs only, keeps ASCII signs between its letters', () => {
  for (let i = 0; i < 20; i++) {
    for (const [label, t] of [['Hebrew, !, Hebrew and a digit', letters(3, HEBREW) + '!' + letters(3, HEBREW) + fake.digits(1)], ['#, Hebrew and digits', '#' + letters(4, HEBREW) + fake.digits(2)], ['digits, a comma, Hebrew and a digit', fake.digits(4) + ',' + letters(4, HEBREW) + fake.digits(1)], ["/ and ', Hebrew and digits", "/'" + letters(4, HEBREW) + fake.digits(2)]] as Array<[string, string]>) {
      expect([label, i, pos(readValueAt(t + ' x', 0, WIDE))]).toEqual([label, i, { kind: 'run', start: 0, end: t.length, next: t.length }])
    }
  }
})

test('wide: a letter above the basic plane is one step', () => {
  const t = ascii(5) + '\u{10400}' + ascii(5)
  expect(pos(readValueAt(t, 0, WIDE))).toEqual({ kind: 'run', start: 0, end: t.length, next: t.length })
})

test('wide: a lone surrogate ends a run, a pair cut by the limit is not entered, marks and a bidi mark', () => {
  const a = ascii(5)
  expect(['high', pos(readValueAt(a + '\uD800' + ascii(3), 0, WIDE))]).toEqual(['high', { kind: 'run', start: 0, end: 5, next: 5 }])
  expect(['low', pos(readValueAt(a + '\uDC00' + ascii(3), 0, WIDE))]).toEqual(['low', { kind: 'run', start: 0, end: 5, next: 5 }])
  expect(['limit', pos(readValueAt(a + '\u{10400}' + ascii(3), 0, { ...WIDE, limit: 6 }))]).toEqual(['limit', { kind: 'run', start: 0, end: 5, next: 5 }])
  // A look-ahead stops at the limit too: a , a quote or a URL # before a pair the limit cuts
  // ends the run, as the plain reader ends it.
  for (const [label, sep, o] of [['a comma', ',', WIDE], ['a double quote', '"', WIDE], ['a # in a URL', '#', { ...WIDE, url: true }]] as Array<[string, string, ReadOptions]>) {
    const t = 'ab' + sep + '\u{10400}' + 'cd'
    for (const [mode, oo] of [['wide', o], ['plain', { ...o, wide: false }]] as Array<[string, ReadOptions]>) {
      expect([label, mode, pos(readValueAt(t, 0, { ...oo, limit: 4 }))]).toEqual([label, mode, { kind: 'run', start: 0, end: 2, next: 2 }])
    }
  }
  const marks = a + letters(1, HEBREW) + '\u05B8'.repeat(5000) + ascii(3)
  expect(['marks', pos(readValueAt(marks + ' x', 0, WIDE))]).toEqual(['marks', { kind: 'run', start: 0, end: marks.length, next: marks.length }])
  expect(['bidi', pos(readValueAt(a + '\u200F' + ascii(3), 0, WIDE))]).toEqual(['bidi', { kind: 'run', start: 0, end: 5, next: 5 }])
})

test('wide: a placeholder ends its run', () => {
  const ph = placeholder('password', 1), t = ph + letters(10, HEBREW)
  for (const [label, o] of [['wide', WIDE], ['not wide', W_OPT]] as Array<[string, ReadOptions]>) {
    expect([label, pos(readValueAt(t, 0, o))]).toEqual([label, { kind: 'run', start: 0, end: ph.length, next: ph.length }])
  }
  // Also in a run that started outside ASCII, where the rule of a run begun in ASCII does not apply.
  const head = letters(2, HEBREW) + ph
  expect(['started outside ASCII', pos(readValueAt(head + letters(10, HEBREW), 0, WIDE))]).toEqual(['started outside ASCII', { kind: 'run', start: 0, end: head.length, next: head.length }])
})

test('wide: a > that closes no well-formed placeholder does not end the run', () => {
  const ph = placeholder('password', 1)
  for (const [label, head] of [['a lone >', 'ab>'], ['a number with a leading zero', ph.replace('#1>', '#01>')], ['a > glued after a placeholder', ph + '>']] as Array<[string, string]>) {
    // In a run that started outside ASCII (ruling 1 ends a run begun in ASCII at the > anyway).
    const t = letters(2, HEBREW) + head + letters(3, HEBREW)
    expect([label, pos(readValueAt(t + ' x', 0, WIDE))]).toEqual([label, { kind: 'run', start: 0, end: t.length, next: t.length }])
  }
})

test('wide: RUN_MAX holds', () => {
  expect(pos(readValueAt(letters(RUN_MAX + 2, HEBREW), 0, WIDE))).toEqual({ kind: 'none', next: RUN_MAX + 1 })
})

test('wide changes nothing in a text of ASCII', () => {
  const forms: Array<[string, (x: string) => string]> = [['X', (x) => x], ['"X"', (x) => `"${x}"`], ['X, y=1', (x) => `${x}, y=1`], ['X; next', (x) => `${x}; next`]]
  for (let i = 0; i < 200; i++) {
    const x = i % 2 === 0 ? fake.password() : fake.alnum(40)
    const [label, form] = forms[i % forms.length]!
    const t = form(x)
    const same = JSON.stringify(readValueAt(t, 0, W_OPT)) === JSON.stringify(readValueAt(t, 0, WIDE))
    expect([label, same]).toEqual([label, true])
  }
})

// ---------- bounds ----------

for (const shape of MEGABYTES) {
  test(`${shape.id}: next is never below p nor past p + RUN_MAX + 4`, { timeoutMs: 30_000 }, () => {
    const t = shape.build()
    let bad = 0
    // Every 9,973 characters: a read may take RUN_MAX + 1 characters, so a probe every 997 would
    // read each megabyte of a dense shape 65 times over.
    for (let p = 0; p < t.length; p += 9973) {
      for (const o of [OPTS, URL_OPTS]) {
        const r = readValueAt(t, p, o)
        if (!(r.next >= p && r.next <= p + RUN_MAX + 4)) bad++
      }
    }
    expect([shape.id, bad]).toEqual([shape.id, 0])
  })
}

// The same bound for a wide read, whose run may end in a surrogate pair (the header's p + RUN_MAX + 4).
// A wide read differs from a plain one only at a character outside ASCII, so only the shapes that
// hold one are read wide. Each shape is built once here to ask, then again in its test.
const WIDE_SHAPES = MEGABYTES.filter((shape) => /[^\x00-\x7f]/.test(shape.build()))
for (const shape of WIDE_SHAPES) {
  test(`${shape.id}: a wide read's next is never below p nor past p + RUN_MAX + 4`, { timeoutMs: 30_000 }, () => {
    const t = shape.build()
    let bad = 0
    for (let p = 0; p < t.length; p += 9973) {
      for (const o of [OPTS, URL_OPTS]) {
        const r = readValueAt(t, p, { ...o, wide: true })
        if (!(r.next >= p && r.next <= p + RUN_MAX + 4)) bad++
      }
    }
    expect([shape.id, bad]).toEqual([shape.id, 0])
  })
}
