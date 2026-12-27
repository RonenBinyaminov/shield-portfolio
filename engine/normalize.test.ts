import { expect, test } from 'claude-code/testing'
import { seeded } from './gen/megabytes'
import { calibrate, within } from './gen/timing'
import { fake } from './samples'
import { TooLarge } from './limits'
import { asMeant, copyLengthOver, scanCopy, toOriginal } from './normalize'

test('an invisible character inside a token is dropped and the span maps back over it', () => {
  const t = fake.token('cfut_', 48), raw = `use ${t.slice(0, 20)}\u200B${t.slice(20)} now`
  const c = scanCopy(raw), i = c.text.indexOf(t)
  expect(i).toBe(4)
  const [s, e] = toOriginal(c, i, i + t.length)
  expect(raw.slice(s, e)).toBe(`${t.slice(0, 20)}\u200B${t.slice(20)}`)
})
test('bidi marks, soft hyphen and BOM are dropped, Hebrew letters stay', () => {
  expect(scanCopy('\u200Fסיסמה\u200E: a\u00ADb\uFEFF').text).toBe('סיסמה: ab')
})
test('fullwidth Latin folds to ASCII with a one to one map', () => {
  const c = scanCopy('\uFF43\uFF46\uFF55\uFF54_x'); expect(c.text).toBe('cfut_x'); expect(toOriginal(c, 0, 6)).toEqual([0, 6])
})
test('text with nothing to change is returned as is', () => { expect(scanCopy('plain text').text).toBe('plain text') })
test('a lone surrogate does not throw', () => { expect(typeof scanCopy('a\uD800b').text).toBe('string') })

// A backslash.
const B = '\\'
test('the backslash that Markdown writes before an underscore is dropped, and a span takes the raw text with it', () => {
  const t = fake.token('cfut_', 48), raw = `use ${t.replace('_', `${B}_`)} now`, c = scanCopy(raw)
  expect([c.text === `use ${t} now`, c.map.length, c.map[c.map.length - 1]]).toEqual([true, c.text.length + 1, raw.length])
  const [s, e] = toOriginal(c, 4, 4 + t.length)
  expect([s, raw.slice(s, e) === t.replace('_', `${B}_`)]).toEqual([4, true])
  // it belongs to the underscore: a span that begins there takes it, one that ends there does not
  expect([toOriginal(c, 8, 9), toOriginal(c, 4, 8)]).toEqual([[8, 10], [4, 8]])
})
test('such a backslash is dropped before an underscore, a hyphen, a ~, a +, a = and a dot with a long run behind it, wherever a word may begin with one too', () => {
  const run = fake.alnum(12)
  for (const [raw, text] of [
    ['a#_b', 'a_b'], ['1#_', '1_'], ['a#_#_b', 'a__b'], ['סיסמה#_1', 'סיסמה_1'], ['x\u200B y#_z', 'x y_z'], ['\uFF43#_x', 'c_x'], ['a#_b\u200Bc#_\uFB01', 'a_bc_fi'], ['a-#_b', 'a-_b'], ['a.#_b', 'a._b'], ['ש~#_b', 'ש~_b'],
    ['sk#-ant#-1', 'sk-ant-1'], ['V8Q#~x', 'V8Q~x'], ['key#=v#+w#=#=', 'key=v+w=='], ['#-#-key', '--key'], ['#_x', '_x'], [' #_x', ' _x'], ['"#_x"', '"_x"'], ['k=#_x', 'k=_x'], ['app:#_x@h', 'app:_x@h'], ['/x/#_y', '/x/_y'], ['(a#_b)', '(a_b)'], ['!#_x', '!_x'],
    [`eyJ1#.${run}#_ab#-c`, `eyJ1.${run}_ab-c`], [`1000#.${run}#.${run}abcd`, `1000.${run}.${run}abcd`],
    // behind a line's end as JSON writes it, and behind a quote that it wrote
    ['x#nab#_c', 'x#nab_c'], ['x#r#n#_c', 'x#r#n_c'], ['x#tab#_c', 'x#tab_c'], ['k#u0022#_c', 'k#u0022_c'], ['##nab#_c', '##nab_c'], ['(a#_b)#nx', '(a_b)#nx'], ['{a#_b}#r#nx', '{a_b}#r#nx'], ['100%#na#_b', '100%#na_b'],
    // behind a color as a program writes it in its code, and behind the user of a domain
    ['#x1b[32ma#_b#x1b[0m', '#x1b[32ma_b#x1b[0m'], ['#033[1ma#_b#033[0m', '#033[1ma_b#033[0m'], ['CORP#dana:a#_b', 'CORP#dana:a_b'], ['C:#dir:a#_b', 'C:#dir:a_b'],
    // behind a path in a page of a converter that writes the backslashes of the path twice, and in JSON of that page
    ['C:##keys##ghp#_a', 'C:##keys##ghp_a'], ['####srv##my#_dir', '####srv##my_dir'], ['"C:####keys####ghp##_a"', '"C:####keys####ghp_a"'], ['##w+##.a#_b', '##w+##.a_b'],
    // before a slash, as some programs write JSON
    ['"https:#/#/h#/a#/b#_c"', '"https://h/a/b_c"'], ['"1#/#/0a"', '"1//0a"'], ['"#/x#/"', '"/x/"'], ['"https:##/##/h"', '"https://h"'],
    // the same in JSON, which writes each backslash twice, and in JSON that stands in JSON
    ['"a##_b##-c"', '"a_b-c"'], ['"##_x"', '"_x"'], ['"k##=v##~w##+"', '"k=v~w+"'], ['"x#na##_b##n"', '"x#na_b##n"'], ['a####_b####_c', 'a_b_c'], ['"a#u0022##_b"', '"a#u0022_b"'], [`"eyJ1##.${run}##_abcd"`, `"eyJ1.${run}_abcd"`],
  ] as const) expect([raw.length, scanCopy(raw.replaceAll('#', B)).text === text.replaceAll('#', B)]).toEqual([raw.length, true])
})
test('that of a path, an expression or LaTeX stays, also as JSON writes them', () => {
  for (const raw of [
    'C:#_x', 'C:#dir#_x', 'C:#new#_x', 'file:///C:#new#_x', 'D:#my-dir#_a#-b#_c.txt', 'C:#Users#dana#.ssh#id_rsa', 'cd .#_x', '..#_x', '~#_x', '.#new#_x', '##srv#_x#y', '##srv#_share#nabc', '%TMP%#_x', '${dir}#_x', '$(pwd)#_x', 'npm-cache#_npx#1bf7', 'src#_a#b_c',
    '^[a-z]+x#_#d+', '[#w#-]+', '#texttt{api#_key}', '$#alpha#_j$', 'www#.example#.com#.br', 'a#n_b', 'a#', 'a##', 'a#.b c', 'a#*b', 'a#[b#]', 'a## _b',
    '"C:##_x"', '"C:##dir##_x"', '"C:##new##_x"', '"C:##Users##dana##.ssh##id_rsa"', '".##_x"', '"..##_x"', '"~##_x"', '"####srv##_x##y"', '"%TMP%##_x"', '"$(pwd)##_x"', '"src##_a##b_c"', '"^[a-z]+x##_##d+"', '"[##w##-]+"', '"##texttt{api##_key}"', '"www##.example##.com"', 'C:##dir###_x', '"C:####dir######_x"', 'C:##dir#a#_x', '#/#d+#/#w', '..#/x', 'C:#/x',
  ]) expect([raw, scanCopy(raw.replaceAll('#', B)).text === raw.replaceAll('#', B)]).toEqual([raw, true])
})
test('a path or an expression ends at a blank, a quote, a comma and the like, and behind it such a backslash is dropped again', () => {
  for (const [raw, text] of [
    ['cd C:#dir#_x for my#_app, a#w#_b\tc#_d\nD:#x#_y e#_f', 'cd C:#dir#_x for my_app, a#w#_b\tc_d\nD:#x#_y e_f'],
    ['{"p":"C:#x#_y","k":"a#_b"},C:#z#_1;d#_e|f#_g', '{"p":"C:#x#_y","k":"a_b"},C:#z#_1;d_e|f_g'], ['dir=C:#x#_y&my#_key=a#_b', 'dir=C:#x#_y&my_key=a_b'], ["<a>C:#x#_y</a>'a#_b'", "<a>C:#x#_y</a>'a_b'"],
  ] as const) expect(scanCopy(raw.replaceAll('#', B)).text).toBe(text.replaceAll('#', B))
})
test('a value is meant without these backslashes, also where it begins with one, and a path stays as it is', () => {
  for (const [piece, value] of [['a#_b', 'a_b'], ['#_a#_b', '_a_b'], ['#-a', '-a'], ['a#-b c#_d', 'a-b c_d'], ['a#=', 'a='], ['a##_b', 'a_b'], ['##_a', '_a'], ['C:#dir#_x', 'C:#dir#_x'], ['C:##dir##_x', 'C:##dir##_x'], ['#_a#b', '#_a#b'], ['a b', 'a b'], ['a#!b', 'a#!b'], ['', '']]) expect([piece, asMeant(piece!.replaceAll('#', B))]).toEqual([piece, value!.replaceAll('#', B)])
})
test('of a text with such backslashes every character of the copy stands where the map says', { timeoutMs: 30_000 }, () => {
  // the same rule said once more, for one backslash at a time
  const isCut = (raw: string, i: number): boolean => i < 0 || i >= raw.length || /[\s"'`,;|&<>=]/.test(raw[i]!) || (raw[i] === ':' && raw[i + 1] !== B)
  function isDropped(raw: string, i: number): boolean {
    let start = i, end = i
    while (!isCut(raw, start - 1)) start--
    while (!isCut(raw, end)) end++
    const word = raw.slice(start, end), isPath = ['.\\', '..\\', '~\\'].some((x) => word.startsWith(x)) || /[%})]\\+[_.~=+-]/.test(word) || /(?:^|[^A-Za-z0-9])[A-Za-z]:\\/.test(word)
    // the shortest run of the word that stands before no sign, and the one that i is in
    const own = [...word.matchAll(/\\+(?![\\_.~=+/-])/g)].map((m) => m[0].length), run = /\\*$/.exec(raw.slice(0, i))![0].length + /^\\*/.exec(raw.slice(i))![0].length
    if (/^\\+[_~=+/-]/.test(raw.slice(i)) && own.length > 0 && run * 2 <= Math.min(...own)) return true
    return /^\\+[_~=+/-]/.test(raw.slice(i)) && !isPath && !word.split(/\\+/).slice(1).some((x) => /^[A-Za-z0-9]/.test(x) && (!/^(?:[nrt]|x1b)/.test(x) || /^[A-Za-z]+\{/.test(x)))
  }
  const pieces = ['a', '_', B, B, B, 'ש', '\u200B', '\uFB01', ' ', '7', '\u{1D400}', '\uD800', '-', '.', '~', '=', '+', '/', '"', ':', 'n', 'x1b', '}', '%', 'C'], rand = seeded(12)
  let dropped = 0
  for (let i = 0; i < 6_000; i++) {
    const raw = Array.from({ length: 1 + (i % 11) }, () => pieces[Math.floor(rand() * pieces.length)]!).join(''), c = scanCopy(raw), as = JSON.stringify(raw), meant = [...raw.split('').entries()].filter(([k, x]) => x !== B || !isDropped(raw, k)).map(([, x]) => x).join('')
    if (meant !== raw) dropped++
    expect([as, c.text]).toEqual([as, scanCopy(meant.replaceAll(B, '\uE000')).text.replaceAll('\uE000', B)])
    expect([as, c.map.length, c.map[c.text.length], asMeant(asMeant(raw)) === asMeant(raw)]).toEqual([as, c.text.length + 1, raw.length, true])
    for (let k = 0; k < c.text.length; k++) if (/[a_7ש\\=+/-]/.test(c.text[k]!)) expect([as, k, raw.slice(c.map[k]!, c.map[k + 1]!).replace(/^\\+(?!$|\p{Cf})/u, '')[0]]).toEqual([as, k, c.text[k]])
    expect([as, copyLengthOver(raw, c.text.length), c.text.length > 0 && copyLengthOver(raw, c.text.length - 1)]).toEqual([as, false, c.text.length > 0])
  }
  expect(dropped > 500).toBe(true)
})

test('text with nothing to change gets an identity map', () => {
  const raw = 'plain text', c = scanCopy(raw)
  expect(c.map.length).toBe(raw.length + 1)
  let identity = true
  for (let i = 0; i <= raw.length; i++) if (c.map[i] !== i) identity = false
  expect(identity).toBe(true)
  expect(c.map[raw.length]).toBe(raw.length)
})
test('the empty string gives an empty text and a map of one entry', () => {
  const c = scanCopy('')
  expect(c.text).toBe('')
  expect(c.map.length).toBe(1)
  expect(c.map[0]).toBe(0)
})
test('an invisible character right before a span is outside it and one right after is inside', () => {
  const raw = 'x\u200Babc\u200By', c = scanCopy(raw)
  expect(c.text).toBe('xabcy')
  const [s, e] = toOriginal(c, 1, 4)
  expect(s).toBe(2)
  expect(e).toBe(6)
  expect(raw.slice(s, e)).toBe('abc\u200B')
})
test('a ligature folds to two scan characters that map to one original character', () => {
  const raw = 'a\uFB01b', c = scanCopy(raw)
  expect(c.text).toBe('afib')
  expect(c.map[1]).toBe(1)
  expect(c.map[2]).toBe(1)
  const [s, e] = toOriginal(c, 1, 3)
  expect(raw.slice(s, e)).toBe('\uFB01')
  // A span over only the first scan character of the ligature maps to the whole ligature character.
  expect(toOriginal(c, 1, 2)).toEqual([1, 2])
  expect(toOriginal(c, 2, 3)).toEqual([1, 2])
})
test('a span that ends inside the expansion of one character is rounded up to the end of that character', () => {
  // U+00BD folds to 1, a fraction slash (U+2044) and 2.
  const raw = 'x.\u00BD y', c = scanCopy(raw)
  expect(c.text).toBe('x.1\u20442 y')
  expect(toOriginal(c, 2, 3)).toEqual([2, 3])
  expect(toOriginal(c, 0, 4)).toEqual([0, 3])
  expect(toOriginal(c, 2, 5)).toEqual([2, 3])
  // Invisible characters right after the expanded character stay inside, as after any span.
  const z = scanCopy('a\uFB01\u200Bb')
  expect(toOriginal(z, 1, 2)).toEqual([1, 3])
  // An empty span stays empty, and a span outside the copy or turned around still throws.
  expect(toOriginal(c, 3, 3)).toEqual([2, 2])
  expect(() => toOriginal(c, 3, 2)).toThrow('outside')
  expect(() => toOriginal(c, 0, 99)).toThrow('outside')
})
test('one megabyte of ASCII with one zero-width space takes the slow path in an order-of-magnitude bound', { timeoutMs: 30_000 }, () => {
  const half = 'a'.repeat(512 * 1024), raw = `${half}\u200B${half}`
  const cal = calibrate(), t0 = performance.now()
  const c = scanCopy(raw)
  const ms = performance.now() - t0
  expect(c.text.length).toBe(raw.length - 1)
  expect(c.map.length).toBe(c.text.length + 1)
  expect(c.map[c.map.length - 1]).toBe(raw.length)
  expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})
test('one megabyte of nothing but such backslashes, in one word or in many, stays in the same bound', { timeoutMs: 30_000 }, () => {
  for (const unit of ['a\\_', '\\_', 'a\\.', 'a\\_ ', '\\', 'D:\\a\\_ ', '\uFB01\\_']) {
    const raw = unit.repeat(Math.ceil((1024 * 1024) / unit.length)), cal = calibrate(), t0 = performance.now(), c = scanCopy(raw), ms = performance.now() - t0
    expect([unit.length, c.map[c.map.length - 1] === raw.length, within(ms, 1500, cal)]).toEqual([unit.length, true, true])
  }
})
test('a character outside the BMP that folds to ASCII maps back to both of its units', () => {
  const raw = 'x\u{1D400}y'
  const c = scanCopy(raw)
  expect(c.text).toBe('xAy')
  expect(toOriginal(c, 1, 2)).toEqual([1, 3])
  expect(toOriginal(c, 0, 3)).toEqual([0, 4])
})

// Task 1D fix round: the copy is measured before it is built, and its length can be asked alone.
test('copyLengthOver agrees with the length of the scan copy, and scanCopy refuses a copy over max', () => {
  const raws = ['\ufb03'.repeat(10), 'a\u200bb'.repeat(10), '\ud835'.repeat(12), '\ud835\udc00'.repeat(12), '\uff21b'.repeat(15), 'plain ascii text', '\ufdfa', 'x\u00a0y'.repeat(8), 'a\\_b'.repeat(9), '\ufb03\\_'.repeat(9)]
  const rows = raws.map((raw, i) => {
    const length = scanCopy(raw).text.length
    return [i, copyLengthOver(raw, length - 1), copyLengthOver(raw, length)]
  })
  expect(rows).toEqual(raws.map((_, i) => [i, true, false]))
  const e = (() => { try { scanCopy('\ufdfa'.repeat(10), undefined, 100) } catch (x) { return x } })()
  expect([e instanceof TooLarge, (e as Error).message]).toEqual([true, 'Shield scan refused 108 characters'])
  expect(scanCopy('\ufdfa'.repeat(5), undefined, 90).text.length).toBe(90)
})
