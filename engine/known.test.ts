import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { KnownValues, stepBudget } from './known'
import { scanCopy } from './normalize'
import { fake } from './samples'

// Characters that are not plain ASCII are built from their code, so the source stays ASCII.
const ch = (code: number): string => String.fromCharCode(code)
const BS = ch(92) // a backslash
const ESC = ch(0x1b)

// Base64 of the UTF-8 bytes of a text, the way a client encodes a stored value.
function b64utf8(s: string): string {
  let bin = ''
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b)
  return btoa(bin)
}
const toUrl = (s: string): string => s.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const wrap = (s: string, n: number, br: string): string => (s.match(new RegExp(`.{1,${n}}`, 'g')) ?? []).join(br)

// The slice of t a single hit covers, compared to want, as a boolean so a failure never prints a value.
function oneHitIs(k: KnownValues, t: string, want: string): [number, boolean] {
  const hits = k.find(t)
  return [hits.length, hits.length === 1 && t.slice(hits[0]!.start, hits[0]!.end) === want]
}
// True when every character of t from start to end is inside some result.
function covered(k: KnownValues, t: string, start: number, end: number): boolean {
  const hits = k.find(t)
  for (let i = start; i < end; i++) if (!hits.some((h) => h.start <= i && i < h.end)) return false
  return true
}

test('a known value is found in plain, base64 and URL-encoded form', () => {
  const k = new KnownValues(), v = fake.alnum(30) + '+/='
  k.add('CF_API_TOKEN2', v)
  for (const [enc, s] of [['plain', v], ['base64', btoa(v)], ['url', encodeURIComponent(v)]] as const) {
    const hit = k.find(`x ${s} y`)[0]!
    expect(hit.encoding).toBe(enc); expect(hit.name).toBe('CF_API_TOKEN2'); expect(`x ${s} y`.slice(hit.start, hit.end)).toBe(s)
  }
})
test('a value under 8 characters and a placeholder are refused', () => {
  const k = new KnownValues(); expect(k.add('A', 'short')).toBe(false); expect(k.add('B', '${TOKEN}')).toBe(false); expect(k.size).toBe(0)
})
test('a short word-like value needs token boundaries, a short mixed value and a long value do not', () => {
  const k = new KnownValues()
  const wordy = fake.alnum(40).replace(/[^a-z]/g, '').slice(0, 7).padEnd(7, 'q') + '12'   // letters then digits, 9 chars
  const mixed = 'Zq1' + fake.alnum(5) + '!', long = fake.alnum(40)
  k.add('W', wordy); k.add('M', mixed); k.add('L', long)
  expect(k.find(`x${wordy}y`).length).toBe(0); expect(k.find(`(${wordy})`).length).toBe(1)
  expect(k.find(`x${mixed}y`).length).toBe(1); expect(k.find(`x${long}y`).length).toBe(1)
})
test('a word-like value beside a - or a _ is a part of a longer name, but where that sign stands alone, and one side alone is not enough', () => {
  const k = new KnownValues(), wordy = 'summer' + 'Qz' + '2024'
  expect(k.add('W', wordy)).toBe(true)
  const rows: [string, string, number][] = [
    ['dash before', `my-${wordy} `, 0],
    ['underscore before', ` my_${wordy} `, 0],
    ['an underscore that stands alone before, where italics begin', ` _${wordy} `, 1],
    ['in italics', `see _${wordy}_ now`, 1],
    ['in bold', `see __${wordy}__ now`, 1],
    ['italics and a name', ` _${wordy}_x `, 0],
    ['dash after', ` ${wordy}-x`, 0],
    ['a dash that stands alone before', `-${wordy} `, 1],
    ['a dash that stands alone after', ` ${wordy}-`, 1],
    ['underscore after', ` ${wordy}_x`, 0],
    ['an underscore that stands alone after, where italics end', ` ${wordy}_`, 1],
    ['letter after only', ` ${wordy}x`, 0],
    ['letter before only', `x${wordy} `, 0],
    ['dot and colon', `.${wordy}:`, 1],
    ['whole text', wordy, 1],
  ]
  expect(rows.map(([l, t]) => [l, k.find(t).length])).toEqual(rows.map(([l, , n]) => [l, n]))
})
test('every occurrence is returned and names() never returns a value', () => {
  const k = new KnownValues(), v = fake.hex(37); k.add('GLOBAL_KEY', v)
  expect(k.find(`${v} and ${v}`).length).toBe(2); expect(k.names()).toEqual(['GLOBAL_KEY'])
})
test('a known value inside a longer base64 text is found at every byte alignment, and the whole base64 run is the span', () => {
  const k = new KnownValues(), v = fake.alnum(31); k.add('API_PASS', v)
  for (const plain of [`user:${v}`, `a${v}`, `ab${v}zz`, `abc${v}z`]) {
    const b = btoa(plain), t = `Authorization: Basic ${b} end`, hits = k.find(t)
    expect(hits.length).toBe(1); expect(hits[0]!.encoding).toBe('base64'); expect(t.slice(hits[0]!.start, hits[0]!.end)).toBe(b)
  }
})
test('== padding is part of the span, and a run at the very start or end of the text is found', () => {
  const k = new KnownValues(), v = fake.alnum(31); k.add('P', v)
  const b = btoa(v)
  expect(b.endsWith('==')).toBe(true)
  expect(oneHitIs(k, `x ${b} y`, b)).toEqual([1, true])
  expect(oneHitIs(k, b, b)).toEqual([1, true])
  expect(oneHitIs(k, `${b} tail`, b)).toEqual([1, true])
  expect(oneHitIs(k, `head ${b}`, b)).toEqual([1, true])
  expect(oneHitIs(k, v, v)).toEqual([1, true])
})

test('percent escapes match in either letter case of their hex digits', () => {
  const k = new KnownValues(), v = fake.alnum(20) + '/+=:'
  k.add('K', v)
  const upper = encodeURIComponent(v)
  const lower = upper.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase())
  let flip = false
  const mixed = upper.replace(/%[0-9A-F]{2}/g, (m) => ((flip = !flip) ? m.toLowerCase() : m))
  expect(lower === upper).toBe(false); expect(mixed === upper).toBe(false); expect(mixed === lower).toBe(false)
  for (const e of [upper, lower, mixed]) {
    const t = `?q=${e}&z=1`, hits = k.find(t)
    expect(hits.length).toBe(1); expect(hits[0]!.encoding).toBe('url'); expect(t.slice(hits[0]!.start, hits[0]!.end)).toBe(e)
  }
})

test('URL forms: one or more characters escaped, a space as +', () => {
  const a = fake.alnum(10), b = fake.alnum(8), c = fake.alnum(4)
  const rows: [string, string, string, string][] = [
    ['%21 in a query', a + '!' + b, `pw=${a}%21${b}&x=1`, `${a}%21${b}`],
    ['%21 in a postgres URL', a + '!' + b, `postgres://app:${a}%21${b}@db.example.test:5432/app`, `${a}%21${b}`],
    ['%40 with a literal !', a + '@' + b + '!' + c, `u=${a}%40${b}!${c}&`, `${a}%40${b}!${c}`],
    ['%40 and %21', a + '@' + b + '!' + c, `u=${a}%40${b}%21${c}&`, `${a}%40${b}%21${c}`],
    ['/ literal, %2B and %3D', a + '/' + b + '+' + c + '=', `k=${a}/${b}%2B${c}%3D&`, `${a}/${b}%2B${c}%3D`],
    ['a space as +', a + ' ' + b, `q=${a}+${b}&z`, `${a}+${b}`],
    ['lowercase hex', a + '/' + b, `q=${a}%2f${b}&z`, `${a}%2f${b}`],
  ]
  const got = rows.map(([label, v, t, want]) => {
    const k = new KnownValues(); k.add('U', v)
    const hits = k.find(t)
    return [label, hits.length, hits[0]?.encoding, hits.length === 1 && t.slice(hits[0]!.start, hits[0]!.end) === want]
  })
  expect(got).toEqual(rows.map(([label]) => [label, 1, 'url', true]))
})

test('a short mixed value is found glued to a flag, after an escaped line feed or tab, and inside colour codes', () => {
  const k = new KnownValues(), v = 'Zq1' + fake.alnum(6) + '!'
  expect(v.length).toBe(10); k.add('SHORT', v)
  const rows: [string, string][] = [
    ['mysql -p', `mysql -uroot -p${v} db`],
    ['JSON backslash-n', '{"stdout":"admin' + BS + 'n' + v + BS + 'n"}'],
    ['backslash-t', 'col' + BS + 't' + v + ' end'],
    ['ANSI colour', ESC + '[31m' + v + ESC + '[0m'],
  ]
  expect(rows.map(([l, t]) => [l, oneHitIs(k, t, v)])).toEqual(rows.map(([l]) => [l, [1, true]]))
})

test('string and HTML escapes', () => {
  const a = fake.alnum(10), b = fake.alnum(10), c = fake.alnum(4)
  const slashPlus = a + '/' + b + '+' + c
  const rows: [string, string, string, string, string][] = [
    ['plain JSON', slashPlus, JSON.stringify({ k: slashPlus }), slashPlus, 'plain'],
    ['JSON with \\/', slashPlus, `{"k":"${a}${BS}/${b}+${c}"}`, `${a}${BS}/${b}+${c}`, 'escaped'],
    ['+ as \\u002B', slashPlus, `{"k":"${a}/${b}${BS}u002B${c}"}`, `${a}/${b}${BS}u002B${c}`, 'escaped'],
    ['+ as \\u002b', slashPlus, `{"k":"${a}/${b}${BS}u002b${c}"}`, `${a}/${b}${BS}u002b${c}`, 'escaped'],
    ['" and backslash in JSON', a + '"' + b + BS + c, JSON.stringify({ k: a + '"' + b + BS + c }), `${a}${BS}"${b}${BS}${BS}${c}`, 'escaped'],
    ['&amp; and &lt;', a + '&' + b + '<' + c, `<p>${a}&amp;${b}&lt;${c}</p>`, `${a}&amp;${b}&lt;${c}`, 'escaped'],
  ]
  const got = rows.map(([label, v, t, want]) => {
    const k = new KnownValues(); k.add('E', v)
    const hits = k.find(t)
    return [label, hits.length, hits[0]?.encoding, hits.length === 1 && t.slice(hits[0]!.start, hits[0]!.end) === want]
  })
  expect(got).toEqual(rows.map(([label, , , , enc]) => [label, 1, enc, true]))
})

test('a multi-line value is found with CRLF, escaped line feeds and indented lines', () => {
  const lines = [fake.alnum(20), fake.alnum(20), fake.alnum(20), fake.alnum(20)]
  const k = new KnownValues(); k.add('BLOCK', lines.join('\n'))
  const rows: [string, string][] = [
    ['LF', lines.join('\n')],
    ['CRLF', lines.join('\r\n')],
    ['backslash-n', lines.join(BS + 'n')],
    ['backslash-r backslash-n', lines.join(BS + 'r' + BS + 'n')],
    ['indented four spaces', lines.join('\n    ')],
  ]
  expect(rows.map(([l, body]) => [l, oneHitIs(k, `key: |\n${body}\nnext: 1`, body)])).toEqual(rows.map(([l]) => [l, [1, true]]))
  const crlf = new KnownValues(); crlf.add('BLOCK', lines.join('\r\n'))
  expect(oneHitIs(crlf, `x ${lines.join('\n')} y`, lines.join('\n'))).toEqual([1, true])
  expect(crlf.add('SAME', lines.join('\n'))).toBe(true); expect(crlf.size).toBe(1)
})

test('a value with a non-ASCII character is found in the base64 of its UTF-8 bytes', () => {
  const k = new KnownValues(), v = fake.alnum(12) + ch(0x05d0) + ch(0xe9) + fake.alnum(12)
  k.add('HEB', v)
  const b = b64utf8(v), t = `x ${b} y`, hits = k.find(t)
  expect(hits.length).toBe(1); expect(hits[0]!.encoding).toBe('base64'); expect(t.slice(hits[0]!.start, hits[0]!.end)).toBe(b)
})

test('a value is found in base64url, and the span is the whole base64url run', () => {
  // '???' at a byte offset that is a multiple of 3 encodes to 'Pz8/', so the base64 is sure to hold '/'.
  const k = new KnownValues(), v = fake.alnum(12) + '???' + fake.alnum(12)
  k.add('URLSAFE', v)
  const std = btoa(v)
  expect(std.includes('/') || std.includes('+')).toBe(true)
  const url = toUrl(std)
  for (const t of [`x ${url} y`, `tok=${url}.`]) {
    const hits = k.find(t)
    expect(hits.length).toBe(1); expect(hits[0]!.encoding).toBe('base64'); expect(t.slice(hits[0]!.start, hits[0]!.end)).toBe(url)
  }
  // Inside a longer base64url run, at an offset of one byte. '???' then sits at byte 13, and its
  // group (x, 0x3F, 0x3F) ends in the sextet 63, so the run is sure to hold '_'.
  const inner = toUrl(b64utf8('a' + v))
  expect(inner.includes('_')).toBe(true)
  const t2 = `jwt ${inner} end`, h2 = k.find(t2)
  expect(h2.length).toBe(1); expect(t2.slice(h2[0]!.start, h2[0]!.end)).toBe(inner)
})

test('a core with neither + nor / inside a base64url run with - and _ is widened to the whole run', () => {
  // '???' and '>>>' at byte offsets that are multiples of 3 encode to 'Pz8/' and 'Pj4+', so the run is sure to hold _ and -.
  for (let round = 0; round < 20; round++) {
    const k = new KnownValues(), v = fake.alnum(24)
    k.add('NEUTRAL', v)
    const run = toUrl(b64utf8('???' + v + '>>>'))
    expect(run.includes('_') && run.includes('-')).toBe(true)
    const t = `payload ${run} end`, hits = k.find(t)
    expect(hits.length).toBe(1); expect(t.slice(hits[0]!.start, hits[0]!.end) === run).toBe(true)
  }
})

test('a value in the base64 of a vars file is found unwrapped and wrapped, over every line that holds its encoding', () => {
  const k = new KnownValues(), v = fake.alnum(40); k.add('VAL', v)
  // The value starts at byte 36, so its encoding (characters 48 to 100) crosses a wrap at 60, 64 and 76.
  const file = `A_NAME=${fake.alnum(6)}\nB_NAME=${fake.alnum(7)}\nC_NAME=${v}\nD_NAME=${fake.alnum(16)}\n`
  const b = b64utf8(file)
  // The base64 characters that depend on the value alone.
  const o = file.indexOf('C_NAME=') + 7, first = Math.ceil((8 * o) / 6), last = Math.floor((8 * (o + v.length)) / 6) - 1
  const rows: [string, number, string, string, string][] = [
    ['unwrapped', b.length, '', 'x ', ' y'],
    ['LF every 76', 76, '\n', 'data:\n', '\n# end'],
    ['CRLF every 64', 64, '\r\n', 'data:\r\n', '\r\n# end'],
    ['backslash-n every 60 in JSON', 60, BS + 'n', '{"file":"', '"}'],
  ]
  const got = rows.map(([label, n, br, pre, post]) => {
    const t = pre + wrap(b, n, br) + post, hits = k.find(t)
    let ok = hits.length === 1
    for (let line = Math.floor(first / n); line <= Math.floor(last / n); line++) {
      const s = pre.length + line * (n + br.length), e = s + Math.min(n, b.length - line * n)
      ok = ok && hits[0]!.start <= s && e <= hits[0]!.end
    }
    return [label, Math.floor(last / n) - Math.floor(first / n) >= (n === b.length ? 0 : 1), ok]
  })
  expect(got).toEqual(rows.map(([label]) => [label, true, true]))
})

test('base64 in a list of hex IDs: the span is exactly its own line, no character of a neighbouring hash', () => {
  const k = new KnownValues(), v = fake.alnum(30); k.add('V', v)
  const b = btoa(v)
  expect(b.length).toBe(40)
  const ids = (n: number): string[] => Array.from({ length: n }, () => fake.hex(32))
  const pool = ids(500), list = (n: number): string[] => Array.from({ length: n }, (_, i) => pool[i % pool.length]!)
  // unpadded, in the middle of 2,000 lines: offset 0 and 30 bytes, so no partial character on either side
  const t1 = [...list(1000), b, ...list(1000)].join('\n')
  expect(oneHitIs(k, t1, b)).toEqual([1, true])
  // padded, after 200 lines
  const w = fake.alnum(31); k.add('W', w)
  const pb = btoa(w)
  expect(pb.endsWith('==')).toBe(true)
  const t2 = [...list(200), pb, ...list(5)].join('\n')
  expect(oneHitIs(k, t2, pb)).toEqual([1, true])
  // inside a JSON string of 600 hashes joined by backslash-n
  const t3 = '{"out":"' + [...list(300), pb, ...list(300)].join(BS + 'n') + '"}'
  expect(oneHitIs(k, t3, pb)).toEqual([1, true])
})

test('a core at a line start or a line end takes the one base64 character across the break', () => {
  const k = new KnownValues(), v = fake.alnum(40); k.add('V', v)
  const n = 66
  const rows: [string, string, number, 'start' | 'end'][] = [
    // byte 49 = 3 * 16 + 1: the core starts at character ceil(8 * 49 / 6) = 66, the first of line 2
    ['core at a line start', 'A_NAME=' + fake.alnum(34) + '\nC_NAME=', 49, 'start'],
    // byte 10 = 3 * 3 + 1: the core ends before character floor(8 * 50 / 6) = 66, the first of line 2
    ['core at a line end', 'ab' + '\nC_NAME=', 10, 'end'],
  ]
  const got = rows.map(([label, prefix, o, side]) => {
    const file = prefix + v + '\nD_NAME=' + fake.alnum(60) + '\n'
    const first = Math.ceil((8 * o) / 6), end = Math.floor((8 * (o + v.length)) / 6)
    const pre = 'data:\n', text = pre + wrap(b64utf8(file), n, '\n') + '\n# end', hits = k.find(text)
    // index in text of base64 character i
    const at = (i: number): number => pre.length + i + Math.floor(i / n)
    const inside = (p: number): boolean => hits.some((h) => h.start <= p && p < h.end)
    const edge = side === 'start' ? first : end
    const near = side === 'start' ? at(first - 1) : at(end)
    const far = side === 'start' ? at(first - 2) : at(end + 1)
    return [label, prefix.length === o, edge % n === 0, hits.length, inside(near), inside(far)]
  })
  expect(got).toEqual(rows.map(([label]) => [label, true, true, 1, true, false]))
})

test('a value at offset 0 whose encoding starts a wrapped line leaves the line before out of the span', () => {
  const k = new KnownValues(), v = fake.alnum(40); k.add('V', v)
  const n = 64, prefix = 'A_NAME=' + fake.alnum(33) + '\nC_NAME=' // 48 bytes: offset 0, first core character 64
  const file = prefix + v + '\nD_NAME=' + fake.alnum(60) + '\n'
  const first = Math.ceil((8 * prefix.length) / 6)
  const pre = 'data:\n', text = pre + wrap(b64utf8(file), n, '\n') + '\n# end', hits = k.find(text)
  const at = (i: number): number => pre.length + i + Math.floor(i / n)
  const inside = (p: number): boolean => hits.some((h) => h.start <= p && p < h.end)
  expect([prefix.length % 3, first % n, hits.length, inside(at(first)), inside(at(first - 1))]).toEqual([0, 0, 1, true, false])
})

test('30,000 lines of hex with one base64 line give one short result', () => {
  const k = new KnownValues(), v = fake.alnum(30); k.add('V', v)
  const pool = Array.from({ length: 500 }, () => fake.hex(32))
  const lines = Array.from({ length: 30000 }, (_, i) => pool[i % 500]!)
  lines[17000] = btoa(v)
  const t = lines.join('\n')
  const cal = calibrate(), t0 = performance.now()
  const hits = k.find(t)
  const ms = performance.now() - t0
  expect([hits.length, t.slice(hits[0]!.start, hits[0]!.end) === lines[17000]]).toEqual([1, true])
  expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})

test('a value as standard base64 on one line and base64url on the next: both lines are covered', () => {
  const k = new KnownValues(), v = '???' + fake.alnum(27); k.add('V', v)
  const std = btoa(v), url = toUrl(std)
  expect([std.length, std !== url]).toEqual([40, true])
  const t = `${std}\n${url}`, hits = k.find(t)
  // Each span takes the neighbour character across the break, so the two results may merge into one.
  expect([hits.length >= 1 && hits.length <= 2, covered(k, t, 0, std.length), covered(k, t, std.length + 1, t.length)]).toEqual([true, true, true])
})

test('two values as standard base64 and base64url in one URL path, in both insertion orders', () => {
  const A = fake.alnum(24) + '???', B = '???' + fake.alnum(24)
  const sa = btoa(A), ub = toUrl(btoa(B))
  const t = `https://h.example.test/v1/${sa}/${ub}`
  const at = t.indexOf(sa), bt = t.lastIndexOf(ub)
  for (const order of [['A', 'B'], ['B', 'A']]) {
    const k = new KnownValues()
    for (const n of order) k.add(n, n === 'A' ? A : B)
    expect([order.join(''), covered(k, t, at, at + sa.length), covered(k, t, bt, bt + ub.length)]).toEqual([order.join(''), true, true])
  }
})

test('a wrap right before the = padding keeps the padding in the span', () => {
  const k = new KnownValues(), v = fake.alnum(31); k.add('V', v)
  const b = btoa(v)
  expect(b.endsWith('==')).toBe(true)
  for (const br of ['\n', '\r\n', '\n  ', BS + 'n']) {
    const block = b.slice(0, -2) + br + '=='
    expect(oneHitIs(k, `x ${block} y`, block)).toEqual([1, true])
  }
})

test('a value that ends in a line feed, followed by 200,000 blanks: one result that ends at the line feed', { timeoutMs: 30_000 }, () => {
  const k = new KnownValues(), v = fake.alnum(30) + '\n'; k.add('V', v)
  const t = v + ' \t'.repeat(100000)
  let threw = false, hits: { start: number; end: number }[] = []
  const cal = calibrate(), t0 = performance.now()
  try {
    hits = k.find(t)
  } catch {
    threw = true
  }
  const ms = performance.now() - t0
  expect([threw, hits.length, hits[0]?.start, hits[0]?.end]).toEqual([false, 1, 0, v.length])
  expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})

test('a value added with CRLF line endings is found in its encoded forms', () => {
  const L1 = fake.alnum(20), L2 = fake.alnum(20), crlf = L1 + '\r\n' + L2
  const file = `A_NAME=${fake.alnum(16)}\r\nVAL="${crlf}"\r\nB_NAME=${fake.alnum(16)}\r\n`
  const rows: [string, string][] = [
    ['base64 of the exact text', `x ${btoa(crlf)} y`],
    ['URL form with %0D%0A', `q=${encodeURIComponent(crlf)}&z`],
    ['URL form with %0d%0a', `q=${L1}%0d%0a${L2}&z`],
    ['URL form with %0A', `q=${L1}%0A${L2}&z`],
    ['base64 of a CRLF vars file', `x ${btoa(file)} y`],
  ]
  const k = new KnownValues(); k.add('CRLF', crlf)
  expect(rows.map(([l, t]) => [l, k.find(t).length])).toEqual(rows.map(([l]) => [l, 1]))
  const lf = new KnownValues(); lf.add('LF', L1 + '\n' + L2)
  expect(lf.find(`x ${btoa(crlf)} y`).length).toBe(1)
})

test('a value with a character the scan copy changes is found plain and in the encodings of its raw bytes', () => {
  for (const [label, code] of [['U+00B2', 0xb2], ['U+00A0', 0xa0], ['U+2026', 0x2026]] as const) {
    const a = fake.alnum(10), b = fake.alnum(10), c = ch(code), v = a + c + b
    const k = new KnownValues()
    const u = BS + 'u' + code.toString(16).padStart(4, '0')
    const rows: [string, string][] = [
      ['plain', `x ${v} y`],
      ['base64', `x ${b64utf8(v)} y`],
      ['percent', `q=${encodeURIComponent(v)}&z`],
      ['backslash-u', `{"k":"${a}${u}${b}"}`],
    ]
    expect(k.add('NK', v)).toBe(true)
    expect(rows.map(([l, t]) => [label, l, k.find(scanCopy(t).text).length])).toEqual(rows.map(([l]) => [label, l, 1]))
  }
})

test('a multi-line value is found in diff and quote output', () => {
  const lines = [fake.alnum(20), fake.alnum(20), fake.alnum(20), fake.alnum(20)]
  const k = new KnownValues(); k.add('BLOCK', lines.join('\n'))
  const rows = ['+', '-', '> ', ' '].map((p): [string, string] => [JSON.stringify(p), lines.map((l) => p + l).join('\n')])
  expect(rows.map(([l, t]) => [l, k.find(`diff\n${t}\nend`).length])).toEqual(rows.map(([l]) => [l, 1]))
  // A value whose own next line starts with a marker still matches as itself.
  const own = [fake.alnum(20), '-' + fake.alnum(20)].join('\n'), m = new KnownValues(); m.add('OWN', own)
  expect(oneHitIs(m, `x\n${own}\ny`, own)).toEqual([1, true])
})

test('a word-like value right after an escape counts as bounded on the left', () => {
  const v = 'summerQz' + '2024', k = new KnownValues(); k.add('W', v)
  expect(v.length).toBe(12)
  const rows: [string, string, number][] = [
    ['after backslash-n in JSON', '{"o":"x' + BS + 'n' + v + '"}', 1],
    ['after %20', `q=a%20${v}&z`, 1],
    ['inside ANSI colour', ESC + '[31m' + v + ESC + '[0m', 1],
    ['after -p', `mysql -p${v} db`, 0],
  ]
  expect(rows.map(([l, t]) => [l, k.find(t).length])).toEqual(rows.map(([l, , n]) => [l, n]))
})

test('cost: 20,000 Basic-auth lines with 40 stored values, and two megabytes of short base64 tokens', { timeoutMs: 30_000 }, () => {
  const values = Array.from({ length: 40 }, () => fake.alnum(30)), k = new KnownValues()
  values.forEach((v, i) => k.add(`V${i}`, v))
  const auth = Array.from({ length: 20000 }, () => `Authorization: Basic ${btoa('user:' + values[3])}`).join('\n')
  expect(auth.length > 1000 * 1000).toBe(true)
  let cal = calibrate(), t0 = performance.now()
  const h1 = k.find(auth)
  const ms1 = performance.now() - t0
  const fast1 = within(ms1, 1500, cal)
  const pool = Array.from({ length: 2000 }, (_, i) => fake.b64(12 + (i % 20)))
  const dense = Array.from({ length: Math.floor((2 * 1024 * 1024) / 22) }, (_, i) => pool[i % pool.length]!).join(' ')
  expect(dense.length > 2 * 1000 * 1000).toBe(true)
  cal = calibrate()
  t0 = performance.now()
  k.find(dense)
  const ms2 = performance.now() - t0
  expect(h1.length).toBe(20000)
  expect([fast1, within(ms2, 3000, cal)]).toEqual([true, true]) // order-of-magnitude bounds (timing ruling of 2026-12-17)
})

test('overlapping hits are merged and nothing any hit covered is left out', () => {
  const k = new KnownValues(), A = fake.alnum(24), B = fake.alnum(20) + '-' + fake.alnum(12)
  k.add('A', A); k.add('B', B)
  const b64A = btoa(A)
  const t1 = `https://x.example.test/${B}/${b64A}`
  const at1 = t1.indexOf(B), atA = t1.lastIndexOf(b64A)
  expect([covered(k, t1, at1, at1 + B.length), covered(k, t1, atA, atA + b64A.length)]).toEqual([true, true])
  const userA = btoa('user:' + A).replace(/=+$/, '')
  const t2 = `https://hooks.example.test/in/${userA}/${B}`
  const at2 = t2.indexOf(userA), atB = t2.lastIndexOf(B)
  expect([covered(k, t2, at2, at2 + userA.length), covered(k, t2, atB, atB + B.length)]).toEqual([true, true])
  const hits = k.find(t2)
  for (let i = 1; i < hits.length; i++) expect(hits[i]!.start >= hits[i - 1]!.end).toBe(true)
})

test('two values that share a middle part give one result over all of it', () => {
  const X = fake.alnum(10), Y = fake.alnum(10), Z = fake.alnum(10)
  const k = new KnownValues(); k.add('XY', X + Y); k.add('YZ', Y + Z)
  const hits = k.find(X + Y + Z)
  expect(hits.map((h) => [h.start, h.end, h.name])).toEqual([[0, 30, 'XY']])
})

test('a periodic value in a longer periodic text gives one result over all of it', () => {
  const p = fake.alnum(4), k = new KnownValues(); k.add('P', p.repeat(5))
  expect(k.find(p.repeat(6)).map((h) => [h.start, h.end])).toEqual([[0, 24]])
})

test('adding a stored value again keeps the first name, size counts distinct values, names are distinct', () => {
  const k = new KnownValues(), a = fake.alnum(20), b = fake.alnum(20), c = fake.alnum(20)
  expect(k.add('FIRST', a)).toBe(true)
  expect(k.add('SECOND', a)).toBe(true)
  expect(k.add('FIRST', b)).toBe(true)
  expect(k.add('THIRD', c)).toBe(true)
  expect(k.size).toBe(3)
  expect(k.names()).toEqual(['FIRST', 'THIRD'])
  expect(k.find(`${a}`).map((h) => h.name)).toEqual(['FIRST'])
  k.clear()
  expect(k.size).toBe(0); expect(k.names()).toEqual([]); expect(k.find(`${a} ${b}`)).toEqual([])
})

test('add accepts real passwords that look like templates at first sight, and refuses templates', () => {
  const k = new KnownValues()
  const accepted: [string, string][] = [
    ['$ then mixed alnum and !', '$' + fake.alnum(10) + '!'],
    ['[ with no closer', '[' + fake.alnum(10)],
    ['MyPass and digits', 'MyPass' + '2024' + '99'],
    ['starts with <3', '<3' + fake.alnum(8)],
  ]
  const refused: [string, string][] = [
    ['${TOKEN}', '${TOKEN}'],
    ['<your-token-here>', '<your-token-here>'],
    ['$CF_API_TOKEN', '$CF_API_TOKEN'],
    ['xxxxxxxxxxxx', 'xxxxxxxxxxxx'],
    ['7 characters', fake.alnum(7)],
  ]
  expect(accepted.map(([l, v]) => [l, k.add(l, v)])).toEqual(accepted.map(([l]) => [l, true]))
  expect(refused.map(([l, v]) => [l, k.add(l, v)])).toEqual(refused.map(([l]) => [l, false]))
  expect(k.size).toBe(accepted.length)
})

test('a lone surrogate does not throw', () => {
  const k = new KnownValues(), v = fake.alnum(10) + ch(0xd800) + fake.alnum(10)
  let threw = false, found = -1
  try {
    k.add('LONE', v)
    found = k.find(`x ${v} y`).length
  } catch {
    threw = true
  }
  expect([threw, found]).toEqual([false, 1])
})

test('a fullwidth letter is folded on both sides', () => {
  const a = fake.alnum(10), b = fake.alnum(10), FW_A = ch(0xff21)
  const stored = new KnownValues(); stored.add('FW', a + FW_A + b)
  expect(oneHitIs(stored, `x ${a}A${b} y`, `${a}A${b}`)).toEqual([1, true])
  const plain = new KnownValues(); plain.add('ASCII', a + 'A' + b)
  const copy = scanCopy(`x ${a}${FW_A}${b} y`).text
  expect(oneHitIs(plain, copy, `${a}A${b}`)).toEqual([1, true])
})

test('an empty store and an empty text give no result', () => {
  const k = new KnownValues()
  expect(k.find('anything at all here')).toEqual([])
  k.add('K', fake.alnum(20))
  expect(k.find('')).toEqual([])
})

test('results are sorted by start and never overlap, the longer span names a merge at one start', () => {
  const k = new KnownValues(), a = fake.alnum(20), tail = fake.alnum(10), other = fake.alnum(25)
  k.add('SHORTER', a); k.add('LONGER', a + tail); k.add('OTHER', other)
  const t = `${other} then ${a}${tail} and ${a}.`
  const hits = k.find(t)
  expect(hits.map((h) => h.name)).toEqual(['OTHER', 'LONGER', 'SHORTER'])
  for (let i = 1; i < hits.length; i++) expect(hits[i]!.start >= hits[i - 1]!.end).toBe(true)
  expect(t.slice(hits[1]!.start, hits[1]!.end) === a + tail).toBe(true)
})

test('the stored values never show through JSON or object keys', () => {
  const k = new KnownValues(), v = fake.alnum(30)
  k.add('K', v)
  expect(JSON.stringify(k)).toBe('{}')
  expect(Object.keys(k)).toEqual([])
  expect(JSON.stringify({ ...k })).toBe('{}')
})

test('a megabyte of text with 40 stored values is searched well within a second', { timeoutMs: 30_000 }, () => {
  const k = new KnownValues(), values = Array.from({ length: 40 }, () => fake.alnum(40))
  values.forEach((v, i) => k.add(`V${i}`, v))
  const filler = 'The quick brown fox jumps over the lazy dog, 0123456789. '
  let body = filler.repeat(Math.ceil((1024 * 1024) / filler.length))
  body = body.slice(0, 1024 * 1024 - 200)
  const t = body + ' ' + values[17] + ' ' + filler
  const cal = calibrate(), t0 = performance.now()
  const hits = k.find(t)
  const ms = performance.now() - t0
  expect(hits.length).toBe(1); expect(hits[0]!.name).toBe('V17')
  expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})

test('one megabyte of a single base64 run with 200 occurrences of a value is searched well within a second', { timeoutMs: 30_000 }, () => {
  const v = fake.alnum(30), filler = fake.alnum(3900), k = new KnownValues(); k.add('MANY', v)
  const run = btoa((filler + v).repeat(200))
  expect(run.length > 1000 * 1000).toBe(true)
  const t = `blob ${run} end`
  const cal = calibrate(), t0 = performance.now()
  const r = oneHitIs(k, t, run)
  const ms = performance.now() - t0
  expect(r).toEqual([1, true]); expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})

test('a periodic value in 128 KB of periodic base64 is searched well within a second', () => {
  const k = new KnownValues(); k.add('ABC', 'abc'.repeat(8))
  const run = btoa('abc'.repeat((128 * 1024) / 4))
  expect(run.length).toBe(128 * 1024)
  const cal = calibrate(), t0 = performance.now()
  const r = oneHitIs(k, run, run)
  const ms = performance.now() - t0
  expect(r).toEqual([1, true]); expect(within(ms, 1500, cal)).toBe(true) // order-of-magnitude bound (timing ruling of 2026-12-17)
})

// Task 1D fix round: a line break inside a stored value matches a line break and at most 256
// blanks of indentation, so the walk over a run of blanks is bounded. Both directions: the
// longest run of letters and digits (where the search starts) on the first line, or on the second.
test('a line break of a stored value matches up to 256 blanks of indentation, not 257', () => {
  const rows: Array<[string, number, boolean]> = []
  for (const anchorFirst of [true, false]) {
    for (const n of [4, 40, 256, 257]) {
      const first = anchorFirst ? fake.alnum(30) : fake.alnum(10), second = anchorFirst ? fake.alnum(10) : fake.alnum(30)
      const k = new KnownValues(); k.add('LINES', first + '\n' + second)
      const t = 'x ' + first + '\n' + ' '.repeat(n) + second + ' y', s = 2, e = t.length - 2
      const hits = k.find(t)
      rows.push([anchorFirst ? 'first' : 'second', n, hits.some((h) => h.start <= s && e <= h.end)])
    }
  }
  expect(rows).toEqual([
    ['first', 4, true], ['first', 40, true], ['first', 256, true], ['first', 257, false],
    ['second', 4, true], ['second', 40, true], ['second', 256, true], ['second', 257, false],
  ])
})

test('after a diff or quote marker the blanks of indentation are bounded the same way', () => {
  const rows: Array<[number, boolean]> = []
  for (const n of [1, 256, 257]) {
    const first = fake.alnum(30), second = fake.alnum(10)
    const k = new KnownValues(); k.add('LINES', first + '\n' + second)
    const t = first + '\n>' + ' '.repeat(n) + second
    rows.push([n, k.find(t).some((h) => h.start === 0 && h.end === t.length)])
  }
  expect(rows).toEqual([[1, true], [256, true], [257, false]])
})

test('a stored value past its step budget is named by overran(), keeps its return type, and the next find starts clean', () => {
  const unit = 'xK7' + '='.repeat(297), k = new KnownValues()
  k.add('LONG', unit.repeat(10) + 'b#c$d%e^')
  k.add('PLAIN', fake.alnum(30))
  const hits = k.find(unit.repeat(2000))
  expect([Array.isArray(hits), k.overran()]).toEqual([true, ['LONG']])
  expect([k.find('nothing here at all').length, k.overran()]).toEqual([0, []])
  expect(stepBudget(1000, 10)).toBe(8 * 1000 + 64 * 10)
})

test('remove drops every value stored under a name and no other', () => {
  const k = new KnownValues()
  const a1 = fake.alnum(40), a2 = fake.alnum(40), b = fake.alnum(40)
  k.add('A', a1)
  k.add('A', a2)
  k.add('B', b)
  // a value stored again under another name keeps its first name
  k.add('C', a1)
  const text = `${a1} ${a2} ${b}`
  expect([k.remove('A'), k.size, k.names(), k.find(text).map((h) => h.name), k.remove('A'), k.remove('C'), k.remove('nobody')]).toEqual([true, 1, ['B'], ['B'], false, false, false])
  // a name added again after its removal is found again, and clear leaves nothing to remove
  k.add('A', a1)
  expect([k.find(text).map((h) => h.name), k.size]).toEqual([['A', 'B'], 2])
  k.clear()
  expect([k.size, k.remove('A'), k.remove('B')]).toEqual([0, false, false])
})

test('remove on a list of 20,000 names reads only the name it drops', { timeoutMs: 60_000 }, () => {
  const k = new KnownValues()
  for (let i = 0; i < 20_000; i++) k.add(`#${i + 1}`, fake.alnum(40))
  const cal = calibrate(), t0 = performance.now()
  for (let i = 0; i < 19_500; i++) k.remove(`#${i + 1}`)
  const ms = performance.now() - t0
  // walking the whole map per name took seconds here, the index takes milliseconds
  expect([k.size, k.names().length, within(ms, 300, cal)]).toEqual([500, 500, true])
})
