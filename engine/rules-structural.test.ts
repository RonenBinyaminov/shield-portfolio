import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { KnownValues } from './known'
import { keyFindings, parseJson, structuralFindings } from './rules-structural'
import { fake } from './samples'
import { scan, type ScanContext } from './scan'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
// What every check here compares: rule ids, spans and lengths, never a value.
const spans = (t: string) => scan(t, CTX).map(f => [f.rule, f.start, f.end])
// The one finding expected: `part` found in `t` at its first place after `from`.
const at = (rule: string, t: string, part: string, from = 0) => {
  const s = t.indexOf(part, from)
  return [[rule, s, s + part.length]]
}
// The brief's checks by place: each finding as its span and the length of its value, and each
// value expected as the span and length of its first place in t. A failure shows numbers only.
const places = (t: string) => scan(t, CTX).map(f => [f.start, f.end, f.value.length])
const placesOf = (t: string, parts: string[]) => parts.map(p => {
  const s = t.indexOf(p)
  return [s, s + p.length, p.length]
})
const BEGIN = (label: string) => '-----BEGIN ' + label + '-----'
const END = (label: string) => '-----END ' + label + '-----'
const BS = '\\'
// n body lines of 64 base64 characters.
const lines = (n: number) => Array.from({ length: n }, () => fake.b64(64))
// A PEM file as a disk holds it: the BEGIN line, n body lines and the END line, each with a line feed.
const pemFile = (label: string, n: number) => `${BEGIN(label)}\n${lines(n).join('\n')}\n${END(label)}\n`
// s cut into lines of `width` characters, joined by `sep`.
const wrap = (s: string, width: number, sep: string) => {
  const out: string[] = []
  for (let k = 0; k < s.length; k += width) out.push(s.slice(k, k + width))
  return out.join(sep)
}

// ---------- the brief ----------

test('a cloudflared cert.pem block is masked by its body, a certificate passes', () => {
  const t = fake.pem('ARGO TUNNEL TOKEN'), c = fake.pem('CERTIFICATE')
  expect(places(t.block)).toEqual(placesOf(t.block, [t.body])); expect(scan(c.block, CTX).length).toBe(0)
  expect(scan(t.block, CTX)[0]!.type === 'Private key (ARGO TUNNEL TOKEN)').toBe(true)
})
test('a documentation sample with a short body passes', () => {
  expect(scan('-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----', CTX).length).toBe(0)
})
test('of a JWT only the signature is masked and no toast is asked for', () => {
  const j = fake.jwt(), t = `Cookie CF_Authorization=${j.token}`, f = scan(t, CTX).filter(x => x.rule === 'jwt')
  expect(f.length).toBe(1); expect(f.map(x => [x.start, x.end, x.value.length])).toEqual(placesOf(t, [j.signature])); expect(f[0]!.notify).toBe(false)
})
test('a tunnel token is found, an eyJ blob with other keys passes', () => {
  const t = fake.tunnelToken(), cursor = btoa(JSON.stringify({ page: 2, cursor: fake.alnum(60) })), u = `cloudflared service install ${t}`
  expect(places(u)).toEqual(placesOf(u, [t])); expect(scan(`next: ${cursor}`, CTX).length).toBe(0)
})
test('a base64-wrapped private key is found', () => {
  const w = btoa(fake.pem('PRIVATE KEY').block), t = `client-key-data: ${w}`; expect(places(t)).toEqual(placesOf(t, [w]))
})

// ---------- the table ----------

test('each rule carries the id, slug, type, tier and notify of its row', () => {
  const k = fake.pem('PRIVATE KEY'), j = fake.jwt()
  const rows = [
    [k.block, 'private-key-block', 'private-key', 'Private key (PRIVATE KEY)', true],
    [`x ${btoa(k.block)}`, 'private-key-wrapped', 'private-key', 'Private key (base64 wrapped)', true],
    [`x ${fake.tunnelToken()}`, 'cloudflare-tunnel-token', 'cloudflare-tunnel-token', 'Cloudflare Tunnel token', true],
    [`x ${j.token}`, 'jwt', 'jwt-signature', 'JWT (signature)', false],
  ] as const
  for (const [t, rule, slug, type, notify] of rows) {
    const f = scan(t, CTX)
    expect(f.map(x => [x.rule, x.slug, x.type, x.tier, x.notify])).toEqual([[rule, slug, type, 'certain', notify]])
    expect(f[0]!.reason.length > 0).toBe(true)
  }
})

// ---------- PEM forms ----------

test('a block with carriage return and line feed breaks is masked by its body', () => {
  const k = fake.pem('RSA PRIVATE KEY'), t = k.block.replace(/\n/g, '\r\n')
  expect(spans(t)).toEqual(at('private-key-block', t, k.body.replace(/\n/g, '\r\n')))
})
test('a block with carriage returns alone as line breaks is masked by its body', () => {
  const k = fake.pem('PRIVATE KEY'), t = k.block.replace(/\n/g, '\r')
  expect(spans(t)).toEqual(at('private-key-block', t, k.body.replace(/\n/g, '\r')))
})
test('a key in a JSON string with backslash-n breaks is masked between its BEGIN and END lines', () => {
  const k = fake.pem('PRIVATE KEY'), esc = (s: string) => s.replace(/\n/g, '\\n')
  const t = `{"type": "service_account", "private_key": "${esc(k.block)}\\n", "client_email": "a@b.iam.gserviceaccount.com"}`
  expect(spans(t)).toEqual(at('private-key-block', t, esc(k.body)))
})
test('a block with every line indented (YAML) is masked from the line after BEGIN to the end of its last body line', () => {
  const k = fake.pem('EC PRIVATE KEY'), ind = (s: string) => s.replace(/\n/g, '\n    ')
  const t = `tls:\n  key: |\n    ${ind(k.block)}\n  other: 1`
  expect(spans(t)).toEqual(at('private-key-block', t, '    ' + ind(k.body)))
})
test('a block with RFC 1421 header lines is masked from the first header to the end of the body', () => {
  const k = fake.pem('RSA PRIVATE KEY'), head = `Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,${fake.hex(32).toUpperCase()}\n\n`
  const t = `${BEGIN('RSA PRIVATE KEY')}\n${head}${k.body}\n${END('RSA PRIVATE KEY')}`
  expect(spans(t)).toEqual(at('private-key-block', t, head + k.body))
})
test('a PGP private key block with armor headers and a checksum is masked from its first header to its checksum', () => {
  const body = lines(3).join('\n'), head = 'Version: GnuPG v2\nComment: test key\n\n', sum = '=' + fake.b64(4)
  const t = `${BEGIN('PGP PRIVATE KEY BLOCK')}\n${head}${body}\n${sum}\n${END('PGP PRIVATE KEY BLOCK')}\n`
  expect(spans(t)).toEqual(at('private-key-block', t, `${head}${body}\n${sum}`))
})
test('an open block with no END line is masked to the end of its base64 lines', () => {
  const k = fake.pem('PRIVATE KEY'), t = `here:\n${BEGIN('PRIVATE KEY')}\n${k.body}\n\nthanks for the help\n`
  expect(spans(t)).toEqual(at('private-key-block', t, k.body))
  const u = `${BEGIN('PRIVATE KEY')}\n${k.body}\nThanks for the help`
  expect(spans(u)).toEqual(at('private-key-block', u, k.body))
})
test('of a certificate and then a private key only the key body is a finding', () => {
  const c = fake.pem('CERTIFICATE'), k = fake.pem('PRIVATE KEY'), t = `${c.block}\n${k.block}\n`
  expect(spans(t)).toEqual(at('private-key-block', t, k.body))
})
test('64 base64 characters are counted without white space and without backslash-n', () => {
  const a = fake.b64(32), b = fake.b64(32)
  const block = (body: string) => `"${BEGIN('PRIVATE KEY')}\\n${body}\\n${END('PRIVATE KEY')}"`
  expect(scan(block(`${a}\\n  ${b.slice(1)}`), CTX).length).toBe(0)
  const t = block(`${a}\\n  ${b}`)
  expect(spans(t)).toEqual(at('private-key-block', t, `${a}\\n  ${b}`))
})
test('a block flattened to one line, with spaces or with nothing between its parts, is masked between its dashes', () => {
  const k = fake.pem('OPENSSH PRIVATE KEY'), flat = k.body.replace(/\n/g, ' ')
  const t = `KEY="${BEGIN('OPENSSH PRIVATE KEY')} ${flat} ${END('OPENSSH PRIVATE KEY')}"`
  expect(spans(t)).toEqual(at('private-key-block', t, ` ${flat} `))
  const glued = k.body.replace(/\n/g, ''), u = `KEY=${BEGIN('PRIVATE KEY')}${glued}${END('PRIVATE KEY')}`
  expect(spans(u)).toEqual(at('private-key-block', u, glued))
})
test('public blocks pass', () => {
  for (const label of ['PUBLIC KEY', 'RSA PUBLIC KEY', 'CERTIFICATE REQUEST', 'X509 CRL', 'PGP PUBLIC KEY BLOCK', 'TRUSTED CERTIFICATE']) {
    expect(scan(fake.pem(label).block, CTX).length).toBe(0)
  }
})
test('a label is shown only when it is capitals, digits and spaces of at most 40 characters', () => {
  for (const [label, type] of [['ENCRYPTED PRIVATE KEY', 'Private key (ENCRYPTED PRIVATE KEY)'], ['my key', 'Private key'], ['A'.repeat(41), 'Private key'], ['KEY<b>', 'Private key']] as const) {
    const k = fake.pem(label), f = scan(k.block, CTX)
    expect([label.length, f.length, f[0]?.type === type]).toEqual([label.length, 1, true]); expect(f[0]!.type.includes(k.body.slice(0, 6))).toBe(false)
  }
})

// ---------- closed blocks as a whole ----------

type Shaped = { t: string; mid: string }
// Lines with a prefix each: what lies between the BEGIN line and the END line is the prefixed body.
const prefixed = (p: string, l: string, ls: string[]): Shaped => {
  const mid = ls.map(x => p + x).join('\n')
  return { mid, t: `On Monday you wrote:\n${p}${BEGIN(l)}\n${mid}\n${p}${END(l)}\n` }
}
// Each shape lays out a block of label l and body lines ls. mid is the part from the line break
// after the BEGIN line to the line break before the END line, or between the dashes when the
// block has no line break.
const SHAPES: Array<[string, (l: string, ls: string[]) => Shaped]> = [
  ['git diff of a removed key file', (l, ls) => {
    const mid = ls.map(x => '-' + x).join('\n')
    return { mid, t: `diff --git a/k.pem b/k.pem\ndeleted file mode 100644\n--- a/k.pem\n+++ /dev/null\n@@ -1,8 +0,0 @@\n-${BEGIN(l)}\n${mid}\n-${END(l)}\n` }
  }],
  ['quoted mail', (l, ls) => prefixed('> ', l, ls)],
  ['comment lines', (l, ls) => prefixed('# ', l, ls)],
  ['grep output', (l, ls) => {
    const mid = ls.map((x, k) => `key.pem:${k + 2}:${x}`).join('\n')
    return { mid, t: `key.pem:1:${BEGIN(l)}\n${mid}\nkey.pem:${ls.length + 2}:${END(l)}\n` }
  }],
  ['string literals joined with +', (l, ls) => {
    const mid = `" +\n` + ls.map(x => `  "${x}${BS}n" +`).join('\n')
    return { mid, t: `const key =\n  "${BEGIN(l)}${BS}n${mid}\n  "${END(l)}${BS}n";\n` }
  }],
  ['a JSON array of lines', (l, ls) => {
    const mid = `", ` + ls.map(x => `"${x}"`).join(', ') + `, "`
    return { mid, t: `{"key": ["${BEGIN(l)}${mid}${END(l)}"]}` }
  }],
  ['a JSON array of lines, one per line', (l, ls) => {
    const mid = ls.map(x => `  "${x}",`).join('\n')
    return { mid, t: `[\n  "${BEGIN(l)}",\n${mid}\n  "${END(l)}"\n]` }
  }],
  ['a table with pipes', (l, ls) => {
    const mid = ls.map(x => `| | ${x} |`).join('\n')
    return { mid, t: `| file | value |\n|---|---|\n| key.pem | ${BEGIN(l)} |\n${mid}\n| | ${END(l)} |\n` }
  }],
  ['a JSON string with + written as backslash-u-002B', (l, ls) => {
    const mid = ls.map(x => x.replace(/\+/g, `${BS}u002B`)).join(`${BS}n`)
    return { mid, t: `{"private_key": "${BEGIN(l)}${BS}n${mid}${BS}n${END(l)}${BS}n"}` }
  }],
  ['double-escaped line breaks', (l, ls) => {
    const br = `${BS}${BS}n`, mid = ls.join(br)
    return { mid, t: `{"v": "{${BS}"private_key${BS}": ${BS}"${BEGIN(l)}${br}${mid}${br}${END(l)}${br}${BS}"}"}` }
  }],
  ['one stray line in the middle', (l, ls) => {
    const mid = [...ls.slice(0, 3), '(lines 4 to 20 cut here)', ...ls.slice(3)].join('\n')
    return { mid, t: `${BEGIN(l)}\n${mid}\n${END(l)}\n` }
  }],
]
// Six body lines, the first with a + in it.
const shapedLines = () => {
  const ls = lines(6)
  ls[0] = '+' + ls[0]!.slice(1)
  return ls
}

test('a closed block is one finding from the line after BEGIN to the line before END, whatever its lines carry', () => {
  for (const [name, shape] of SHAPES) {
    const { t, mid } = shape('PRIVATE KEY', shapedLines())
    expect([name, spans(t)]).toEqual([name, at('private-key-block', t, mid)])
  }
})
test('a certificate in each of those shapes gives nothing', () => {
  for (const [name, shape] of SHAPES) expect([name, scan(shape('CERTIFICATE', shapedLines()).t, CTX).length]).toEqual([name, 0])
})
test('a closed block whose body or last line shares the BEGIN or END line is masked up to the dashes', () => {
  const ls = lines(3), glued = `${BEGIN('PRIVATE KEY')}${ls[0]}\n${ls[1]}\n${ls[2]}${END('PRIVATE KEY')}\n`
  expect(spans(glued)).toEqual(at('private-key-block', glued, ls.join('\n')))
  const spaced = `${BEGIN('PRIVATE KEY')} ${ls[0]}\n${ls[1]}\n${ls[2]}\n${END('PRIVATE KEY')}\n`
  expect(spans(spaced)).toEqual(at('private-key-block', spaced, ` ${ls.join('\n')}`))
})
test('BEGIN of one label and END of another is an open block', () => {
  const ls = lines(3), t = `${BEGIN('PRIVATE KEY')}\n${ls[0]}\n> stray\n${ls[1]}\n${END('RSA PRIVATE KEY')}\n`
  expect(spans(t)).toEqual(at('private-key-block', t, ls[0]!))
})

// ---------- open blocks ----------

test('an open block ends before a line with = inside it, and a line with = padding at its end is its last', () => {
  const body = lines(3).join('\n'), t = `${BEGIN('PRIVATE KEY')}\n${body}\nPORT=8080\n`
  expect(spans(t)).toEqual(at('private-key-block', t, body))
  const padded = `${body.slice(0, -2)}==`, u = `${BEGIN('PRIVATE KEY')}\n${padded}\nQUJDRA\n`
  expect(spans(u)).toEqual(at('private-key-block', u, padded))
})
test('an empty line or header lines right after BEGIN do not end an open block', () => {
  const body = lines(3).join('\n'), t = `${BEGIN('PGP PRIVATE KEY BLOCK')}\n\n${body}\n`
  expect(spans(t)).toEqual(at('private-key-block', t, body))
  const head = 'Version: GnuPG v2\nComment: test key\n\n', u = `${BEGIN('PGP PRIVATE KEY BLOCK')}\n${head}${body}\n=${fake.b64(4)}\n`
  expect(spans(u)).toEqual(at('private-key-block', u, head + body))
})
test('an open block in a JSON string runs to the closing quote', () => {
  const mid = lines(3).join(BS + 'n'), t = `{"k": "${BEGIN('PRIVATE KEY')}${BS}n${mid}"}`
  expect(spans(t)).toEqual(at('private-key-block', t, mid))
})

// ---------- an open block printed with a prefix on each line ----------

// A key as a tool prints it and cuts it before its END line: the BEGIN line and the body lines ls,
// with pre(line number) in front of each. mid is the span the finding must have: from the first
// line after the BEGIN line, its prefix inside, to the end of the last body line.
type Printed = { t: string; mid: string }
const printed = (label: string, ls: string[], pre: (n: number) => string): Printed => {
  const shown = [BEGIN(label), ...ls].map((x, i) => pre(i + 1) + x)
  return { t: `${shown.join('\n')}\n`, mid: shown.slice(1).join('\n') }
}
const BLAME = fake.hex(8)
// Twelve body lines, so every numbered form runs past line 9 and its number grows by a digit.
const CUT: Array<[string, (n: number) => string]> = [
  ['the Read tool, number and tab', (n) => `${n}\t`],
  ['the Read tool, padded number and tab', (n) => `${String(n).padStart(6, ' ')}\t`],
  ['the Read tool, arrow form', (n) => `${String(n).padStart(5, ' ')}\u2192`],
  ['Grep -n -A', (n) => (n === 1 ? `${n}:` : `${n}-`)],
  ['Grep -n -A with the file name', (n) => (n === 1 ? `certs/server.key:${n}:` : `certs/server.key-${n}-`)],
  ['Grep -A with the file name and no number', (n) => (n === 1 ? 'certs/server.key:' : 'certs/server.key-')],
  ['Select-String -Context', (n) => (n === 1 ? `> certs${BS}server.key:${n}:` : `  certs${BS}server.key:${n}:`)],
  ['cat -n | head', (n) => `${String(n).padStart(6, ' ')}\t`],
  ['git blame', (n) => `${BLAME} (dev 2026-12-01 ${String(n).padStart(2, ' ')}) `],
  ['a removed key in a diff', () => '-'],
  ['a Markdown quote', () => '> '],
]

test('a key printed with a prefix on each line and cut before its END line is masked from its first body line', () => {
  for (const [name, pre] of CUT) {
    const p = printed('PRIVATE KEY', lines(12), pre)
    expect([name, spans(p.t)]).toEqual([name, at('private-key-block', p.t, p.mid)])
  }
})
test('header lines after a prefixed BEGIN line take the same prefix', () => {
  const head = ['Proc-Type: 4,ENCRYPTED', `DEK-Info: AES-128-CBC,${fake.hex(32).toUpperCase()}`, '']
  for (const [name, pre] of CUT) {
    const p = printed('RSA PRIVATE KEY', [...head, ...lines(9)], pre)
    expect([name, spans(p.t)]).toEqual([name, at('private-key-block', p.t, p.mid)])
  }
})
test('one body line of 64 characters with a prefix, cut before its END line, is masked', () => {
  const p = printed('PRIVATE KEY', lines(1), (n) => `${n}\t`)
  expect(spans(p.t)).toEqual(at('private-key-block', p.t, p.mid))
})
test('a line whose prefix differs from the BEGIN line ends the body', () => {
  const ls = lines(3), t = `key.pem:1:${BEGIN('PRIVATE KEY')}\nkey.pem:2:${ls[0]}\nkey.pem:3:${ls[1]}\nother.pem:4:${ls[2]}\n`
  expect(spans(t)).toEqual(at('private-key-block', t, `key.pem:2:${ls[0]}\nkey.pem:3:${ls[1]}`))
})
test('the controls: head with no prefix is masked, a BEGIN line alone in a grep or a diff and a printed certificate give nothing', () => {
  const p = printed('PRIVATE KEY', lines(4), () => '')
  expect(spans(p.t)).toEqual(at('private-key-block', p.t, p.mid))
  const grep = `docs/tls.md:12:${BEGIN('PRIVATE KEY')}\ndocs/tls.md:40:the key starts with ${BEGIN('RSA PRIVATE KEY')} and is 27 lines\nsrc/pem.ts:3:const HEAD = '${BEGIN('PRIVATE KEY')}'\n`
  const diff = `@@ -1,3 +1,3 @@\n-${BEGIN('RSA PRIVATE KEY')}\n+${BEGIN('PRIVATE KEY')}\n context line one\n context line two\n`
  expect([spans(grep), spans(diff)]).toEqual([[], []])
  // only the structural rule is asked: a keyword rule may read `server.key:12:` and a drawn line as a key
  for (const [name, pre] of CUT) expect([name, structuralFindings(printed('CERTIFICATE', lines(12), pre).t).length]).toEqual([name, 0])
})

// ---------- second round: a key in a literal, a diff of a rotated key, a long path ----------

// The rules and the share of body lines the key source (KEYS) leaves in t.
const keysIn = (t: string, ls: readonly string[]): [string[], number] => {
  const f = keyFindings(t), covered = (l: string) => f.some((x) => x.start <= t.indexOf(l) && t.indexOf(l) + l.length <= x.end)
  return [f.map((x) => x.rule), ls.filter((l) => !covered(l)).length]
}
// A key in a template literal: its BEGIN line holds code before the dashes.
const literal = (ls: readonly string[], cut: boolean) => [`const KEY = \`${BEGIN('PRIVATE KEY')}`, ...ls, ...(cut ? [] : [`${END('PRIVATE KEY')}\``, 'export default KEY'])]
// Grep -n with context: the match line takes `:` after its number, a context line `-`.
const grepped = (shown: readonly string[], file: string, match = 0) => shown.map((l, i) => {
  const sign = i === match ? ':' : '-'
  return `${file === '' ? '' : file + sign}${i + 3}${sign}${l}`
}).join('\n') + '\n'
const LONG_PATH = 'D:/' + Array.from({ length: 17 }, (_, k) => `folder${k}`).join('/') + '/keys/server.key'

test('a key in a template literal printed by Grep with context is masked under KEYS, whole or cut, with and without the file name', () => {
  for (const file of ['src/key.ts', '']) {
    for (const cut of [false, true]) {
      const ls = lines(6), name = `${file === '' ? 'no file name' : 'file name'}, ${cut ? 'cut' : 'whole'}`
      const t = grepped(literal(ls, cut), file)
      expect([name, keysIn(t, ls)]).toEqual([name, [['private-key-block'], 0]])
    }
  }
})
test('a key in a template literal printed by Grep with context and cut is masked in typed text too', () => {
  const ls = lines(6), t = grepped(literal(ls, true), 'src/key.ts'), f = structuralFindings(t)
  expect([f.map((x) => x.rule), ls.every((l) => f.some((x) => x.start <= t.indexOf(l) && t.indexOf(l) + l.length <= x.end))]).toEqual([['private-key-block'], true])
})
test('a git diff of a rotated key is masked under KEYS, old and new body, whole and cut by head', () => {
  const old = lines(4), now = lines(4)
  const diff = [` ${BEGIN('PRIVATE KEY')}`, ...old.map((l) => '-' + l), ...now.map((l) => '+' + l), ` ${END('PRIVATE KEY')}`]
  const whole = `@@ -1,6 +1,6 @@\n${diff.join('\n')}\n`, cut = `@@ -1,6 +1,6 @@\n${diff.slice(0, -1).join('\n')}\n`
  expect([keysIn(whole, [...old, ...now]), keysIn(cut, [...old, ...now])]).toEqual([[['private-key-block'], 0], [['private-key-block'], 0]])
  expect(structuralFindings(cut).map((x) => x.rule)).toEqual(['private-key-block'])
})
test('a path of 150 characters before each line is read, whole under KEYS and cut in typed text', () => {
  const ls = lines(6), shown = [BEGIN('PRIVATE KEY'), ...ls, END('PRIVATE KEY')]
  const whole = shown.map((l, i) => `${LONG_PATH}:${i + 1}:${l}`).join('\n') + '\n', cut = shown.slice(0, -1).map((l, i) => `${LONG_PATH}:${i + 1}:${l}`).join('\n') + '\n'
  expect([LONG_PATH.length >= 150, keysIn(whole, ls), keysIn(cut, ls), structuralFindings(cut).map((x) => x.rule)]).toEqual([true, [['private-key-block'], 0], [['private-key-block'], 0], ['private-key-block']])
})
test('an indented key with a Proc-Type header, cut before its END line, is masked under KEYS', () => {
  const ls = lines(6), head = ['Proc-Type: 4,ENCRYPTED', `DEK-Info: AES-128-CBC,${fake.hex(32).toUpperCase()}`, '']
  for (const ind of ['    ', ' ', '\t']) {
    const t = `key: |\n${[BEGIN('RSA PRIVATE KEY'), ...head, ...ls].map((l) => (l === '' ? '' : ind + l)).join('\n')}\n`
    expect([JSON.stringify(ind), keysIn(t, ls)]).toEqual([JSON.stringify(ind), [['private-key-block'], 0]])
  }
})
test('the typed door reads plainly first: a BEGIN prefix the body lines take only by chance loses no body line', () => {
  const L = 'PRIVATE KEY'
  const rows: Array<[string, string, string[]]> = []
  const digit = ['7' + fake.b64(63), 'Q' + fake.b64(63), 'M' + fake.b64(63)]
  rows.push(['a digit before BEGIN, a digit first', `1${BEGIN(L)}\n${digit.join('\n')}\n`, digit])
  const plus = ['+' + fake.b64(63), 'Q' + fake.b64(63), 'M' + fake.b64(63)]
  rows.push(['+ before BEGIN, + first', `+${BEGIN(L)}\n${plus.join('\n')}\n`, plus])
  const blank = [' ' + fake.b64(64), fake.b64(64), fake.b64(64)]
  rows.push(['> before BEGIN, a blank first', `>${BEGIN(L)}\n${blank.join('\n')}\n`, blank])
  const x = ['x' + fake.b64(63), 'Q' + fake.b64(63), 'M' + fake.b64(63)]
  rows.push(['a letter before BEGIN, the letter first', `x${BEGIN(L)}\n${x.join('\n')}\n`, x])
  for (const [name, t, ls] of rows) {
    const s = t.indexOf(ls[0]!.trimStart()), e = t.indexOf(ls[2]!) + ls[2]!.length
    expect([name, spans(t)]).toEqual([name, [['private-key-block', s, e]]])
  }
})
test('under KEYS prose, code, words and a certificate between armor lines, printed the same ways, give nothing', () => {
  const words = Array.from({ length: 12 }, (_, k) => `word${k}x`).join(' ')
  const bodies = [
    'Paste the key itself here: base64 text, 64 characters a line, as the tool wrote it.',
    `function strip(pem) {\n  return atob(pem.replace(HEAD, '').replace(/\\s+/g, ''))\n}`,
    `${words}\n${words}`,
  ]
  for (const [k, body] of bodies.entries()) {
    const shown = [BEGIN('PRIVATE KEY'), ...body.split('\n'), END('PRIVATE KEY')]
    for (const t of [shown.join('\n'), grepped(shown, 'notes.md'), shown.map((l) => '> ' + l).join('\n'), shown.map((l, i) => `${i + 1}\t${l}`).join('\n')]) expect([k, keyFindings(t).length]).toEqual([k, 0])
  }
  const cert = lines(6), shown = [BEGIN('CERTIFICATE'), ...cert, END('CERTIFICATE')]
  for (const t of [grepped(literal(cert, false).map((l) => l.replace('PRIVATE KEY', 'CERTIFICATE')), 'src/c.ts'), `@@ -1 +1 @@\n${shown.map((l, i) => (i === 0 || i === 7 ? ' ' : '-') + l).join('\n')}`, shown.map((l) => `${LONG_PATH}:1:${l}`).join('\n')]) {
    // the structural rule alone: a keyword rule may read `server.key:1:` and a drawn line as a key
    expect([keyFindings(t).length, structuralFindings(t).length]).toEqual([0, 0])
  }
})
test('under KEYS a label in any letter case that holds PRIVATE KEY or SECRET KEY, or an OpenVPN key, is a real key', () => {
  for (const label of ['private key', 'PGP SECRET KEY BLOCK', 'OpenVPN tls-crypt-v2 client key', 'OPENVPN STATIC KEY V1']) {
    const ls = lines(3)
    expect([label, keysIn(`${BEGIN(label)}\n${ls.join('\n')}\n${END(label)}\n`, ls)]).toEqual([label, [['private-key-block'], 0]])
  }
})
test('under KEYS a body of words and digits shorter than 16 between key armor lines is no key', () => {
  const words = Array.from({ length: 14 }, (_, k) => `alpha${k}beta`).join(' ')
  expect(keyFindings(`${BEGIN('PRIVATE KEY')}\n${words}\n${words}\n${END('PRIVATE KEY')}\n`).length).toBe(0)
  // a key pasted on one line, runs of 64 with blanks between, is still one
  const ls = lines(4)
  expect(keysIn(`${BEGIN('PRIVATE KEY')} ${ls.join(' ')} ${END('PRIVATE KEY')}`, ls)).toEqual([['private-key-block'], 0])
})

// Third round: the short last line of a key, wherever it stands in the span.
// A key's body: lines of 64, then a last line of `last` characters, with or without padding.
const keyBody = (last: number, pad: boolean) => [...lines(3), fake.b64(last) + (pad ? '==' : '')]
const rotated = (old: string[], now: string[]) =>
  `@@ -1,6 +1,6 @@\n ${BEGIN('PRIVATE KEY')}\n${old.map((l) => '-' + l).join('\n')}\n${now.map((l) => '+' + l).join('\n')}\n ${END('PRIVATE KEY')}\n`
test('under KEYS a diff of a rotated key whose old body ends in a short line is masked, also when only the last line changed', () => {
  for (const last of [4, 8, 12, 15]) {
    for (const pad of [false, true]) {
      const name = `last ${last}${pad ? ' with padding' : ''}`, old = keyBody(last, pad), now = keyBody(last, pad)
      const same = old.slice(0, -1), lastOnly = `@@ -4,2 +4,2 @@\n ${BEGIN('PRIVATE KEY')}\n${same.map((l) => ' ' + l).join('\n')}\n-${old[old.length - 1]}\n+${now[now.length - 1]}\n ${END('PRIVATE KEY')}\n`
      expect([name, keysIn(rotated(old, now), [...old, ...now]), keysIn(lastOnly, [...same, old[old.length - 1]!, now[now.length - 1]!]), keysIn(`${BEGIN('PRIVATE KEY')}\n${old.join('\n')}\n${END('PRIVATE KEY')}\n`, old)])
        .toEqual([name, [['private-key-block'], 0], [['private-key-block'], 0], [['private-key-block'], 0]])
    }
  }
})
test('under KEYS prose between key armor lines stays no key, also in a diff', () => {
  const prose = ['Paste your key here as it was given', 'then save the file and restart the agent']
  const shown = [BEGIN('PRIVATE KEY'), ...prose, END('PRIVATE KEY')]
  const diff = `@@ -1,4 +1,4 @@\n ${shown[0]}\n-${prose[0]}\n+${prose[1]}\n ${shown[3]}\n`
  const short = `${BEGIN('PRIVATE KEY')}\n${fake.b64(64)}\nshort words\n${fake.b64(64)}\n${END('PRIVATE KEY')}\n`
  expect([keyFindings(shown.join('\n')).length, keyFindings(diff).length, keyFindings(short).length]).toEqual([0, 0, 0])
})

// ---------- JWT ----------

test('a bearer JWT gives exactly one finding, the signature', () => {
  const j = fake.jwt(), t = `Authorization: Bearer ${j.token}`
  expect(spans(t)).toEqual(at('jwt', t, j.signature, t.indexOf(j.head)))
})
test('the jwt candidate covers the whole token', () => {
  const j = fake.jwt(), t = `x ${j.token} y`, s = t.indexOf(j.token)
  expect(structuralFindings(t).map(c => [c.rule, c.start, c.end, c.cover])).toEqual([['jwt', s + j.head.length + 1, s + j.token.length, [s, s + j.token.length]]])
})
test('a JWT with two parts or an empty third part gives no finding', () => {
  const j = fake.jwt()
  expect(scan(`t ${j.head}`, CTX).length).toBe(0); expect(scan(`t ${j.head}.`, CTX).length).toBe(0); expect(scan(`t ${j.head}. next`, CTX).length).toBe(0)
})
test('a JWT third part of 15 characters gives no finding, one of 16 is masked', () => {
  const j = fake.jwt()
  expect(scan(`t ${j.head}.${j.signature.slice(0, 15)} x`, CTX).length).toBe(0)
  const sig = j.signature.slice(0, 16), t = `t ${j.head}.${sig} x`
  expect(spans(t)).toEqual(at('jwt', t, sig, t.indexOf(j.head)))
})
test('a JWT at the end of a sentence or in a URL path is masked by its signature only', () => {
  const j = fake.jwt()
  for (const t of [`the token is ${j.token}.`, `https://example.com/verify/${j.token}/done`, `"a\\n${j.token}"`]) {
    expect(spans(t)).toEqual(at('jwt', t, j.signature, t.indexOf(j.head)))
  }
})
test('a JWT after a percent escape or a plus sign is masked by its signature', () => {
  const j = fake.jwt()
  for (const t of [`https://x.example/cb?next=%2Fapi%3Ftoken%3D${j.token}`, `Authorization%3A%20Bearer%20${j.token}`, `q=%22${j.token}%22`, `echo Bearer+${j.token}`]) {
    expect(spans(t)).toEqual(at('jwt', t, j.signature, t.indexOf(j.head)))
  }
})
test('a JWT followed by a dot and more, or with a fourth part, is masked by its third part and covered by its first three', () => {
  const j = fake.jwt()
  for (const tail of ['.txt', '.Then', `.${fake.b64url(20)}`]) {
    const t = `see ${j.token}${tail} now`, s = t.indexOf(j.token)
    expect([tail.length, spans(t)]).toEqual([tail.length, at('jwt', t, j.signature, s)])
    expect([tail.length, structuralFindings(t).map(c => [c.rule, c.cover])]).toEqual([tail.length, [['jwt', [s, s + j.token.length]]]])
  }
})
test('a slot candidate that claims exactly the JWT is dropped and only the signature is a finding', () => {
  const j = fake.jwt()
  for (const t of [`X-Auth-Token: ${j.token}`, `Cookie: session=${j.token}`, `https://x.example/a?access_token=${j.token}`, `wss://x.example/ws?header_Authorization=Bearer+${j.token}`]) {
    expect(spans(t)).toEqual(at('jwt', t, j.signature, t.indexOf(j.head)))
  }
})
test('a JWT whose third part is one character that folds to more gives no finding and does not throw', () => {
  const j = fake.jwt()
  // U+00BD folds to 1, a fraction slash and 2. U+2100 folds to a/c. U+2488 folds to 1 and a full stop.
  for (const ch of ['\u00BD', '\u2100', '\u2488']) {
    const cp = ch.codePointAt(0)
    let n = -1
    try {
      n = scan(`x ${j.head}.${ch} y`, CTX).length
    } catch {
      n = -2
    }
    expect([cp, n]).toEqual([cp, 0])
  }
})
test('20,000 random mixtures of JWT pieces and characters that fold to more never throw', () => {
  const j = fake.jwt()
  const pieces = [j.head, j.head + '.', j.signature, j.signature.slice(0, 5), 'eyJ', '.', '\u00BD', '\u2100', '\u2488', '\uFB01', '\u200B', '\uFF0E',
    ' ', '\n', '+', '/', '=', '%3D', BS + 'n', 'Bearer ']
  const pick = (n: number) => Math.floor(Math.random() * n)
  let throws = 0, first: number[] = []
  for (let r = 0; r < 20_000; r++) {
    const picks = Array.from({ length: 1 + pick(8) }, () => pick(pieces.length))
    try {
      scan(picks.map(p => pieces[p]).join(''), CTX)
    } catch {
      throws++
      if (first.length === 0) first = picks
    }
  }
  expect({ throws, first }).toEqual({ throws: 0, first: [] })
})

// ---------- tunnel token ----------

test('a tunnel token in the URL alphabet without padding is found', () => {
  const t = fake.tunnelToken().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''), raw = `--token ${t} --x`
  expect(spans(raw)).toEqual(at('cloudflare-tunnel-token', raw, t))
})
test('a tunnel token after a percent escape, and one followed by a dot and a word, are found', () => {
  const k = fake.tunnelToken()
  for (const t of [`https://x.example/run?next=%2Fsetup%3Ftoken%3D${k}`, `token ${k}.Then run it`]) {
    expect(spans(t)).toEqual(at('cloudflare-tunnel-token', t, k))
  }
})
test('an eyJ run that does not decode to JSON, and one longer than 4096 characters, give no finding', () => {
  expect(scan(`x eyJ${'QUJD'.repeat(30)}`, CTX).length).toBe(0)
  const long = btoa(JSON.stringify({ a: fake.hex(32), t: fake.uuid(), s: fake.b64(44), pad: fake.alnum(3100) }))
  expect(long.length > 4096).toBe(true); expect(scan(`x ${long}`, CTX).length).toBe(0)
})
test('a tunnel token needs a, s and t as strings and s of 16 or more characters', () => {
  const objects = [{ a: 1, s: 2, t: 3 }, { a: 1, s: 2, t: 3, pad: fake.alnum(40) }, { a: fake.hex(32), s: fake.alnum(15), t: fake.uuid() }, { a: [], s: fake.alnum(44), t: fake.uuid() }]
  objects.forEach((o, k) => expect([k, scan(`x ${btoa(JSON.stringify(o))} y`, CTX).length]).toEqual([k, 0]))
})
// A tunnel-shaped JSON text of exactly `bytes` bytes: a and t of two characters, s fills the rest.
const tunnelOf = (bytes: number) => JSON.stringify({ a: fake.hex(2), s: fake.alnum(bytes - 26), t: fake.hex(2) })
test('a tunnel token run of 59 characters passes, of 60 is found, of 4,096 is found and of 4,097 passes', () => {
  const short = btoa(tunnelOf(44)).replace(/=+$/, ''), min = btoa(tunnelOf(45)), max = btoa(tunnelOf(3072)), over = max + 'A'
  expect([short.length, min.length, max.length, over.length]).toEqual([59, 60, 4096, 4097])
  for (const [run, n] of [[short, 0], [min, 1], [max, 1], [over, 0]] as const) {
    expect([run.length, scan(`x ${run} y`, CTX).length]).toEqual([run.length, n])
  }
})

// ---------- wrapped key ----------

test('a base64-wrapped certificate and a wrapped short sample pass', () => {
  expect(scan(`client-certificate-data: ${btoa(fake.pem('CERTIFICATE').block)}`, CTX).length).toBe(0)
  expect(scan(`x ${btoa('-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----\n')}`, CTX).length).toBe(0)
})
test('a wrapped key longer than 64 KB is found as one run', () => {
  const body = Array(1100).fill(fake.b64(64)).join('\n'), w = btoa(`${BEGIN('PRIVATE KEY')}\n${body}\n${END('PRIVATE KEY')}\n`)
  const t = `key: ${w}\nnext: 1`
  expect(w.length > 65536).toBe(true); expect(spans(t)).toEqual(at('private-key-wrapped', t, w))
})
test('a wrapped key split over lines is found with every line of it in the span', () => {
  const w = btoa(pemFile('PRIVATE KEY', 25))
  const forms = [wrap(w, 76, '\n'), wrap(w, 64, '\r\n'), wrap(w, 76, BS + 'n'), wrap(w, 64, '\n    ')]
  const texts = [`$ base64 key.pem\n${forms[0]}\n$ ls\n`, `key.b64:\r\n${forms[1]}\r\n`, `{"key": "${forms[2]}"}`, `tls:\n  key: |\n    ${forms[3]}\n  other: 1\n`]
  texts.forEach((t, k) => expect([k, spans(t)]).toEqual([k, at('private-key-wrapped', t, forms[k]!)]))
})
test('lines of 32 hex IDs right after a wrapped key are not in its span', () => {
  let pem = pemFile('PRIVATE KEY', 25)
  while (pem.length % 3 !== 0) pem += '\n' // no padding, so the walk goes on into the hex lines
  const w = wrap(btoa(pem), 76, '\n'), t = `${w}\n${fake.hex(32)}\n${fake.hex(32)}\n`
  expect(spans(t)).toEqual(at('private-key-wrapped', t, w))
})
test('a wrapped bundle with the certificate first is found, a wrapped certificate alone is not', () => {
  const bundle = btoa(pemFile('CERTIFICATE', 10) + pemFile('PRIVATE KEY', 25))
  for (const w of [bundle, wrap(bundle, 76, '\n')]) {
    const t = `ca: ${w}\n`
    expect([w.length, spans(t)]).toEqual([w.length, at('private-key-wrapped', t, w)])
  }
  const cert = btoa(pemFile('CERTIFICATE', 20))
  for (const w of [cert, wrap(cert, 76, '\n')]) expect([w.length, scan(`ca: ${w}\n`, CTX).length]).toEqual([w.length, 0])
})

// ---------- speed ----------

// The bound is an order of magnitude (constraints: timing assertions). The 300 ms budget is measured apart.
test('one megabyte of each structural keyword and of block and token shapes scans in under 1,500 ms', { timeoutMs: 30_000 }, () => {
  const mb = (unit: string) => unit.repeat(Math.ceil(1_000_000 / unit.length))
  const inputs: Array<[string, number]> = [
    [mb('eyJ'), 0], [mb('-----BEGIN '), 0], [mb('eyJ.eyJ.'), 0], ['eyJ' + mb('QUJD'), 0], [mb('LS0tLS1CRUdJTi'), 0],
    [mb('-----BEGIN X-----\nAB CD\n'), 0], [mb('-----BEGIN X-----\nProc-Type: 4\n'), 0],
    [mb('LS0tLS1CRUdJTiAg\n'), 0], [mb('-----BEGIN X-----\nAB\n-----END X-----\n'), 0], [mb('-----BEGIN X-----\n') + END('X'), 0],
    ['-----BEGIN X-----\n' + mb('QUJD\n'), 1], [mb('eyJ' + 'A'.repeat(57) + ' '), 0],
  ]
  inputs.forEach(([big, want], i) => {
    const cal = calibrate(), t0 = performance.now(), n = scan(big, CTX).length, ms = performance.now() - t0
    expect([i, n, within(ms, 1500, cal)]).toEqual([i, want, true])
  })
})

// ---------- final review: public PEM labels, the closed list of shown labels, any parse error ----------

test('a label that holds PUBLIC KEY or CERTIFICATE and not PRIVATE is public, in any letter case', () => {
  for (const label of ['OPENSSH PUBLIC KEY', 'ECDSA PUBLIC KEY', 'ED25519 PUBLIC KEY', 'CERTIFICATE CHAIN', 'TLS CERTIFICATE', 'X509 CERTIFICATE REQUEST', 'certificate']) {
    expect([label, scan(pemFile(label, 12), CTX).length]).toEqual([label, 0])
  }
  for (const label of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'CERTIFICATE PRIVATE KEY']) {
    expect([label, scan(pemFile(label, 12), CTX).map(f => f.rule)]).toEqual([label, ['private-key-block']])
  }
})
test('the type names a label only from the closed list, any other label gives Private key', () => {
  const listed = ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'PGP PRIVATE KEY BLOCK', 'ARGO TUNNEL TOKEN']
  for (const label of listed) {
    const f = scan(pemFile(label, 12), CTX)
    expect([label, f.length, f[0]?.type === `Private key (${label})`]).toEqual([label, 1, true])
  }
  for (const label of ['CERTIFICATE PRIVATE KEY', 'SECRET', 'MY OWN KEY 2026', 'RSA PRIVATE KEY X', 'TOKEN']) {
    const f = scan(pemFile(label, 12), CTX)
    expect([label, f.length, f[0]?.type === 'Private key']).toEqual([label, 1, true])
  }
})
// JSON.parse cannot be replaced in the mod runtime (a read-only property), so the parse is fed
// a text whose conversion to a string throws: each kind of error reaches parseJson's catch.
test('any error of the JSON parse means not a tunnel token, and nothing is thrown', () => {
  for (const make of [() => new RangeError('deep'), () => new TypeError('odd'), () => new Error('other'), () => new SyntaxError('bad')]) {
    const odd = { toString: () => { throw make() } } as unknown as string
    let threw = false, r: unknown = 'not asked'
    try {
      r = parseJson(odd)
    } catch {
      threw = true
    }
    expect({ kind: make().name, threw, undef: r === undefined }).toEqual({ kind: make().name, threw: false, undef: true })
  }
  expect(parseJson('{"a":1}') !== undefined).toBe(true)
})
