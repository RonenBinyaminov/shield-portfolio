import { expect, test } from 'claude-code/testing'
import { calibrate, timed, within } from './gen/timing'
import { atlassianParts, glft, PREFIX_SAMPLES as SAMPLES, slackDigits, xoxb } from './gen/tokens'
import { KnownValues } from './known'
import { placeholder } from './placeholder'
import { PREFIX_RULES } from './rules-prefix'
import { fake } from './samples'
import { isPartlyScanned, KNOWN_RULE, PATTERN_LIMIT, scan, scanWith, SOURCES, type ScanContext, type Source } from './scan'
import type { Candidate } from './types'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
// What a failure shows: each finding as its span and length, against the first place of each
// expected part. Never a value.
const placed = (t: string, c = CTX) => scan(t, c).map(f => [f.start, f.end, f.value.length])
const placesOf = (t: string, parts: string[]) => {
  let from = 0
  return parts.map(p => { const s = t.indexOf(p, from); from = s + p.length; return [s, s + p.length, p.length] })
}

test('a Cloudflare token is found in a curl line, bare, and glued to a Hebrew word', () => {
  const v = fake.token('cfut_', 48)
  for (const t of [`curl -H "Authorization: Bearer ${v}" https://api.cloudflare.com/client/v4/zones`, v, `זה הטוקן${v} של הריפו`]) {
    const f = scan(t, CTX); expect(f.length).toBe(1); expect(f[0]!.value === v).toBe(true); expect(f[0]!.rule).toBe('cloudflare-token'); expect(f[0]!.tier).toBe('certain')
  }
})
test('each prefix family is found', () => {
  for (const [prefix, n] of [['cfat_', 48], ['cfk_', 48], ['cfast_', 48], ['sk-ant-api03-', 95], ['ghp_', 36], ['hf_', 34], ['glpat-', 20], ['xoxb-', 40]] as const) {
    const v = fake.token(prefix, n), t = `x ${v} y`; expect([prefix, placed(t)]).toEqual([prefix, placesOf(t, [v])])
  }
  const aws = 'AKIA' + fake.hex(16).toUpperCase().replace(/[^A-Z2-7]/g, 'A'); expect(placed(`id ${aws}`)).toEqual(placesOf(`id ${aws}`, [aws]))
})
test('past the pattern limit only known values are matched, and the text counts as partly scanned', () => {
  const k = new KnownValues(), known = fake.alnum(40), token = fake.token('ghp_', 36); k.add('X', known)
  const raw = 'a '.repeat(PATTERN_LIMIT / 2) + ` ${token} ${known}`
  expect(placed(raw, { door: 'tool-result', known: k })).toEqual(placesOf(raw, [known])); expect(isPartlyScanned(raw)).toBe(true)
})
test('ids, public keys and public-by-design keys pass', () => {
  for (const t of [`zone_id: ${fake.hex(32)}`, `Ray ID ${fake.hex(16)}-TLV`, `tunnel ${fake.uuid()}`, `commit ${fake.hex(40)}`, `sha256: ${fake.hex(64)}`,
    `ssh-ed25519 ${fake.b64(68)} ronen@rog`, `TXT "v=DKIM1; k=rsa; p=${fake.b64(392)}"`, `pk_live_${fake.alnum(24)}`]) expect(scan(t, CTX).length).toBe(0)
})
test('a prefixed token is masked even where a public key would sit', () => {
  const v = fake.token('ghp_', 36), dkim = `TXT "v=DKIM1; k=rsa; p=${v}"`, ssh = `ssh-ed25519 ${v} me@host`
  expect(placed(dkim)).toEqual(placesOf(dkim, [v])); expect(placed(ssh)).toEqual(placesOf(ssh, [v]))
})
test('a known value wins over a prefix rule and is named after its variable', () => {
  const k = new KnownValues(), v = fake.token('cfut_', 48); k.add('CF_API_TOKEN2', v)
  const f = scan(v, { door: 'typed', known: k })[0]!
  expect(f.rule).toBe('known-value'); expect(f.type).toBe('your CF_API_TOKEN2'); expect(f.slug).toBe('cf-api-token2')
})
test('an old-format token with no prefix is found only as a known value', () => {
  const k = new KnownValues(), v = fake.hex(37)
  expect(scan(`key ${v}`, CTX).length).toBe(0); k.add('CF_GLOBAL', v); expect(scan(`key ${v}`, { door: 'typed', known: k }).length).toBe(1)
})
// Fix round 2 replaced the brief's wrap test: a pattern rule matches the text as it stands,
// and a token broken across lines is not joined.
test('a token broken by a line break is not joined: a short head gives nothing, a long head is masked alone', () => {
  const v = fake.token('cfut_', 48)
  expect(scan(`${v.slice(0, 30)}\n    ${v.slice(30)}`, CTX).length).toBe(0)
  const f = scan(`${v.slice(0, 46)}\n${v.slice(46)}`, CTX)
  expect({ n: f.length, start: f[0]?.start, end: f[0]?.end, head: f[0]?.value === v.slice(0, 46) }).toEqual({ n: 1, start: 0, end: 46, head: true })
})
test('a complete token at a line end does not swallow the start of the next line', () => {
  const a = fake.token('sk-ant-api03-', 95), g = fake.token('ghp_', 36), g2 = fake.token('ghp_', 36)
  const one = `KEY=${a}\n  NEXT=1`, two = `A=${g}\nB=${g2}\n`
  expect(placed(one)).toEqual(placesOf(one, [a])); expect(placed(two)).toEqual(placesOf(two, [g, g2]))
})
test('an ignored value, an empty string and a lone surrogate give no finding', () => {
  const v = fake.token('ghp_', 36)
  expect(scan(v, { ...CTX, ignore: x => x === v }).length).toBe(0); expect(scan('', CTX)).toEqual([]); expect(scan('a\uD800b', CTX)).toEqual([])
})
// The bound is an order of magnitude (constraints: timing assertions). The 300 ms budget is measured apart.
test('one megabyte of base64 and of minified JSON scan in under 1,500 ms each', { timeoutMs: 30_000 }, () => {
  for (const big of [fake.b64(1_000_000), JSON.stringify(Array.from({ length: 20000 }, (_, i) => ({ id: i, name: 'x'.repeat(30) })))]) {
    const cal = calibrate(), t0 = Date.now(); scan(big, CTX); expect(within(Date.now() - t0, 1500, cal)).toBe(true)
  }
})

// ---------- beyond the brief ----------

// The pieces of the tokens made here. The samples of the catalog are in gen/tokens.ts.
const digits = fake.digits
const upper = fake.upperAlnum
const ESC = '\u001B'
const BS = '\\'

// The values found in t, compared by count, lengths and exactness, so a failure never prints a value.
function expectValues(t: string, expected: string[], c: ScanContext = CTX): void {
  const f = scan(t, c)
  expect({ lengths: f.map((x) => x.value.length), exact: f.map((x, i) => x.value === expected[i]) })
    .toEqual({ lengths: expected.map((v) => v.length), exact: expected.map(() => true) })
}

test('every branch of every prefix rule has a sample, found with its rule id and its exact value in a sentence', () => {
  expect(PREFIX_RULES.map((r) => r.id).filter((id) => (SAMPLES[id]?.length ?? 0) === 0)).toEqual([])
  for (const r of PREFIX_RULES) {
    SAMPLES[r.id]!.forEach((make, branch) => {
      const s = make(), f = scan(`the value ${s.text}. next`, CTX)
      // On a failure the diff shows rule ids, lengths and booleans, never a value.
      expect({ id: r.id, branch, rules: f.map((x) => x.rule), lengths: f.map((x) => x.value.length), exact: f[0]?.value === s.value })
        .toEqual({ id: r.id, branch, rules: [r.id], lengths: [s.value.length], exact: true })
      expect({ id: r.id, clean: f.every((x) => !x.type.includes(x.value) && !x.reason.includes(x.value)) }).toEqual({ id: r.id, clean: true })
    })
  }
})
test('an open-ended token followed by a line break and a word ends at the line break', () => {
  for (const id of ['cloudflare-oauth-token', 'gitlab-token', 'sk-generic']) {
    const s = SAMPLES[id]![0]!(), f = scan(`${s.text}\nword`, CTX)
    expect({ id, rules: f.map((x) => x.rule), lengths: f.map((x) => x.value.length), exact: f[0]?.value === s.value })
      .toEqual({ id, rules: [id], lengths: [s.value.length], exact: true })
  }
})
test('every rule in the catalog has a type, a reason, a lowercase slug and lowercase keywords', () => {
  for (const r of PREFIX_RULES) {
    const ok = r.type.length > 0 && r.reason.length > 0 && /^[a-z0-9-]+$/.test(r.slug) && r.tier === 'certain' && r.notify &&
      r.keywords.every((k) => k.length > 0 && k === k.toLowerCase() && /^[\x20-\x7e]+$/.test(k)) && r.re.flags.includes('g') && r.re.flags.includes('d')
    expect({ id: r.id, ok }).toEqual({ id: r.id, ok: true })
  }
  expect(new Set(PREFIX_RULES.map((r) => r.id)).size).toBe(PREFIX_RULES.length)
  expect(PREFIX_RULES.find((r) => r.id === 'cloudflare-token')!.slug).toBe('cloudflare-api-token')
  expect(PREFIX_RULES.some((r) => r.id === 'jwt' || r.id === 'eyj-json-blob')).toBe(false)
  const generic = PREFIX_RULES.find((r) => r.id === 'sk-generic')!
  expect([generic.type, generic.reason]).toEqual(['Generic API key', 'starts with a common API key prefix'])
})
test('a known value finding names the variable, never the value', () => {
  const k = new KnownValues(), v = fake.hex(37); k.add('My Key.v2', v)
  const f = scan(`key ${v} end`, { door: 'typed', known: k })
  expect(f.length).toBe(1); expect(f[0]!.slug).toBe('my-key-v2'); expect(f[0]!.tier).toBe('certain'); expect(f[0]!.notify).toBe(true)
  expect(f[0]!.reason).toBe('matches a value on your secrets list'); expect(f[0]!.value === v).toBe(true)
  expect(f[0]!.type.includes(v) || f[0]!.reason.includes(v)).toBe(false)
})
test('ignore is asked about known values too, and gets the value as the original text holds it', () => {
  const k = new KnownValues(), v = fake.hex(37); k.add('K', v)
  expect(scan(`key ${v}`, { door: 'typed', known: k, ignore: (x) => x === v }).length).toBe(0)
  const t = fake.token('cfut_', 48), raw = `${t.slice(0, 30)}\u200B${t.slice(30)}`, asked: boolean[] = []
  scan(raw, { ...CTX, ignore: (x) => { asked.push(x === raw); return false } })
  expect(asked).toEqual([true])
})
test('a token behind an invisible character is found and its span is in the original text', () => {
  const v = fake.token('ghp_', 36), raw = `x ${v.slice(0, 10)}\u200B${v.slice(10)} y`
  const f = scan(raw, CTX); expect(f.length).toBe(1); expect(f[0]!.value === raw.slice(2, raw.length - 2)).toBe(true); expect(f[0]!.start).toBe(2)
})
test('findings come sorted by start and never overlap', () => {
  const k = new KnownValues(), kv = fake.alnum(30); k.add('K', kv)
  const raw = `${fake.token('hf_', 34)} and ${kv} then ${fake.token('cfut_', 48)} and ${fake.token('ghp_', 36)}`
  const f = scan(raw, { door: 'typed', known: k })
  expect(f.length).toBe(4)
  for (let i = 1; i < f.length; i++) expect(f[i - 1]!.end <= f[i]!.start).toBe(true)
  for (const x of f) expect(raw.slice(x.start, x.end) === x.value).toBe(true)
})
test('a token head that is too short gives nothing, whatever follows its line', () => {
  const v = fake.token('ghp_', 20)
  expect(scan(`${v}\n\nrest of the text`, CTX).length).toBe(0)
  expect(scan(`${v} \n${fake.alnum(20)}`, CTX).length).toBe(0)
  expect(scan(`${v}\r\n\t${fake.alnum(20)}`, CTX).length).toBe(0)
})
test('no input makes scan throw', () => {
  const k = new KnownValues(); k.add('K', fake.alnum(20))
  for (const t of ['', '\uD800', '\uDC00cfut_', 'a\uD800\n\uDFFFb', '(?<=[\\'.repeat(2000), '$&$1\\u0000*+?{}[]()|^', '\u0000'.repeat(1000), '\n'.repeat(5000), 'cfut_\n'.repeat(5000)]) {
    expect(Array.isArray(scan(t, { door: 'other', known: k }))).toBe(true)
  }
})
test('one megabyte of one letter, and of one prefix repeated, scan in under 1,500 ms each', { timeoutMs: 30_000 }, () => {
  for (const big of ['a'.repeat(1_000_000), 'cfut_'.repeat(200_000)]) {
    const cal = calibrate(), t0 = Date.now(); scan(big, CTX)
    expect({ length: big.length, fast: within(Date.now() - t0, 1500, cal) }).toEqual({ length: big.length, fast: true })
  }
})

// ---------- fix round 1 ----------

// 1. No line-wrap join (fix round 2): a pattern rule matches the text as it stands.
test('ordinary multi-line text gives no finding', () => {
  const none = [
    '0x401000\n0x401008\n0x401010\n0x401018\n0x401020\n',
    'ASIA\nEUROPE\nAUSTRALIA\nX\n',
    'Slack bot tokens start with xoxb-\nauthentication happens later',
    'prefix cfut_\n' + fake.hex(32) + '\n' + fake.hex(32) + '\n\n',
    'flags: 0x4\n' + fake.hex(32) + '\n\n',
  ]
  for (const [i, t] of none.entries()) expect({ i, n: scan(t, CTX).length }).toEqual({ i, n: 0 })
  const pool = fake.alnum(4000), big = ' sk-\n' + Array.from({ length: 13_000 }, (_, i) => pool.slice((i * 41) % 3900, ((i * 41) % 3900) + 76)).join('\n')
  const cal = calibrate(), t0 = Date.now(), n = scan(big, CTX).length
  expect({ n, fast: within(Date.now() - t0, 1500, cal) }).toEqual({ n: 0, fast: true })
})
test('a complete token next to other lines is found exactly', () => {
  const hf = fake.token('hf_', 34), f = scan('flags 0x4\n' + hf, CTX)
  expect(f.map((x) => x.rule)).toEqual(['huggingface-token']); expect(f[0]!.value === hf).toBe(true)
  const cf = fake.token('cfut_', 48), g = scan('see 1//word\n' + cf, CTX)
  expect(g.map((x) => x.rule)).toEqual(['cloudflare-token']); expect(g[0]!.value === cf).toBe(true)
  expectValues('here is my token\n' + cf, [cf])
  const g1 = fake.token('ghp_', 36), g2 = fake.token('ghp_', 36)
  expectValues('A=' + g1 + '\nB=' + g2 + '\n', [g1, g2])
})
test('env lines around a public key, a short placeholder or an id give no extra finding', () => {
  const site = '0x4' + 'AAAAAAA' + fake.alnum(14), secret = '0x4' + 'AAAAAAA' + fake.alnum(25)
  expectValues('NEXT_PUBLIC_TURNSTILE_SITE_KEY=' + site + '\nTURNSTILE_SECRET_KEY=' + secret + '\n', [secret])
  const none = [
    'TURNSTILE_SITEKEY=' + site + '\nCF_ACCOUNT_ID=' + fake.hex(32),
    'OPENAI_API_KEY=sk-proj-abc123\nANTHROPIC_API_KEY=\n',
    'VERCEL_TOKEN=vcp_test1\nNEXT_PUBLIC_SITE_URL=https://x.example\n',
    'the key starts with sk-Ab12c\n' + fake.hex(32) + ' example.com',
    'last seen prefix cfut_Ab12cd\n' + fake.hex(40),
  ]
  for (const [i, t] of none.entries()) expect({ i, rules: scan(t, CTX).map((x) => x.rule) }).toEqual({ i, rules: [] })
})
test('no finding holds a line break, over 300 generated multi-line texts', () => {
  const ids = Object.keys(SAMPLES), plain = ['NEXT_VAR=1', 'ZONE=abc', 'echo done', 'id ' + fake.hex(32), 'PS C:' + BS + '> ', '  indented line', 'sha256: ' + fake.hex(64)]
  let broken = 0, found = 0
  for (let n = 0; n < 300; n++) {
    const lines: string[] = []
    for (let i = 0; i < 6; i++) {
      const pick = (n * 7 + i * 13) % (ids.length + plain.length)
      if (pick < ids.length) {
        const makers = SAMPLES[ids[pick]!]!, s = makers[(n + i) % makers.length]!()
        lines.push((i % 2 === 0 ? 'KEY=' : '') + s.text)
      } else lines.push(plain[pick - ids.length]!)
    }
    const f = scan(lines.join(n % 3 === 0 ? '\r\n' : '\n'), CTX)
    found += f.length
    broken += f.filter((x) => /[\r\n]/.test(x.value)).length
  }
  expect({ broken, some: found > 300 }).toEqual({ broken: 0, some: true })
})
test('the worst multi-line inputs of the reviews scan in under 1,500 ms', { timeoutMs: 30_000 }, () => {
  // Lines cut from one random pool: drawing a megabyte one character at a time would outlast the test timeout.
  const pool = fake.alnum(4000), piece = (i: number, n: number) => pool.slice((i * 37) % 3900, ((i * 37) % 3900) + n)
  const keywordLines = Array.from({ length: 40_000 }, (_, i) => 'cfut_' + piece(i, 20)).join('\n')
  const wrapLines = Array.from({ length: 20_000 }, (_, i) => piece(i, 49) + '\n').join('')
  for (const [name, t] of [['keyword on every line', keywordLines], ['every line ends in a token character', wrapLines]] as const) {
    const cal = calibrate(), t0 = Date.now(); scan(t, CTX)
    expect({ name, megabyte: t.length >= 1_000_000, fast: within(Date.now() - t0, 1500, cal) }).toEqual({ name, megabyte: true, fast: true })
  }
})

// 2. Overlaps: the winner grows to the union, a cover keeps what lies inside it.
test('a known value that is part of a longer token grows to the whole token', () => {
  const key = fake.token('sk-ant-api03-', 95), k = new KnownValues(); k.add('masked-earlier', key.slice(0, 40))
  const f = scan('KEY=' + key, { door: 'typed', known: k })
  expect({ n: f.length, rule: f[0]?.rule, exact: f[0]?.value === key, len: f[0]?.value.length }).toEqual({ n: 1, rule: 'known-value', exact: true, len: 108 })
  const id = digits(10), bot = id + ':AA' + fake.alnum(33), k2 = new KnownValues(); k2.add('TELEGRAM_BOT_ID', id)
  const g = scan('BOT_TOKEN=' + bot, { door: 'typed', known: k2 })
  expect({ n: g.length, exact: g[0]?.value === bot }).toEqual({ n: 1, exact: true })
})
test('a known part of a webhook path, and a token followed by dots and a known value, are masked whole', () => {
  const team = 'T' + upper(10), path = team + '/B' + upper(10) + '/' + fake.alnum(24), k = new KnownValues(); k.add('SLACK_TEAM_ID', team)
  const t = 'https://hooks.slack.com/services/' + path, at = t.indexOf(path)
  const f = scan(t, { door: 'typed', known: k })
  expect(f.some((x) => x.start <= at && x.end >= at + path.length)).toBe(true)
  const gl = fake.token('glpat-', 20), kv = fake.alnum(24), k2 = new KnownValues(); k2.add('K', kv)
  const t2 = gl + '...' + kv, g = scan(t2, { door: 'typed', known: k2 })
  const inside = (s: number, e: number) => g.some((x) => x.start <= s && x.end >= e)
  expect([inside(0, gl.length), inside(gl.length + 3, t2.length)]).toEqual([true, true])
})

const stub = (rule: string, tier: Candidate['tier'], start: number, end: number, cover?: [number, number]): Candidate =>
  ({ rule, slug: rule, type: 'Test value', tier, start, end, reason: 'a test source', notify: false, ...(cover ? { cover } : {}) })
const sources = (...lists: Candidate[][]): Source[] => lists.map((list) => ({ run: () => list }))

test('a lower-ranked finding inside the winner cover is dropped, one reaching outside makes the winner grow', () => {
  const t = 'x'.repeat(100)
  const kept = scanWith(t, CTX, sources([stub('a', 'certain', 40, 50, [20, 60])], [stub('b', 'certain', 25, 45)]))
  expect(kept.map((f) => [f.rule, f.start, f.end])).toEqual([['a', 40, 50]])
  const grown = scanWith(t, CTX, sources([stub('a', 'certain', 40, 50, [20, 60])], [stub('b', 'certain', 55, 70)]))
  expect(grown.map((f) => [f.rule, f.start, f.end])).toEqual([['a', 40, 70]])
  const chain = scanWith(t, CTX, sources([stub('a', 'certain', 10, 20)], [stub('b', 'certain', 15, 30)], [stub('c', 'certain', 28, 40)]))
  expect(chain.map((f) => [f.rule, f.start, f.end])).toEqual([['a', 10, 40]])
})
test('a loser that lies inside the union of the covers is dropped, and nothing grows', () => {
  const t = 'x'.repeat(120)
  const f = scanWith(t, CTX, sources([stub('a', 'certain', 40, 50, [20, 60]), stub('b', 'certain', 70, 80, [60, 100])], [stub('x', 'certain', 55, 65)]))
  expect(f.map((x) => [x.rule, x.start, x.end])).toEqual([['a', 40, 50], ['b', 70, 80]])
})
test('merged findings carry the labels of the best-ranked one', () => {
  const t = 'x'.repeat(120)
  const two = scanWith(t, CTX, sources([stub('rank0', 'certain', 40, 50)], [stub('rank1', 'likely', 30, 60)]))
  expect(two.map((x) => [x.rule, x.tier, x.start, x.end])).toEqual([['rank0', 'certain', 30, 60]])
  const bridged = scanWith(t, CTX, sources([stub('rank0', 'certain', 50, 60)], [stub('rank1', 'likely', 10, 20)], [stub('rank2', 'suspected', 15, 55)]))
  expect(bridged.map((x) => [x.rule, x.tier, x.start, x.end])).toEqual([['rank0', 'certain', 10, 60]])
})
// One finding stands for all that was found in its place. When its labels are those of a known value, or its
// span is longer than what a surer rule took, it says what such rules found there, however the resolver
// came to it.
test('a finding says what surer rules found in its place, through every way two findings become one', () => {
  // no two characters alike, so a text tells its place
  const t = Array.from({ length: 120 }, (_, i) => String.fromCharCode(0x4e00 + i)).join('')
  const told = (...lists: Candidate[][]) => scanWith(t, CTX, sources(...lists)).map((f) => [f.rule, f.start, f.end, f.surer?.map((v) => [t.indexOf(v), t.indexOf(v) + v.length])])
  const known = (start: number, end: number) => stub(KNOWN_RULE, 'certain', start, end)
  const slot = (start: number, end: number, cover?: [number, number]) => stub('slot', 'likely', start, end, cover)
  const word = (start: number, end: number) => stub('word', 'suspected', start, end)
  // dropped inside it, the same place, and at one end of it
  expect(told([known(10, 30)], [slot(15, 25)])).toEqual([[KNOWN_RULE, 10, 30, [[15, 25]]]])
  expect(told([known(10, 30)], [stub('token', 'certain', 10, 30)])).toEqual([[KNOWN_RULE, 10, 30, [[10, 30]]]])
  expect(told([known(10, 30)], [slot(25, 40)])).toEqual([[KNOWN_RULE, 10, 40, [[25, 40]]]])
  // two rules in one place, the same text and another
  expect(told([known(10, 30)], [stub('token', 'certain', 15, 25)], [slot(15, 25), slot(20, 28)])).toEqual([[KNOWN_RULE, 10, 30, [[15, 25], [20, 28]]]])
  // over two known values, which become one, and inside two that touch, which stay two
  expect(told([known(10, 20), known(30, 40)], [slot(15, 35)])).toEqual([[KNOWN_RULE, 10, 40, [[15, 35]]]])
  expect(told([known(10, 20), known(20, 30)], [slot(15, 25)])).toEqual([[KNOWN_RULE, 10, 20, [[15, 25]]], [KNOWN_RULE, 20, 30, [[15, 25]]]])
  // over more than two that touch: those at its ends say it, and it says nothing of one in its middle
  expect(told([known(10, 20), known(20, 30), known(30, 40), known(40, 50)], [slot(15, 45)])).toEqual([[KNOWN_RULE, 10, 20, [[15, 45]]], [KNOWN_RULE, 20, 30, undefined], [KNOWN_RULE, 30, 40, undefined], [KNOWN_RULE, 40, 50, [[15, 45]]]])
  // nor is a whole JWT said of a known value in its payload, for its signature is the secret
  expect(told([known(8, 15)], [stub('jwt', 'certain', 20, 30, [5, 30])], [slot(5, 30)])).toEqual([[KNOWN_RULE, 8, 15, undefined], ['jwt', 20, 30, undefined]])
  // beside it, and joined to it by a keyword finding over both
  expect(told([known(10, 20)], [slot(30, 40)], [word(15, 35)])).toEqual([[KNOWN_RULE, 10, 40, [[30, 40]]]])
  // in the later of two known values that a keyword finding joins
  expect(told([known(10, 20), known(30, 40)], [slot(32, 38)], [word(15, 35)])).toEqual([[KNOWN_RULE, 10, 40, [[32, 38]]]])
  // a finding that grew over the known value through its own cover
  expect(told([known(60, 64)], [slot(80, 90, [40, 90])], [word(30, 45)])).toEqual([[KNOWN_RULE, 30, 90, [[80, 90]]]])
  // a keyword finding says nothing, nor does a surer one beside it
  expect(told([known(10, 30)], [slot(30, 40)], [word(15, 25)])).toEqual([[KNOWN_RULE, 10, 30, undefined], ['slot', 30, 40, undefined]])
  expect(told([known(10, 30)], [], [word(25, 40)])).toEqual([[KNOWN_RULE, 10, 40, undefined]])
  // a surer finding alone says it by its tier and its value, one that a keyword finding or another made longer does not
  expect(told([], [slot(10, 20)], [word(12, 18)])).toEqual([['slot', 10, 20, undefined]])
  expect(told([], [slot(10, 20)], [word(15, 40)])).toEqual([['slot', 10, 40, [[10, 20]]]])
  expect(told([], [stub('token', 'certain', 10, 20)], [slot(15, 30)])).toEqual([['token', 10, 30, [[10, 20], [15, 30]]]])
  // the signature of a JWT is the secret, the whole of it in a header is not
  expect(told([], [stub('jwt', 'certain', 20, 30, [5, 30])], [slot(5, 30)])).toEqual([['jwt', 20, 30, undefined]])
})
// The session learns them as if each had stood there alone (pipeline.ts), so each is a finding of its rule.
test('what a finding hides is what the surer rules find there by themselves, with the labels of the rule', () => {
  const t = Array.from({ length: 120 }, (_, i) => String.fromCharCode(0x4e00 + i)).join('')
  const hidden = (...lists: Candidate[][]) => scanWith(t, CTX, sources(...lists)).map((f) => f.hidden)
  const known = stub(KNOWN_RULE, 'certain', 0, 60), token = stub('token', 'certain', 10, 20), slot = stub('slot', 'likely', 30, 40, [25, 45])
  const as = (c: Candidate) => ({ rule: c.rule, slug: c.slug, type: c.type, tier: c.tier, notify: c.notify, reason: c.reason, start: c.start, end: c.end, value: t.slice(c.start, c.end) })
  expect(hidden([known], [token], [slot], [stub('word', 'suspected', 50, 55)])).toEqual([[as(token), as(slot)]])
  // one text by two rules, one inside the other, and a JWT, whose signature alone is the secret
  expect(hidden([known], [token], [stub('slot', 'likely', 10, 20)])).toEqual([[as(token)]])
  // the longer one of two, and the shorter one as a find of its own rule
  expect(hidden([known], [token], [stub('slot', 'likely', 5, 20), slot])).toEqual([[as({ ...token, start: 5 }), as(slot), as(token)]])
  expect(hidden([known], [stub('jwt', 'certain', 20, 30, [5, 30])], [stub('slot', 'likely', 5, 30)])).toEqual([[as(stub('jwt', 'certain', 20, 30))]])
  // a keyword finding that takes more, and nothing hidden
  expect(hidden([], [slot], [stub('word', 'suspected', 28, 50)])).toEqual([[as(slot)]])
  expect(hidden([], [slot], [stub('word', 'suspected', 32, 38)])).toEqual([undefined])
  // what stands behind it is not in its place
  expect(hidden([stub(KNOWN_RULE, 'certain', 0, 45)], [token], [stub('slot', 'likely', 50, 55)])).toEqual([[as(token)], undefined])
  // across two known values that touch: each says it, and each says its own beside that
  const two = [stub(KNOWN_RULE, 'certain', 0, 25), stub(KNOWN_RULE, 'certain', 25, 60)], across = stub('slot', 'likely', 22, 28)
  expect(hidden(two, [token], [across, stub('slot', 'likely', 40, 50)])).toEqual([[as(token), as(across)], [as(across), as(stub('slot', 'likely', 40, 50))]])
})
test('a surer finding cut around a placeholder speaks for the known value that one of its pieces stands in', () => {
  const v = fake.alnum(12), w = fake.alnum(12), k = new KnownValues(); k.add('PAIR', `admin/${v}`)
  const t = `admin/${v}${placeholder('password', 7)}${w} and admin/${v}`, from = t.indexOf(v)
  const f = scanWith(t, { door: 'typed', known: k }, [SOURCES[0]!, ...sources([stub('slot', 'likely', from, t.indexOf(' and '))])])
  expect(f.map((x) => [x.rule, x.value.length, x.surer?.map((y) => y === v)])).toEqual([[KNOWN_RULE, 18, [true]], ['slot', 12, undefined], [KNOWN_RULE, 18, undefined]])
})
test('the public context drops likely and suspected findings, never certain ones', () => {
  const t = 'ssh-ed25519 ' + fake.b64(68) + ' me@host'
  for (const [tier, n] of [['likely', 0], ['suspected', 0], ['certain', 1]] as const) {
    expect({ tier, n: scanWith(t, CTX, sources([stub('s', tier, 12, 80)])).length }).toEqual({ tier, n })
  }
})
test('an empty span from a source throws and names the rule', () => {
  expect(() => scanWith('abc def', CTX, sources([stub('empty-rule', 'certain', 3, 3)]))).toThrow('empty-rule')
})

// 3. Telegram inside its Bot API URL.
test('a Telegram bot token is found inside its Bot API URL and after an equals sign', () => {
  const bot = digits(10) + ':AA' + fake.alnum(33)
  expectValues('curl https://api.telegram.org/bot' + bot + '/getMe', [bot])
  expectValues('https://api.telegram.org/file/bot' + bot + '/x', [bot])
  expectValues('BOT_TOKEN=' + bot, [bot])
})

// 4. A token right after an escape.
test('a token right after a string escape, a percent escape or an ANSI colour is found', () => {
  const ghp = fake.token('ghp_', 36), cf = fake.token('cfut_', 48)
  expectValues('{"stdout":"created' + BS + 'n' + ghp + BS + 'n"}', [ghp])
  expectValues('{"line":"token' + BS + 't' + ghp + '"}', [ghp])
  expectValues('Authorization%3A%20Bearer%20' + cf, [cf])
  expectValues('https://x.example/cb?next=%2Fapi%3Ftoken%3D' + ghp + '%26a%3D1', [ghp])
  expectValues(ESC + '[32m' + cf + ESC + '[0m', [cf])
  expect(scan('x' + ghp, CTX).length).toBe(0)
})

// 5. Rule corrections.
test('Turnstile needs its full prefix, and hex after 0x4 passes', () => {
  expect(scan('to: 0x4' + fake.hex(39), CTX).length).toBe(0)
  expect(scan('guid 0x4' + fake.hex(31), CTX).length).toBe(0)
  const site = '0x4' + 'AAAAAAA' + fake.alnum(14)
  expect({ len: site.length, n: scan('key ' + site, CTX).length }).toEqual({ len: 24, n: 0 })
})
test('identifier names are not tokens, real-shaped tokens of the same rules still are', () => {
  for (const v of [...['xoxp-', 'xoxo-', 'xoxs-', 'xoxa-2-', 'xoxr-'].map(slackDigits), xoxb(), glft(), atlassianParts()]) {
    expectValues('SLACK_USER_TOKEN=' + v, [v])
  }
  expect(scan('config.vcr_cassette_library_dir', CTX).length).toBe(0)
  expect(scan('sk-admin-dashboard-production-01.example.com', CTX).length).toBe(0)
  for (const id of ['vercel-token', 'openai-key', 'cloudflare-oauth-token', 'anthropic-key', 'gitlab-token', 'slack-token', 'google-oauth',
    'atlassian-token', 'pypi-token', 'dockerhub-token', 'vault-token', 'sentry-token', 'tailscale-key', 'supabase-key', 'github-token']) {
    for (const make of SAMPLES[id]!) {
      const s = make()
      expect({ id, n: scan(`v ${s.text} .`, CTX).length }).toEqual({ id, n: 1 })
    }
  }
})
test('a dot is a token character only between two others', () => {
  const gl = fake.token('glpat-', 24)
  expectValues(gl + '...word', [gl])
  const ya = fake.token('ya29.', 30)
  expectValues(ya + '..' + fake.alnum(10), [ya])
})

// 6. Failure direction and the limit.
test('a rule without the d flag or with a group beyond its regex throws, and a stale lastIndex is ignored', () => {
  const gh = PREFIX_RULES.find((r) => r.id === 'github-token')!, v = fake.token('ghp_', 36)
  expect(() => scanWith(v, CTX, [{ rules: [{ ...gh, re: new RegExp(gh.re.source, 'g') }] }])).toThrow('github-token')
  expect(() => scanWith(v, CTX, [{ rules: [{ ...gh, id: 'group-two', re: new RegExp(gh.re.source, 'gd'), group: 2 }] }])).toThrow('group-two')
  expect(() => scanWith('no keyword here', CTX, [{ rules: [{ ...gh, id: 'no-d', re: new RegExp(gh.re.source, 'g') }] }])).toThrow('no-d')
  const stale = new RegExp(gh.re.source, 'gd'); stale.lastIndex = 500
  expect(scanWith(v + ' ' + 'y'.repeat(600), CTX, [{ rules: [{ ...gh, re: stale }] }]).length).toBe(1)
})
test('the pattern limit is counted on the original text', () => {
  const token = fake.token('ghp_', 36), filler = 999_999 - token.length - 1 - 20
  const raw = '\u2026'.repeat(20) + 'a'.repeat(filler) + ' ' + token
  expect({ len: raw.length, partly: isPartlyScanned(raw) }).toEqual({ len: 999_999, partly: false })
  expectValues(raw, [token])
})

// 7. Known values stored in a normalised form.
test('a known value is found when stored or typed with a superscript, a zero-width space or fullwidth letters', () => {
  const tail = fake.alnum(8)
  const k = new KnownValues(); k.add('DB_PASSWORD', 'Abc\u00B2' + tail)
  expectValues('pw Abc\u00B2' + tail + ' x', ['Abc\u00B2' + tail], { door: 'typed', known: k })
  const v = fake.alnum(20), k2 = new KnownValues(); k2.add('ZW', v.slice(0, 8) + '\u200B' + v.slice(8))
  expectValues('x ' + v + ' y', [v], { door: 'typed', known: k2 })
  const full = '\uFF21\uFF22\uFF23' + fake.alnum(10), k3 = new KnownValues(); k3.add('FW', full)
  const plain = 'ABC' + full.slice(3)
  expectValues('x ' + plain + ' y', [plain], { door: 'typed', known: k3 })
})

// ---------- Shield's own placeholders are opaque (task 10, fix round 1) ----------

test('a candidate over a placeholder is cut around it, a piece is kept only when strong, and a known-value candidate is not touched', () => {
  const s = fake.alnum(20), ph = '<SECRET:x#1>', t = `a ${ph}${s} b ${ph}xy9 c`
  const at = (from: number, len: number) => ({ start: from, end: from + len })
  const strong = at(2, ph.length + s.length), weak = at(t.lastIndexOf(ph), ph.length + 3)
  const src = (rule: string): Source => ({ run: () => [strong, weak].map((span) => ({ rule, slug: 'k', type: 'K', tier: 'certain' as const, ...span, reason: 'r', notify: false })) })
  expect(scanWith(t, CTX, [src('test-rule')]).map((f) => [f.rule, f.start, f.end])).toEqual([['test-rule', 2 + ph.length, strong.end]])
  expect(scanWith(t, CTX, [src('known-value')]).map((f) => [f.rule, f.start, f.end])).toEqual([['known-value', strong.start, strong.end], ['known-value', weak.start, weak.end]])
})
test('the masked form of a JWT is opaque as a whole, and a piece is trimmed of white space', () => {
  const j = fake.jwt(), s = fake.alnum(20), masked = `${j.head}.<SECRET:jwt-signature#1>`, t = `x ${masked}  ${s} y`
  const src: Source = { run: () => [{ rule: 'test-rule', slug: 'k', type: 'K', tier: 'certain', start: 2, end: 2 + masked.length + 2 + s.length, reason: 'r', notify: false }] }
  expect(scanWith(t, CTX, [src]).map((f) => [f.start, f.end])).toEqual([[t.indexOf(s), t.indexOf(s) + s.length]])
  const inside: Source = { run: () => [{ rule: 'test-rule', slug: 'k', type: 'K', tier: 'certain', start: 2, end: 2 + j.head.length, reason: 'r', notify: false }] }
  expect(scanWith(t, CTX, [inside]).length).toBe(0)
})
// The bound is an order of magnitude (constraints: timing assertions).
test('a megabyte of placeholders after a keyword gives no finding, in under 1,500 ms', { timeoutMs: 30_000 }, () => {
  const t = 'password: <SECRET:password#1> '.repeat(33_333), cal = calibrate(), t0 = Date.now(), found = scan(t, CTX), ms = Date.now() - t0
  expect({ megabyte: t.length > 990_000, found: found.length, fast: within(ms, 1500, cal) }).toEqual({ megabyte: true, found: 0, fast: true })
})

// ---------- final review I2 and Minor 2 ----------

// One keyword value over 27,000 URL parameter findings: the merge must not spread its roots.
// 300,000 characters: the point is that nothing throws, and a megabyte this dense with findings
// sits near the bound in the mod runtime. The bound is 1,500 ms on a quiet machine, scaled by a
// calibration timed around the row (gen/timing.ts), so several suites at once do not fail it.
test('password=x then 300,000 characters of &key=abcde1 does not throw, in an order-of-magnitude bound', { timeoutMs: 60_000 }, () => {
  const big = 'password=x' + '&key=abcde1'.repeat(Math.ceil(300_000 / 11))
  const r = timed(1500, () => void scan(big, CTX))
  expect({ threw: r.threw, fast: r.ms < r.bound }).toEqual({ threw: false, fast: true })
})
test('the 1// branch of google-oauth needs 1//0: a token is found, 1// then another character is not', () => {
  for (let i = 0; i < 40; i++) {
    const v = '1//0' + fake.alnum(40), t = `x ${v} y`
    expect(scan(t, CTX).map(f => [f.rule, f.start, f.end])).toEqual([['google-oauth', 2, 2 + v.length]])
    const other = '1//' + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_123456789'.charAt(Math.floor(Math.random() * 63)) + fake.alnum(40)
    expect(scan(`x ${other} y`, CTX).some(f => f.rule === 'google-oauth')).toBe(false)
  }
})
// Every 1//0 in the random text becomes 1//1, so the row is certain: random base64 holds a
// real-shaped 1//0 token about once in 1,900 megabytes.
test('a megabyte of random one-line standard base64 gives no google-oauth finding', { timeoutMs: 30_000 }, () => {
  expect(scan(fake.b64(1_000_000).replaceAll('1//0', '1//1'), CTX).filter(f => f.rule === 'google-oauth').length).toBe(0)
})
