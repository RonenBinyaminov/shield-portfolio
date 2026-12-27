import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { KnownValues } from './known'
import { mask, placeholder, PLACEHOLDER_RE, restore, Vault } from './mask'
import { hasPlaceholder, placeholdersIn, PLACEHOLDER_RE as HOME_RE, placeholder as homePlaceholder } from './placeholder'
import { fake } from './samples'
import { scan, type ScanContext } from './scan'
import type { Finding } from './types'

const CTX: ScanContext = { door: 'typed', known: new KnownValues() }

test('only the value is replaced and the same value keeps its number', () => {
  const v = fake.token('cfut_', 48), vault = new Vault(), t = `A: ${v}\nB: ${v}`
  const out = mask(t, scan(t, CTX), vault)
  expect(out).toBe('A: <SECRET:cloudflare-api-token#1>\nB: <SECRET:cloudflare-api-token#1>'); expect(vault.valueOf(1)).toBe(v)
})
test('thirty secrets in one text get thirty numbers and none is left', () => {
  const vs = Array.from({ length: 30 }, () => fake.token('ghp_', 36)), t = vs.map((v, i) => `K${i}=${v}`).join('\n'), vault = new Vault()
  const out = mask(t, scan(t, CTX), vault)
  expect(vs.some(v => out.includes(v))).toBe(false); expect(vault.entries().length).toBe(30)
})
test('a masked text scans clean, and numbering continues from the given start', () => {
  const v = fake.token('hf_', 34), vault = new Vault(7), out = mask(v, scan(v, CTX), vault)
  expect(out).toBe('<SECRET:huggingface-token#7>'); expect(scan(out, CTX).length).toBe(0); expect(vault.next).toBe(8)
})
test('a JWT keeps its header and payload', () => {
  const j = fake.jwt(), out = mask(j.token, scan(j.token, CTX), new Vault())
  expect(out).toBe(`${j.head}.<SECRET:jwt-signature#1>`)
})
test('entries() and the placeholder never hold the value', () => {
  const v = fake.password(), vault = new Vault(); vault.numberFor(v, 'password', 'Password')
  expect(JSON.stringify(vault.entries()).includes(v)).toBe(false)
})

// ---------- beyond the brief ----------

// Helpers whose failures print numbers, slugs, lengths and booleans, never a value.

// The placeholders in s, in order, as text.
function phs(s: string): string[] {
  return placeholdersIn(s).map((p) => s.slice(p.start, p.end))
}
// out against an expected text that holds no value: by length, placeholders and equality.
function expectText(out: string, expected: string): void {
  expect({ length: out.length, placeholders: phs(out), same: out === expected })
    .toEqual({ length: expected.length, placeholders: phs(expected), same: true })
}
// The name of the error fn throws, and whether its message is free of every value.
function errorOf(fn: () => unknown, values: string[]): { error: string; clean: boolean } {
  try {
    fn()
  } catch (e) {
    const msg = e instanceof Error ? e.message : ''
    return { error: e instanceof Error ? e.name : 'not an Error', clean: values.every((v) => !msg.includes(v)) }
  }
  return { error: 'none', clean: true }
}
// What fn throws, as booleans: a RangeError, whose message holds every word of names and
// none of the values.
function thrown(fn: () => unknown, names: string[], values: string[]): { threw: boolean; range: boolean; names: boolean; clean: boolean } {
  try {
    fn()
  } catch (e) {
    const msg = e instanceof Error ? e.message : ''
    return { threw: true, range: e instanceof RangeError, names: names.every((x) => msg.includes(x)), clean: values.every((v) => !msg.includes(v)) }
  }
  return { threw: false, range: false, names: false, clean: true }
}
const REFUSED = { threw: true, range: true, names: true, clean: true }
const NOT_NUMBERS = [0, -1, 2.5, NaN, Infinity, -Infinity, Number.MAX_SAFE_INTEGER + 1]

test('the placeholder has the exact format, and PLACEHOLDER_RE reads its number back', () => {
  expect([PLACEHOLDER_RE.source, PLACEHOLDER_RE.flags]).toEqual(['<SECRET:[a-z0-9-]+#(\\d+)>', 'g'])
  expect(placeholder('cloudflare-api-token', 12)).toBe('<SECRET:cloudflare-api-token#12>')
  PLACEHOLDER_RE.lastIndex = 0
  const m = PLACEHOLDER_RE.exec(`x ${placeholder('jwt-signature', 3)} y`)
  PLACEHOLDER_RE.lastIndex = 0
  expect([m?.[0], m?.[1], m?.index]).toEqual(['<SECRET:jwt-signature#3>', '3', 2])
})
test('placeholder refuses a slug outside lowercase letters, digits and hyphens, and a number that is not a positive safe integer', () => {
  for (const slug of ['', 'Cloudflare', 'a_b', 'a#b', 'a b', 'a>b', 'a\nb']) {
    expect({ slug: slug.length, ...thrown(() => placeholder(slug, 1), [], []) }).toEqual({ slug: slug.length, ...REFUSED })
  }
  for (const n of NOT_NUMBERS) expect({ n: String(n), ...thrown(() => placeholder('x', n), [], []) }).toEqual({ n: String(n), ...REFUSED })
  // Not a string at all: String(undefined) and String(123) would fit the format.
  for (const slug of [undefined, 123, null, ['x']]) {
    expect({ slug: String(slug), ...thrown(() => placeholder(slug as unknown as string, 1), [], []) }).toEqual({ slug: String(slug), ...REFUSED })
  }
})
test('a vault starts at 1 or at a given positive safe integer, and refuses any other start', () => {
  expect([new Vault().next, new Vault(undefined).next, new Vault(42).next]).toEqual([1, 1, 42])
  for (const n of NOT_NUMBERS) expect({ n: String(n), ...thrown(() => new Vault(n), [], []) }).toEqual({ n: String(n), ...REFUSED })
})
test('numbering is by value only: the first slug and type stay, and next only grows', () => {
  const a = fake.token('ghp_', 36), b = fake.password(), vault = new Vault(5)
  expect([vault.numberFor(a, 'github-token', 'GitHub token'), vault.numberFor(b, 'password', 'Password'), vault.numberFor(a, 'password', 'Password')]).toEqual([5, 6, 5])
  expect(vault.next).toBe(7)
  expect(vault.entries()).toEqual([{ n: 5, slug: 'github-token', type: 'GitHub token', length: 40 }, { n: 6, slug: 'password', type: 'Password', length: b.length }])
  expect([vault.valueOf(5) === a, vault.valueOf(6) === b, vault.valueOf(7) === undefined]).toEqual([true, true, true])
})
test('numberFor refuses a value that is not a non-empty string with a TypeError, and a slug outside the format with a RangeError', () => {
  const vault = new Vault(), v = fake.alnum(20)
  for (const bad of ['', 12345678, undefined, null, [v], { v }]) {
    expect({ bad: typeof bad, ...errorOf(() => vault.numberFor(bad as unknown as string, 'password', 'Password'), [v]) }).toEqual({ bad: typeof bad, error: 'TypeError', clean: true })
  }
  for (const slug of ['Pass_word', undefined, 123]) {
    expect({ slug: String(slug), ...errorOf(() => vault.numberFor(v, slug as unknown as string, 'Password'), [v]) }).toEqual({ slug: String(slug), error: 'RangeError', clean: true })
  }
  expect([vault.next, vault.entries().length]).toEqual([1, 0])
})
test('forget removes the entry, and its number is never handed out again', () => {
  const a = fake.alnum(20), b = fake.alnum(20), vault = new Vault()
  vault.numberFor(a, 'k', 'K'); vault.numberFor(b, 'k', 'K'); vault.forget(1)
  expect([vault.valueOf(1) === undefined, vault.valueOf(2) === b]).toEqual([true, true])
  expect(vault.entries().map((e) => e.n)).toEqual([2])
  expect([vault.numberFor(a, 'k', 'K'), vault.next]).toEqual([3, 4])
  vault.forget(99); vault.forget(1)
  expect(vault.entries().map((e) => e.n)).toEqual([2, 3])
})
test('entries() are copies sorted by number, hold no value, and length counts UTF-16 code units', () => {
  const vault = new Vault()
  vault.numberFor(fake.alnum(10) + '\u{1F511}', 'k', 'K'); vault.numberFor(fake.alnum(9), 'k', 'K'); vault.numberFor(fake.alnum(12), 'k', 'K'); vault.forget(2)
  const list = vault.entries()
  expect(list.map((e) => [e.n, e.length])).toEqual([[1, 12], [3, 12]])
  expect(list.map((e) => Object.keys(e).sort())).toEqual([['length', 'n', 'slug', 'type'], ['length', 'n', 'slug', 'type']])
  list[0]!.slug = 'changed'; list.pop()
  expect(vault.entries().map((e) => [e.n, e.slug])).toEqual([[1, 'k'], [3, 'k']])
})
test('JSON, String, a template and concatenation show only entries or the count, never a value', () => {
  const a = fake.password(), b = fake.token('hf_', 34), vault = new Vault()
  vault.numberFor(a, 'password', 'Password'); vault.numberFor(b, 'huggingface-token', 'Hugging Face token')
  const shown = [JSON.stringify(vault), String(vault), `${vault}`, '' + vault, JSON.stringify({ vault }), vault.toString()]
  expect(shown.map((s) => s.includes(a) || s.includes(b))).toEqual(shown.map(() => false))
  expect(JSON.stringify(vault)).toBe(JSON.stringify(vault.entries()))
  expect([String(vault), String(new Vault()), `${vault}`, '' + vault]).toEqual(['Vault(2 values)', 'Vault(0 values)', 'Vault(2 values)', 'Vault(2 values)'])
  // Nothing reachable by enumeration: util.inspect and a debugger's object view start there.
  expect([Object.keys(vault).length, Object.getOwnPropertyNames(vault).length, Object.getOwnPropertySymbols(vault).length]).toEqual([0, 0, 0])
  // The util.inspect row is skipped: this test runtime refuses an import of node:util ("a hooks
  // module imports its own files by relative path and claude-code, nothing else").
})
test('relabel gives a held number another slug, type and first labels: the slugs written before still restore', () => {
  const v = new Vault(), n = v.numberFor('sunflower', 'secret', 'Secret value', { tier: 'suspected', notify: false })
  v.relabel(n, 'auth-header', 'Authorization header value', { tier: 'likely', notify: true })
  expect(v.entry(n)).toEqual({ n, slug: 'auth-header', type: 'Authorization header value', length: 9, first: { tier: 'likely', notify: true } })
  expect([restore(placeholder('secret', n), v), restore(placeholder('auth-header', n), v), v.numberFor('sunflower', 'x', 'X')]).toEqual(['sunflower', 'sunflower', n])
  // no labels, a number that is not held, a slug outside the format
  v.relabel(n, 'secret', 'Secret value')
  v.relabel(9, 'secret', 'Secret value')
  v.relabel(n, 'Not a slug', 'Other')
  expect([v.entry(n), v.entry(9)]).toEqual([{ n, slug: 'secret', type: 'Secret value', length: 9 }, undefined])
})

test('mask checks every finding before it changes anything, and its error names the rule and the offsets, never the value', () => {
  const g = fake.token('ghp_', 36), h = fake.token('hf_', 34), other = fake.token('hf_', 34), t = `a ${g} b ${h} c`
  const [fg, fh] = scan(t, CTX) as [Finding, Finding]
  const span = (s: number, e: number) => `${s} to ${e}`
  const cut = fg.end - 5
  const rows: Array<[string, Finding, string[]]> = [
    ['negative start', { ...fh, start: -1 }, [fh.rule, span(-1, fh.end)]],
    ['end past the text', { ...fh, end: t.length + 1 }, [fh.rule, span(fh.start, t.length + 1)]],
    ['empty span', { ...fh, end: fh.start, value: '' }, [fh.rule, span(fh.start, fh.start)]],
    ['start after end', { ...fh, start: fh.end, end: fh.start }, [fh.rule, span(fh.end, fh.start)]],
    ['offset not an integer', { ...fh, start: fh.start + 0.5 }, [fh.rule, span(fh.start + 0.5, fh.end)]],
    ['overlap', { ...fh, start: cut, value: t.slice(cut, fh.end) }, [fg.rule, fh.rule, span(fg.start, fg.end), span(cut, fh.end)]],
    ['value is not the text at the span', { ...fh, value: other }, [fh.rule, span(fh.start, fh.end)]],
    ['slug outside the format', { ...fh, slug: 'Hugging_Face' }, [fh.rule, span(fh.start, fh.end)]],
  ]
  for (const [label, bad, names] of rows) {
    for (const list of [[fg, bad], [bad, fg]]) {
      const vault = new Vault(3)
      expect({ label, ...thrown(() => mask(t, list, vault), names, [g, h, other]), next: vault.next, held: vault.entries().length })
        .toEqual({ label, ...REFUSED, next: 3, held: 0 })
    }
  }
})
test('findings may come in any order, the caller array is left as it is, and numbers follow the text', () => {
  const g = fake.token('ghp_', 36), h = fake.token('hf_', 34), c = fake.token('cfut_', 48), t = `1 ${g} 2 ${h} 3 ${c} 4 ${g}`
  const given = scan(t, CTX).reverse(), before = [...given], shape = () => JSON.stringify(given.map((f) => [f.rule, f.slug, f.start, f.end, f.value.length]))
  const snapshot = shape(), out = mask(t, given, new Vault())
  expectText(out, '1 <SECRET:github-token#1> 2 <SECRET:huggingface-token#2> 3 <SECRET:cloudflare-api-token#3> 4 <SECRET:github-token#1>')
  expect([given.length === before.length && given.every((f, i) => f === before[i]), shape() === snapshot]).toEqual([true, true])
})
test('the placeholder carries the finding slug with the number the value already has', () => {
  const v = fake.token('cfut_', 48), vault = new Vault(); vault.numberFor(v, 'password', 'Password')
  const t = `x ${v}`, out = mask(t, scan(t, CTX), vault)
  expectText(out, 'x <SECRET:cloudflare-api-token#1>')
  expect(vault.entries()).toEqual([{ n: 1, slug: 'password', type: 'Password', length: 53 }])
})
test('a placeholder pasted into the text is left as it is', () => {
  const g = fake.token('ghp_', 36), t = `old <SECRET:password#3> new ${g}`, vault = new Vault()
  const out = mask(t, scan(t, CTX), vault)
  expectText(out, 'old <SECRET:password#3> new <SECRET:github-token#1>')
  expect([vault.next, vault.valueOf(3) === undefined]).toEqual([2, true])
})
test('the vault holds the exact original text, so a restore gives the text back, an invisible character included', () => {
  const v = fake.token('ghp_', 36), raw = `x ${v.slice(0, 10)}\u200B${v.slice(10)} y ${fake.token('hf_', 34)} z`, vault = new Vault()
  const out = mask(raw, scan(raw, CTX), vault)
  expect([vault.entries().length, vault.valueOf(1) === raw.slice(2, 2 + v.length + 1), restore(out, vault) === raw]).toEqual([2, true, true])
})
test('a text with every kind of finding masks clean and restores whole', () => {
  const k = new KnownValues(), known = fake.alnum(24); k.add('DB_SECRET', known)
  const ctx: ScanContext = { door: 'typed', known: k }, j = fake.jwt(), id = fake.hex(32)
  const raw = [
    `curl -H "Authorization: Bearer ${fake.token('cfut_', 48)}" https://api.cloudflare.com/client/v4/zones`,
    `GITHUB_TOKEN=${fake.token('ghp_', 36)}`,
    `the session jwt ${j.token}`,
    `DB_PASSWORD=${fake.password()}`,
    `my db secret is ${known} ok`,
    `cloudflared service install ${fake.tunnelToken()}`,
    fake.pem('RSA PRIVATE KEY').block,
    `zone_id: ${id}`,
  ].join('\n')
  const found = scan(raw, ctx), vault = new Vault(), out = mask(raw, found, vault)
  expect(found.map((f) => f.rule)).toEqual(['cloudflare-token', 'github-token', 'jwt', 'assign-password', 'known-value', 'cloudflare-tunnel-token', 'private-key-block'])
  expect({ again: scan(out, ctx).map((f) => f.rule), left: found.filter((f) => out.includes(f.value)).map((f) => f.rule) }).toEqual({ again: [], left: [] })
  expect([out.includes(j.head), out.includes(`zone_id: ${id}`), restore(out, vault) === raw, vault.next]).toEqual([true, true, true, 8])
})
test('an empty list of findings gives the text back and leaves the vault as it is', () => {
  const t = `nothing here ${fake.hex(32)}`, vault = new Vault(4)
  expect([mask(t, [], vault) === t, vault.next, vault.entries().length]).toEqual([true, 4, 0])
})
test('at the end of the safe integers the vault refuses a new number, and mask then changes nothing', () => {
  const max = Number.MAX_SAFE_INTEGER, a = fake.alnum(20), vault = new Vault(max)
  expect(vault.numberFor(a, 'k', 'K')).toBe(max)
  expect(thrown(() => vault.numberFor(fake.alnum(20), 'k', 'K'), [], [])).toEqual(REFUSED)
  expect([vault.numberFor(a, 'k', 'K'), vault.entries().length]).toEqual([max, 1])
  const g = fake.token('ghp_', 36), h = fake.token('hf_', 34), t = `${g} ${h}`, near = new Vault(max)
  expect({ ...thrown(() => mask(t, scan(t, CTX), near), [], [g, h]), next: near.next, held: near.entries().length }).toEqual({ ...REFUSED, next: max, held: 0 })
})
// The bound is an order of magnitude (constraints: timing assertions). The 300 ms budget is measured apart.
test('a megabyte text with 10,000 tokens is masked in under 1,500 ms, numbered in text order', { timeoutMs: 30_000 }, () => {
  // Tokens cut from one random pool, each made distinct by its line number: drawing 10,000
  // tokens one character at a time would take most of the test's time.
  const pool = fake.alnum(30_100), filler = ' and then the build went on with the next step of it.'
  const lines: string[] = [], expected: string[] = []
  for (let i = 0; i < 10_000; i++) {
    const head = `K${String(i).padStart(4, '0')}=`, token = 'ghp_' + pool.slice(i * 3, i * 3 + 30) + String(i).padStart(6, '0')
    lines.push(head + token + filler); expected.push(head + placeholder('github-token', i + 1) + filler)
  }
  const text = lines.join('\n') + '\n', found = scan(text, CTX), vault = new Vault()
  const cal = calibrate(), t0 = Date.now(), out = mask(text, found, vault), ms = Date.now() - t0
  expect({ megabyte: text.length >= 1_000_000, found: found.length, held: vault.entries().length, fast: within(ms, 1500, cal), same: out === expected.join('\n') + '\n' })
    .toEqual({ megabyte: true, found: 10_000, held: 10_000, fast: true, same: true })
})

// ---------- fix round 1: the placeholder module ----------

test('mask.ts re-exports the format of the placeholder module', () => {
  expect([PLACEHOLDER_RE === HOME_RE, placeholder === homePlaceholder]).toEqual([true, true])
})
test('the placeholder helpers give the same answer on every call, where the shared regex does not', () => {
  const p = placeholder('github-token', 2), t = `run ${p} now`
  PLACEHOLDER_RE.lastIndex = 0
  const shared = [PLACEHOLDER_RE.test(t), PLACEHOLDER_RE.test(t)]
  PLACEHOLDER_RE.lastIndex = 0
  expect(shared).toEqual([true, false])
  expect([hasPlaceholder(t), hasPlaceholder(t), hasPlaceholder(t), hasPlaceholder('none here'), hasPlaceholder('<SECRET:Cap#1>')]).toEqual([true, true, true, false, false])
  const one = [{ start: 4, end: 4 + p.length, slug: 'github-token', n: 2 }]
  expect([placeholdersIn(t), placeholdersIn(t)]).toEqual([one, one])
  // A stale lastIndex on the shared regex changes nothing for the helpers.
  PLACEHOLDER_RE.lastIndex = 999
  const stale = [hasPlaceholder(t), placeholdersIn(t).length]
  PLACEHOLDER_RE.lastIndex = 0
  expect(stale).toEqual([true, 1])
})
test('placeholdersIn gives only well-formed placeholders: canonical digits of a positive safe integer', () => {
  const max = Number.MAX_SAFE_INTEGER
  const t = `<SECRET:a#1> <SECRET:b#01> <SECRET:c#0> <SECRET:d#0001> <SECRET:e#9007199254740993> <SECRET:g#9007199254740992> <SECRET:f#${max}> <SECRET:H#2> <SECRET:i#3`
  expect(placeholdersIn(t).map((p) => [p.slug, p.n, t.slice(p.start, p.end) === placeholder(p.slug, p.n)])).toEqual([['a', 1, true], ['f', max, true]])
  expect(placeholdersIn('')).toEqual([])
})

// ---------- fix round 1: a number never comes to mean two things ----------

test('reserve keeps a number from being handed out, and ignores a held number and anything not a positive safe integer', () => {
  const vault = new Vault(), a = fake.alnum(20)
  expect(vault.numberFor(a, 'k', 'K')).toBe(1)
  vault.reserve(1); vault.reserve(2); vault.reserve(4)
  for (const n of NOT_NUMBERS) vault.reserve(n)
  expect(vault.next).toBe(3)
  expect([vault.numberFor(fake.alnum(20), 'k', 'K'), vault.next, vault.numberFor(fake.alnum(20), 'k', 'K'), vault.next]).toEqual([3, 5, 5, 6])
  expect([vault.valueOf(1) === a, vault.wrote(1, 'k'), vault.valueOf(2) === undefined, vault.valueOf(4) === undefined]).toEqual([true, true, true, true])
})
test('the vault records every slug it wrote for a number, and the entry keeps the first', () => {
  const v = fake.token('cfut_', 48), vault = new Vault()
  vault.numberFor(v, 'password', 'Password'); vault.numberFor(v, 'cloudflare-api-token', 'Cloudflare API token')
  expect([vault.wrote(1, 'password'), vault.wrote(1, 'cloudflare-api-token'), vault.wrote(1, 'github-token'), vault.wrote(2, 'password'), vault.entries()[0]!.slug])
    .toEqual([true, true, false, false, 'password'])
  vault.forget(1)
  expect(vault.wrote(1, 'password')).toBe(false)
})
test('the vault tells which values a rule surer than a keyword rule found, first or later, the last found first, and after an Undo too', () => {
  const vault = new Vault(), keyword = { tier: 'suspected', notify: false } as const, slot = { tier: 'likely', notify: false } as const
  const [a, b, c] = ['made up 1', 'made up 2', 'made up 3']
  const first = vault.numberFor(a, 'x', 'X', slot), later = vault.numberFor(b, 'x', 'X', keyword)
  vault.numberFor(c, 'x', 'X', keyword)
  const before = vault.surer()
  vault.numberFor(b, 'x', 'X', slot)
  // a keyword rule that finds one again changes nothing, nor does the write of a placeholder
  vault.numberFor(a, 'x', 'X', keyword)
  vault.numberFor(c, 'x', 'X')
  const after = vault.surer()
  vault.forget(later)
  const gone = vault.surer()
  vault.putBack(later, b, 'x', 'X', keyword)
  expect([before, after, gone, vault.surer()]).toEqual([[first], [later, first], [first], [later, first]])
})
test('a value that a surer rule finds again is the last found, also when it is told by its number', () => {
  const vault = new Vault(), keyword = { tier: 'suspected', notify: false } as const, slot = { tier: 'likely', notify: false } as const
  const [a, b, c] = ['made up 1', 'made up 2', 'made up 3'].map((v, i) => vault.numberFor(v, 'x', 'X', i < 2 ? slot : keyword)) as [number, number, number]
  const before = vault.surer()
  vault.numberFor('made up 1', 'x', 'X', slot)
  const again = vault.surer()
  // the third by its number alone, then the second the same way
  vault.setSurer(c)
  vault.setSurer(b)
  const told = vault.surer()
  // a number the vault does not hold says nothing, also when it is handed out later
  vault.setSurer(4)
  vault.numberFor('made up 4', 'x', 'X', keyword)
  vault.forget(c)
  vault.setSurer(c)
  expect([before, again, told, vault.surer()]).toEqual([[b, a], [a, b], [b, c, a], [b, a]])
})
test('what a surer rule found in the place of a value stands beside the value, leaves with it and comes back with it', () => {
  const vault = new Vault(), keyword = { tier: 'suspected', notify: false } as const, slot = { tier: 'likely', notify: false } as const
  const [a, b] = ['made up 1', 'app:made up 2@host'].map((v, i) => vault.numberFor(v, 'x', 'X', i < 1 ? slot : keyword)) as [number, number]
  // the value around it is no find by itself, until a surer rule finds the whole of it too
  vault.setSurer(b, ['made up 2'])
  const part = vault.surerTexts()
  vault.setSurer(b, ['made up 2', 'app:made', 'app:made up 2@host'])
  const held = vault.surerTexts()
  vault.forget(b)
  const gone = vault.surerTexts()
  vault.putBack(b, 'app:made up 2@host', 'x', 'X', keyword)
  expect([a, part, held, gone, vault.surerTexts()]).toEqual([1, ['made up 2', 'made up 1'], ['app:made up 2@host', 'made up 2', 'app:made', 'made up 1'], ['made up 1'], held])
  expect([JSON.stringify(vault), String(vault), Object.keys(vault)].some((x) => x.includes('made'))).toBe(false)
})
test('same call: a pasted placeholder keeps its meaning, the new value gets another number, and the restore is exact', () => {
  const g = fake.token('ghp_', 36), raw = `use <SECRET:github-token#1> here, and the new one is ${g}`, vault = new Vault()
  const out = mask(raw, scan(raw, CTX), vault)
  expectText(out, 'use <SECRET:github-token#1> here, and the new one is <SECRET:github-token#2>')
  expect([vault.valueOf(1) === undefined, vault.valueOf(2) === g, vault.next, restore(out, vault) === raw]).toEqual([true, true, 3, true])
})
test('later call: a pasted number is never handed out, and the first output still restores exactly', () => {
  const vault = new Vault(), raw1 = `old <SECRET:password#3> and ${fake.token('ghp_', 36)}`
  const out1 = mask(raw1, scan(raw1, CTX), vault)
  for (const v of [fake.token('hf_', 34), fake.token('cfut_', 48)]) {
    const t = `next ${v}`
    mask(t, scan(t, CTX), vault)
  }
  expectText(out1, 'old <SECRET:password#3> and <SECRET:github-token#1>')
  expect({ numbers: vault.entries().map((e) => e.n), three: vault.valueOf(3) === undefined, exact: restore(out1, vault) === raw1, next: vault.next })
    .toEqual({ numbers: [1, 2, 4], three: true, exact: true, next: 5 })
})
test('what a surer rule found at the places of a number is let go of when the caller says that no Undo brings it back, and not while it is held', () => {
  const v = new Vault(1), a = fake.password(), b = fake.password(), first = { tier: 'suspected', notify: true } as const
  for (const x of [a, b]) v.setSurer(v.numberFor(x, 'password', 'Password', first), [`admin:${x}`])
  const texts = (): number[] => v.surerTexts().map((t) => t.length - 'admin:'.length)
  v.letGo(1)
  const held = texts()
  for (const n of [1, 2]) v.forget(n)
  v.letGo(1)
  for (const [n, x] of [[1, a], [2, b]] as const) v.putBack(n, x, 'password', 'Password', first)
  expect([held, v.surer(), texts()]).toEqual([[b.length, a.length], [2], [b.length]])
})

test('a placeholder from another conversation with a slug this vault never wrote for its number is not restored', () => {
  const vault = new Vault(); vault.numberFor(fake.token('cfut_', 48), 'cloudflare-api-token', 'Cloudflare API token')
  expect(restore('<SECRET:github-token#1>', vault)).toBe('<SECRET:github-token#1>')
  expect(restore('a <SECRET:cloudflare-api-token#1> b', vault) === `a ${vault.valueOf(1)} b`).toBe(true)
})
test('#01, #0001 and a number beyond the safe integers are never restored, and never reserved', () => {
  const v = fake.alnum(20), vault = new Vault(); vault.numberFor(v, 'x', 'X')
  for (const t of ['<SECRET:x#01>', '<SECRET:x#0001>', '<SECRET:x#0>', '<SECRET:x#9007199254740993>', '<SECRET:x#1 >', '<SECRET:X#1>', 'SECRET:x#1>']) {
    expect({ t, same: restore(t, vault) === t }).toEqual({ t, same: true })
  }
  const g = fake.token('ghp_', 36), raw = `<SECRET:x#01> <SECRET:x#0001> ${g}`, fresh = new Vault()
  expectText(mask(raw, scan(raw, CTX), fresh), '<SECRET:x#01> <SECRET:x#0001> <SECRET:github-token#1>')
  const max = Number.MAX_SAFE_INTEGER, near = new Vault(max), far = `<SECRET:x#9007199254740992> <SECRET:x#9007199254740993> ${g}`
  expectText(mask(far, scan(far, CTX), near), `<SECRET:x#9007199254740992> <SECRET:x#9007199254740993> <SECRET:github-token#${max}>`)
})
test('restore is one pass: a value that holds a placeholder is put back once', () => {
  const inner = '<SECRET:x#1>', vault = new Vault()
  vault.reserve(1)
  const n = vault.numberFor('Abc' + inner + 'd9!ef', 'password', 'Password')
  expect([n, restore(placeholder('password', n), vault) === 'Abc' + inner + 'd9!ef']).toEqual([2, true])
})
test('a text of ten findings masks and restores exactly', () => {
  const k = new KnownValues(), known = fake.alnum(24); k.add('DB_SECRET', known)
  const ctx: ScanContext = { door: 'typed', known: k }, j = fake.jwt()
  const raw = [
    `curl -H "Authorization: Bearer ${fake.token('cfut_', 48)}" https://api.cloudflare.com/client/v4/zones`,
    `GITHUB_TOKEN=${fake.token('ghp_', 36)}`,
    `the session jwt ${j.token}`,
    `DB_PASSWORD=${fake.password()}`,
    `my db secret is ${known} ok`,
    `cloudflared service install ${fake.tunnelToken()}`,
    fake.pem('RSA PRIVATE KEY').block,
    `hf ${fake.token('hf_', 34)} and npm ${fake.token('npm_', 36)}`,
    `slack ${fake.token('xoxb-', 40)}`,
    `zone_id: ${fake.hex(32)}`,
  ].join('\n')
  const found = scan(raw, ctx), vault = new Vault(), out = mask(raw, found, vault)
  expect({ count: found.length, exact: restore(out, vault) === raw, again: scan(out, ctx).length }).toEqual({ count: 10, exact: true, again: 0 })
})
test('the mask error names a rule id only when it fits the id format, and refuses a slug that is not a string in the format', () => {
  const g = fake.token('ghp_', 36), t = `a ${g} b`, [f] = scan(t, CTX) as [Finding]
  const vault = new Vault()
  const odd = errorOf(() => mask(t, [{ ...f, rule: g, end: t.length + 1 }], vault), [g])
  let msg = ''
  try { mask(t, [{ ...f, rule: 'Not An Id', end: t.length + 1 }], vault) } catch (e) { msg = e instanceof Error ? e.message : '' }
  expect([odd, msg.includes('unknown rule'), msg.includes('Not An Id')]).toEqual([{ error: 'RangeError', clean: true }, true, false])
  for (const slug of [undefined, 123, 'Git_Hub']) {
    expect({ slug: String(slug), ...errorOf(() => mask(t, [{ ...f, slug: slug as unknown as string }], vault), [g]) }).toEqual({ slug: String(slug), error: 'RangeError', clean: true })
  }
  expect([vault.next, vault.entries().length]).toEqual([1, 0])
})

// ---------- fix round 1: a second scan of Shield's own output is clean ----------

const SLOTS = [
  'password: V', 'the password is V', '{"token": "V"}', 'export API_KEY=V', 'SESSION_TOKEN=V', 'X-Auth-Key: V', 'auth:\n  secret: V\n  user: x',
  'Cookie: session=V', 'https://h.example/x?page=2&token=V', 'tool --token V --verbose', 'sshpass -p V ssh root@h', 'machine h login u password V',
]
const count = (s: string, c: string): number => s.split(c).length - 1

test('a JWT in a slot or after a keyword keeps its head and payload, and its masked form scans clean', () => {
  SLOTS.forEach((tpl, i) => {
    const j = fake.jwt(), raw = tpl.replace('V', () => j.token), out = mask(raw, scan(raw, CTX), new Vault())
    expect({ i, again: scan(out, CTX).map((f) => f.rule), head: out.includes(`${j.head}.<SECRET:jwt-signature#1>`) }).toEqual({ i, again: [], head: true })
  })
})
test('a ghp token and a password in a slot or after a keyword are masked once, the second scan is empty and no stray > is left', () => {
  for (const [kind, make] of [['ghp', () => fake.token('ghp_', 36)], ['password', () => fake.password()]] as const) {
    SLOTS.forEach((tpl, i) => {
      const v = make(), raw = tpl.replace('V', () => v), out = mask(raw, scan(raw, CTX), new Vault())
      const again = scan(out, CTX), twice = mask(out, again, new Vault(9))
      expect({ kind, i, again: again.map((f) => f.rule), left: out.includes(v), stray: count(twice, '>') - phs(twice).length - (count(raw, '>') - phs(raw).length) })
        .toEqual({ kind, i, again: [], left: false, stray: 0 })
    })
  }
})
test('a real value next to a placeholder is still found', () => {
  const s = fake.alnum(32), raw = `token=<SECRET:x#1>&key=${s}`, found = scan(raw, CTX), at = raw.indexOf(s)
  expect(found.map((f) => ({ covers: f.start <= at && f.end >= at + s.length, holdsPlaceholder: hasPlaceholder(f.value) })))
    .toEqual([{ covers: true, holdsPlaceholder: false }])
})
test('two short pieces around a placeholder give no finding', () => {
  expect(scan('password: Abc<SECRET:x#1>d9!ef', CTX).map((f) => f.rule)).toEqual([])
})

// ---------- final fix round 2 ----------

test('putBack restores a forgotten number only: never one not handed out, one that holds a value, or a value held under another number', () => {
  const v = fake.alnum(30), w = fake.alnum(30), vault = new Vault()
  const n = vault.numberFor(v, 'password', 'Password', { tier: 'likely', notify: false })
  const m = vault.numberFor(w, 'password', 'Password')
  const holding = vault.putBack(m, fake.alnum(30), 'password', 'Password')
  vault.forget(n)
  const never = vault.putBack(vault.next, v, 'password', 'Password')
  const other = vault.putBack(n, w, 'password', 'Password')
  const back = vault.putBack(n, v, 'password', 'Password', { tier: 'likely', notify: false })
  const twice = vault.putBack(n, v, 'password', 'Password')
  expect([holding, never, other, back, twice, vault.valueOf(n) === v, vault.numberFor(v, 'x', 'X') === n, vault.entry(n)?.first?.tier]).toEqual([false, false, false, true, false, true, true, 'likely'])
})

test('a value as Markdown writes it has the number of the value that was meant, where a finding brings none and where a surer rule found it', () => {
  const v = fake.token('ghp_', 36), md = v.replace(/_/g, '\\_'), raw = `use ${md} and ${v}`, vault = new Vault(1)
  const at = (value: string, start: number): Finding => ({ rule: 'test-rule', slug: 'github-token', type: 'GitHub token', tier: 'certain', start, end: start + value.length, value, reason: 'a test finding', notify: true })
  const out = mask(raw, [at(md, 4), at(v, raw.length - v.length)], vault), one = placeholder('github-token', 1)
  expect([out === `use ${one} and ${one}`, vault.valueOf(1) === v, restore(out, vault) === `use ${v} and ${v}`]).toEqual([true, true, true])
  vault.setSurer(1, [md])
  expect(vault.surerTexts().map((t) => t === v)).toEqual([true])
})
