import { expect, test } from 'claude-code/testing'
import { drawn } from './gen/drawn'
import { seeded } from './gen/megabytes'
import { calibrate, timed, within } from './gen/timing'
import { ScanOverrun, type ScanLimits } from './limits'
import { mask, restore, Vault } from './mask'
import { applyMask, CERTAIN, EXACT, FED_CAP, findIn, holdsKeyMarker, KEYS, MODEL_RULE, OUTPUT, RELEASED_KEPT, SessionValues, STRONG, teachable, TYPED, type Found, type MaskOutcome, type Policy } from './pipeline'
import { isSlug, placeholdersIn } from './placeholder'
import { fake } from './samples'
import { isNumberedName } from './teachable'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import type { Finding } from './types'

// Every assertion compares numbers, slugs, lengths and booleans, never a text that could hold a
// generated value.

// Base64 of the UTF-8 bytes of a text.
function b64utf8(s: string): string {
  let bin = ''
  for (const b of new TextEncoder().encode(s)) bin += String.fromCharCode(b)
  return btoa(bin)
}

// Whether any of the values is still in the text.
const holdsAny = (text: string, values: string[]): boolean => values.some((v) => text.includes(v))
const numbers = (out: MaskOutcome): number[] => out.masked.map((m) => m.n)
const run = (t: string, s: SessionValues, policy: Policy = TYPED, door: Found['door'] = 'typed'): MaskOutcome => applyMask(findIn(t, door, policy, s), s)
const rep = (unit: string, n: number): string => unit.repeat(Math.ceil(n / unit.length)).slice(0, n)

// A Found made by hand, for the feeding rules and the misfit rows.
function foundOf(raw: string, findings: Finding[], s: SessionValues, policy: Policy = TYPED): Found {
  return { raw, door: 'typed', policy, findings, limits: undefined, epoch: s.epoch, marked: new Set() }
}
function made(t: string, value: string, tier: Finding['tier'], slug = 'password', rule = 'test-rule'): Finding {
  const start = t.indexOf(value)
  return { rule, slug, type: 'Test value', tier, start, end: start + value.length, value, reason: 'a test finding', notify: false }
}
// The session as numbers: held entries, known names, epoch.
const stateOf = (s: SessionValues): [number, string[], number] => [s.vault.entries().length, s.known.names().sort(), s.epoch]

test('a value found once is masked where it repeats with no rule around it, under the same number', () => {
  const v = fake.hex(37), t = `X-Auth-Key: ${v}\nthe same key again ${v}`, s = new SessionValues(1)
  const out = applyMask(findIn(t, 'typed', TYPED, s), s)
  expect(out.text.includes(v)).toBe(false); expect(new Set(out.masked.map(m => m.n))).toEqual(new Set([1]))
})

test('a value masked in an earlier text is masked later in plain, base64 and URL form under its first number', () => {
  const p = fake.password() + '@z', s = new SessionValues(1)
  expect(numbers(run(`password: ${p}`, s))).toEqual([1])
  const forms = [p, b64utf8(p), encodeURIComponent(p)]
  expect(forms[2] !== p).toBe(true)
  for (const form of forms) {
    const out = run(`look at ${form} here`, s)
    expect([holdsAny(out.text, forms), numbers(out)]).toEqual([false, [1]])
  }
  expect(s.vault.entries().length).toBe(1)
})

test('a known hit keeps the slug, type, tier and notify of its first finding', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  const first = findIn(`X-Auth-Key: ${v}`, 'typed', TYPED, s)
  applyMask(first, s)
  const f0 = first.findings[0]!
  const later = findIn(`alone ${v} here`, 'typed', TYPED, s).findings
  expect(later.map((f) => [f.rule, f.n, f.slug === f0.slug, f.type === f0.type, f.tier, f.notify, f.known, f.reason])).toEqual([
    ['known-value', 1, true, true, 'likely', false, '#1', 'matches a value masked earlier in this session'],
  ])
  const out = run(`alone ${v} here`, s)
  expect([out.text.includes(v), out.masked.map((m) => [m.n, m.slug === f0.slug])]).toEqual([false, [[1, true]]])
})

// A keyword rule finds the first text's value, so the vault does not count it as surer by itself. In the second
// text a rule surer than that finds something in its place, and the known value takes the finding.
test('what a surer rule finds in the place of a known value is told by the number that masks the place', () => {
  const v = fake.alnum(24), pair = `admin:${v}`
  const later = (first: string, second: string, keep?: (found: Found) => boolean[]): [number[], number[], number[], boolean, string[]] => {
    const s = new SessionValues(1)
    run(first, s)
    const before = s.vault.surer(), found = findIn(second, 'typed', TYPED, s)
    const out = applyMask(found, s, keep?.(found))
    // the credential, as the surer rule found it
    return [before, numbers(out), s.vault.surer(), s.vault.surerTexts().some((x) => x === v || x === btoa(pair)), out.masked.map((m) => m.rule)]
  }
  const known = ['known-value']
  // the value itself, a part of it, and a part of it in base64
  expect(later(`password: ${v}`, `Authorization: Bearer ${v}`)).toEqual([[], [1], [1], true, known])
  expect(later(`password: ${pair}`, `curl -u ${pair} https://api.corp-internal.net/x`)).toEqual([[], [1], [1], true, known])
  expect(later(`password: ${pair}`, `Authorization: Basic ${btoa(pair)}`)).toEqual([[], [1], [1], true, known])
  // more than the known value: the place has a number of its own, and that one tells it
  expect(later(`password: ${v}`, `Authorization: Bearer svc.${v}`)).toEqual([[], [2], [2], false, known])
  expect(later(`password: ${v}`, `Authorization: Basic ${btoa(pair)}`)).toEqual([[], [2], [2], true, known])
  // the known value stands before what the surer rule finds, and a keyword rule takes both
  expect(later(`password: ${v}`, `credentials: ${v}:${fake.token('ghp_', 36)}`)).toEqual([[], [2], [2], false, known])
  // no surer rule there, and one whose finding the door drops
  expect(later(`password: ${v}`, `and once more ${v}`)).toEqual([[], [1], [], false, known])
  expect(later(`password: ${v}`, `Authorization: Bearer ${v}`, (found) => found.findings.map(() => false))).toEqual([[], [], [], false, []])
})
test('a credential that a surer rule found in a longer value leaves the vault for good when its release is too old for an Undo', () => {
  const x = fake.alnum(24), pair = `admin:${x}`, s = new SessionValues(1)
  run(`credentials: ${pair}`, s)
  run(`curl -u ${pair} https://api.corp-internal.net/x`, s)
  const n = s.vault.entries().find((e) => s.vault.valueOf(e.n) === pair)!.n
  // what the vault says of the pair when it is put back by hand, as an Undo puts it back
  const told = (): boolean => {
    const isBack = s.vault.putBack(n, pair, 'credentials', 'Credentials'), isTold = s.vault.surerTexts().some((t) => t.includes(x) && t !== pair)
    s.vault.forget(n)
    return isBack && isTold
  }
  s.release(n)
  const kept = told()
  for (let i = 0; i < RELEASED_KEPT; i++) {
    run(`password: ${fake.password()}`, s)
    s.release(s.vault.next - 1)
  }
  expect([kept, s.unrelease(n), told()]).toEqual([true, false, false])
})

test('a call that throws leaves the vault without what a surer rule found in the place of a known value', () => {
  const v = fake.alnum(24), t = `Authorization: Bearer ${v}\npassword: ${fake.password()}`, places = new Set<boolean>()
  for (let allowed = -1; allowed < 60; allowed++) {
    const s = new SessionValues(1)
    run(`password: ${v}`, s)
    let reads = 0, armed = false
    const found = findIn(t, 'typed', TYPED, s, { now: () => (armed ? reads++ : -100), deadline: allowed })
    armed = true
    let err: unknown
    try { applyMask(found, s) } catch (e) { err = e }
    places.add(err === undefined)
    expect([allowed, s.vault.surer()]).toEqual([allowed, err === undefined ? [1] : []])
  }
  expect(places.size).toBe(2)
})

test('a suspected value of ID shape and a value under 8 characters are not fed, a suspected password is', () => {
  const id = fake.hex(32), short = 'aB3%xY7', p = fake.password(), s = new SessionValues(1)
  const t = `one ${id} two ${short} three ${p}`
  const out = applyMask(foundOf(t, [made(t, id, 'suspected'), made(t, short, 'suspected'), made(t, p, 'suspected')], s), s)
  expect([numbers(out), holdsAny(out.text, [id, short, p])]).toEqual([[1, 2, 3], false])
  expect(s.known.names()).toEqual(['#3'])
  for (const [value, masked] of [[id, false], [short, false], [p, true]] as const) {
    const later = run(`again ${value} again`, s)
    expect([later.masked.length > 0, later.text.includes(value)]).toEqual([masked, !masked])
  }
})

test('an ID-shaped value from a likely or certain finding is fed', () => {
  const id = fake.hex(32), s = new SessionValues(1), t = `one ${id}`
  applyMask(foundOf(t, [made(t, id, 'likely')], s), s)
  expect(s.known.names()).toEqual(['#1'])
})

test('of a JWT only the signature is masked, also the second time, under one number', () => {
  const j = fake.jwt(), s = new SessionValues(1)
  for (let i = 0; i < 2; i++) {
    const t = `Authorization: Bearer ${j.token}`, out = run(t, s)
    expect([out.text.includes(j.head + '.<SECRET:jwt-signature#1>'), out.text.includes(j.signature), out.text.length, numbers(out)]).toEqual([true, false, t.length - j.signature.length + '<SECRET:jwt-signature#1>'.length, [1]])
  }
  expect([s.vault.entries().length, s.known.size]).toEqual([1, 0])
})

test('a JWT signature is told by the rule id, not the slug', () => {
  const v = fake.alnum(30), s = new SessionValues(1), t = `x ${v}`
  applyMask(foundOf(t, [made(t, v, 'certain', 'jwt-signature', 'some-rule')], s), s)
  expect(s.known.names()).toEqual(['#1'])
  const w = fake.alnum(30), s2 = new SessionValues(1), t2 = `x ${w}`
  applyMask(foundOf(t2, [made(t2, w, 'certain', 'other-slug', 'jwt')], s2), s2)
  expect(s2.known.size).toBe(0)
})

test('the same token inside a wider finding and alone: no raw copy is left', () => {
  const g = fake.token('ghp_', 36), t = `A=${g}\nsecret: ${g}+tail`, s = new SessionValues(1)
  expect(applyMask(findIn(t, 'typed', TYPED, s), s).text.includes(g)).toBe(false)
})

test('release(n) lets later texts pass and the number is never handed out again', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  run(`X-Auth-Key: ${v}`, s)
  expect([s.isHeld(1), s.known.names()]).toEqual([true, ['#1']])
  s.release(1)
  expect([s.isHeld(1), s.known.size]).toEqual([false, 0])
  const later = run(`alone ${v} here`, s)
  expect([later.masked.length, later.text === `alone ${v} here`]).toEqual([0, true])
  expect(numbers(run(`X-Auth-Key: ${fake.hex(37)}`, s))).toEqual([2])
  s.release(99)
  expect(s.isHeld(2)).toBe(true)
})

test('EXACT runs known values only: an unknown prefixed token passes, a known one is masked', () => {
  const unknown = fake.token('ghp_', 36), mine = fake.token('ghp_', 36), s = new SessionValues(1)
  s.setMine([{ name: 'GITHUB_TOKEN', value: mine }])
  const t = `a ${unknown} b ${mine}`
  const f = findIn(t, 'tool-result', EXACT, s)
  expect(f.findings.map((x) => [x.rule, x.known, x.value === mine])).toEqual([['known-value', 'GITHUB_TOKEN', true]])
  const out = applyMask(f, s)
  expect([out.text.includes(unknown), out.text.includes(mine), out.isPartly]).toEqual([true, false, false])
})

test('setMine replaces the earlier set, refuses short values and placeholders, and keeps every #n', () => {
  const a = fake.alnum(30), d = fake.alnum(30), fed = fake.hex(37), s = new SessionValues(1)
  run(`X-Auth-Key: ${fed}`, s)
  const r = s.setMine([
    { name: 'A', value: a },
    { name: 'B', value: 'short' },
    { name: 'C', value: '<SECRET:password#1>' },
    { name: '#7', value: fake.alnum(30) },
    { name: 'A', value: fake.alnum(30) },
  ])
  expect(r).toEqual({ added: ['A'], refused: ['B', 'C', '#7', 'A'] })
  expect(s.known.names().sort()).toEqual(['#1', 'A'])
  expect(s.setMine([{ name: 'D', value: d }])).toEqual({ added: ['D'], refused: [] })
  expect(s.known.names().sort()).toEqual(['#1', 'D'])
  const out = run(`x ${a} y ${d} z ${fed}`, s)
  expect([out.text.includes(a), out.text.includes(d), out.text.includes(fed)]).toEqual([true, false, false])
})

test('a fed value that equals a My secrets value stays known when the name is dropped', () => {
  const v = fake.alnum(30), s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: v }])
  expect(numbers(run(`v ${v}`, s))).toEqual([1])
  s.setMine([])
  run(`X-Auth-Key: ${v}`, s)
  const out = run(`again ${v}`, s)
  expect([out.text.includes(v), numbers(out)]).toEqual([false, [1]])
})

test('the plain, base64 and escaped forms of one My secrets value share one number, and the vault holds the value', () => {
  const v = fake.password() + '"x', s = new SessionValues(5)
  s.setMine([{ name: 'DB_PASS', value: v }])
  const forms = [v, b64utf8(v), JSON.stringify(v).slice(1, -1)]
  expect(forms[2] !== v).toBe(true)
  const out = run(`a ${forms[1]} b ${forms[2]} c ${forms[0]}`, s)
  expect([holdsAny(out.text, forms), numbers(out), out.masked.map((m) => m.isNew)]).toEqual([false, [5, 5, 5], [true, false, false]])
  expect([s.vault.valueOf(5) === v, out.masked[0]!.slug, out.masked[0]!.type, out.masked[0]!.tier, out.masked[0]!.notify]).toEqual([true, 'db-pass', 'your DB_PASS', 'certain', true])
})

test('release of a My secrets number drops the name from the known list too', () => {
  const v = fake.alnum(30), s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: v }])
  run(`v ${v}`, s)
  s.release(1)
  expect([s.known.size, run(`v ${v}`, s).masked.length]).toEqual([0, 0])
})

test('a slug from a Hebrew or very long name stays a valid slug, and a type keeps no line break', () => {
  const s = new SessionValues(1)
  const names = ['\u05de\u05e4\u05ea\u05d7', 'A'.repeat(100), 'LINE\nBREAK\r\u2028\u0007NAME' + 'x'.repeat(80), '__CF__TOKEN__']
  const values = names.map(() => fake.alnum(30))
  s.setMine(names.map((name, i) => ({ name, value: values[i]! })))
  const found = findIn(values.join(' '), 'typed', TYPED, s), f = found.findings
  expect(f.map((x) => [isSlug(x.slug), x.slug.length <= 40, /[\u0000-\u001f\u007f\u2028\u2029]/.test(x.type), Array.from(x.type).length <= 60])).toEqual(names.map(() => [true, true, false, true]))
  expect([f[0]!.slug, f[1]!.slug.length, f[3]!.slug]).toEqual(['known-value', 40, 'cf-token'])
  expect(applyMask(found, s).masked.length).toBe(4)
})

test('a misfit Found throws a RangeError whose message holds no value, and a keep list of the wrong length too', () => {
  const v = fake.token('ghp_', 36), t1 = `x ${v}`, s = new SessionValues(1)
  const f1 = findIn(t1, 'typed', TYPED, s)
  const misfit: Found = { ...f1, raw: `yy ${fake.token('ghp_', 36)}` }
  for (const call of [() => applyMask(misfit, s), () => applyMask(f1, s, [true, true])]) {
    let err: unknown
    try { call() } catch (e) { err = e }
    expect([err instanceof RangeError, String((err as Error).message).includes(v)]).toEqual([true, false])
  }
  expect(stateOf(s)).toEqual([0, [], 0])
  expect(s.vault.next).toBe(1)
})

// ---------- beyond the brief ----------

test('policies: STRONG drops keyword findings, CERTAIN drops slot findings, both keep prefix tokens', () => {
  const g = fake.token('ghp_', 36), h = fake.hex(37), p = fake.password()
  const t = `A=${g}\nX-Auth-Key: ${h}\npassword: ${p}`
  const got = (policy: Policy): boolean[] => {
    const f = findIn(t, 'typed', policy, new SessionValues(1)).findings
    return [g, h, p].map((v) => f.some((x) => x.value === v))
  }
  expect([got(TYPED), got(STRONG), got(CERTAIN), got(EXACT)]).toEqual([[true, true, true], [true, true, false], [true, false, false], [false, false, false]])
})

test('findIn changes neither the vault nor the known list, and carries the text, policy, limits and epoch', () => {
  const s = new SessionValues(1), t = `X-Auth-Key: ${fake.hex(37)}`, limits: ScanLimits = { now: () => 0, deadline: 1 }
  const f = findIn(t, 'command', STRONG, s, limits)
  expect([f.findings.length, f.raw === t, f.door, f.policy.id, f.limits === limits, f.epoch]).toEqual([1, true, 'command', 'strong', true, 0])
  expect(stateOf(s)).toEqual([0, [], 0])
})

test('Masked: at is the placeholder offset in the output, length the original span, isNew once per new number', () => {
  const v = fake.hex(37), w = fake.token('ghp_', 36), s = new SessionValues(1)
  run(`old ${w}`, s)
  const out = run(`X-Auth-Key: ${v} and ${w} and ${v}`, s)
  expect(out.masked.map((m) => [m.n, m.isNew, m.length, out.text.slice(m.at).startsWith(`<SECRET:${m.slug}#${m.n}>`)])).toEqual([
    [2, true, 37, true],
    [1, false, 40, true],
    [2, false, 37, true],
  ])
  expect([out.masked[2]!.rule, out.masked[2]!.tier]).toEqual(['known-value', 'likely'])
})

test('a pasted placeholder stays, its number is never handed out, and a fed value next to it is masked', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  const t = `<SECRET:password#2> X-Auth-Key: ${v} and ${v}<SECRET:password#2>`
  const out = run(t, s)
  expect([out.text.includes(v), placeholdersIn(out.text).map((p) => p.n), numbers(out)]).toEqual([false, [2, 1, 1, 2], [1, 1]])
  expect(numbers(run(`X-Auth-Key: ${fake.hex(37)}`, s))).toEqual([3])
})

test('a text with only a pasted placeholder still reserves its number when the door calls applyMask', () => {
  const s = new SessionValues(1), out = run('look at <SECRET:header-secret#1> please', s)
  expect([out.masked.length, s.vault.next]).toEqual([0, 2])
})

test('a known hit the scan merged into a wider finding takes a number of its own, so no number means two texts', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  run(`X-Auth-Key: ${v}`, s)
  const t = `secret: ${v}+tail`, f = findIn(t, 'typed', TYPED, s)
  expect(f.findings.map((x) => [x.known, x.n, x.value === `${v}+tail`])).toEqual([['#1', undefined, true]])
  const out = applyMask(f, s)
  expect([out.text.includes(v), numbers(out), s.vault.valueOf(1) === v, s.vault.valueOf(2) === `${v}+tail`]).toEqual([false, [2], true, true])
})

test('mask with Finding.n writes that number and refuses a number the vault does not hold', () => {
  const vault = new Vault(1), v = fake.hex(37), w = fake.hex(37)
  vault.numberFor(v, 'secret', 'Secret')
  const t = `a ${w}`, f: Finding = { rule: 'r', slug: 'other', type: 'Other', tier: 'certain', start: 2, end: 2 + w.length, value: w, reason: 'r', notify: false }
  expect(mask(t, [{ ...f, n: 1 }], vault) === 'a <SECRET:other#1>').toBe(true)
  expect([vault.next, vault.wrote(1, 'other')]).toEqual([2, true])
  let err: unknown
  try { mask(t, [{ ...f, n: 9 }], vault) } catch (e) { err = e }
  expect([err instanceof RangeError, String((err as Error).message).includes(w)]).toEqual([true, false])
})

test('seam: a value found by a slot rule in one place and standing alone inside a longer word in another', () => {
  const v = fake.hex(37), s = new SessionValues(1), t = `X-Auth-Key: ${v}\nzz${v}qq and path/${v}.log`
  const out = run(t, s)
  expect([out.text.includes(v), numbers(out), placeholdersIn(out.text).length]).toEqual([false, [1, 1, 1], 3])
})

test('a megabyte with 2,000 repeats of one token: one number, under 1,500 ms', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  const filler = 'the quick brown fox jumps over the lazy dog and keeps running along the river bank. '
  const parts = [`X-Auth-Key: ${v}\n`]
  for (let i = 1; i < 2000; i++) parts.push(filler.repeat(6), v, '\n')
  const t = parts.join('')
  expect(t.length > 1_000_000 && t.length < 1_100_000).toBe(true)
  const cal = calibrate(), t0 = performance.now()
  const out = applyMask(findIn(t, 'typed', TYPED, s), s)
  const ms = performance.now() - t0
  expect([out.text.includes(v), new Set(numbers(out)).size, out.masked.length, out.isPartly]).toEqual([false, 1, 2000, true])
  expect(within(ms, 1500 * (t.length / 1_000_000), cal)).toBe(true)
})

// ---------- fix round 1 ----------

// applyMask takes about 1 ms here on a quiet machine, findIn up to 30 ms. The bound is 50 ms (10
// times a 5 ms findIn) on a quiet machine, scaled by a calibration (gen/timing.ts), not a ratio of
// two single timings.
test('a periodic value after --password: applyMask stays within its calibrated bound, and the value is not fed', { timeoutMs: 60_000 }, () => {
  for (const size of [20_000, 100_000, 200_000]) {
    const t = '--password ' + rep('a=', size - 11), s = new SessionValues(1)
    const found = findIn(t, 'typed', TYPED, s)
    let out: MaskOutcome | undefined
    const r = timed(50, () => void (out = applyMask(found, s)))
    expect([size, found.findings.length > 0, out?.masked.length === found.findings.length, s.known.size, r.ms < r.bound]).toEqual([size, true, true, 0, true])
  }
})

test('the feed refuses a long value, a long unit repeated, few distinct characters and a piece of a placeholder', () => {
  const cases: [string, string, boolean][] = [
    ['4097 characters', fake.alnum(4097), false],
    ['4096 characters', fake.alnum(4096), true],
    ['a unit of 12 repeated 3 times (36, short: fed)', rep(fake.alnum(12), 36), true],
    ['64 characters of 7 kinds (short: fed)', Array.from({ length: 64 }, (_, i) => 'abcdefg'[i < 7 ? i : Math.floor(Math.random() * 7)]).join(''), true],
    ['a unit of 64 repeated twice', rep(fake.alnum(64), 128), false],
    ['80 characters of 7 kinds', Array.from({ length: 80 }, () => 'abcdefg'[Math.floor(Math.random() * 7)]).join(''), false],
    ['a placeholder piece', '<SECRET:cloudflare-api-to', false],
    ['a password', fake.password(), true],
  ]
  for (const [name, v, fed] of cases) {
    const s = new SessionValues(1), t = `x ${v}`
    applyMask(foundOf(t, [made(t, v, 'likely')], s), s)
    expect([name, s.known.size === 1]).toEqual([name, fed])
  }
})

test('interleaving: a value fed by another call in the gap is masked at apply time', () => {
  const v = fake.hex(37), g = fake.token('ghp_', 36)
  const shapes: [string, (s: SessionValues) => string][] = [
    ['bare copy, no finding', () => `see ${v} there`],
    ['bare copy and another token', () => `see ${v} and ${g}`],
    ['base64 copy', () => `blob ${b64utf8(v)} end`],
  ]
  for (const [name, make] of shapes) {
    const s = new SessionValues(1), a = `X-Auth-Key: ${v}`, b = make(s)
    const fa = findIn(a, 'typed', TYPED, s), fb = findIn(b, 'typed', TYPED, s)
    applyMask(fa, s)
    const out = applyMask(fb, s)
    expect([name, out.text.includes(v), out.text.includes(g), out.masked.some((m) => m.n === 1)]).toEqual([name, false, false, true])
  }
  const m = fake.alnum(30), s = new SessionValues(1), a = `X-Auth-Key: ${fake.hex(37)}`, b = `mine ${m} here`
  const fa = findIn(a, 'typed', TYPED, s), fb = findIn(b, 'tool-result', EXACT, s)
  s.setMine([{ name: 'MINE', value: m }])
  applyMask(fa, s)
  const out = applyMask(fb, s)
  expect([out.text.includes(m), out.masked.map((x) => x.slug)]).toEqual([false, ['mine']])
})

test('a dropped finding stays dropped: the plain copies stay raw when only the base64 copy is kept', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  run(`X-Auth-Key: ${v}`, s)
  const t = `a ${v} b ${b64utf8(v)} c ${v}`, found = findIn(t, 'tool-result', EXACT, s)
  expect(found.findings.length).toBe(3)
  s.setMine([{ name: 'OTHER', value: fake.alnum(30) }]) // the epoch moves, so the second pass runs
  const out = applyMask(found, s, [false, true, false])
  expect([out.masked.length, out.text.split(v).length - 1, out.text.includes(b64utf8(v))]).toEqual([1, 2, false])
})

test('a throw undoes the call: the session is as before, and the same text later gets fresh numbers marked new', () => {
  const v = fake.hex(37), t = `X-Auth-Key: ${v}\nagain ${v}`
  const places = new Set<string>()
  for (let allowed = -1; allowed < 12; allowed++) {
    const s = new SessionValues(1)
    s.setMine([{ name: 'MINE', value: fake.alnum(30) }])
    const before = stateOf(s)
    let reads = 0, armed = false
    // Before it is armed the clock stands far before the deadline: findIn passes. Armed, the
    // first read is 0, so a deadline of -1 passes in the gap, at the first read of applyMask.
    const limits: ScanLimits = { now: () => (armed ? reads++ : -100), deadline: allowed }
    const found = findIn(t, 'typed', TYPED, s, limits)
    armed = true
    let err: unknown
    try { applyMask(found, s) } catch (e) { err = e }
    if (err === undefined) continue // the call ended within its reads
    expect([allowed, err instanceof ScanOverrun, stateOf(s)]).toEqual([allowed, true, before])
    places.add(/ in ([a-z-]+)$/.exec((err as Error).message)?.[1] ?? '')
    if (allowed === -1) expect((err as Error).message.endsWith(' in apply')).toBe(true)
    const out = run(t, s)
    expect([allowed, out.text.includes(v), out.masked.map((m) => m.isNew)]).toEqual([allowed, false, [true, false]])
  }
  expect([places.has('apply'), places.size >= 2]).toEqual([true, true])
})

test('a text of exactly 4,000,000 characters with 400 short passwords passes findIn and applyMask', { timeoutMs: 120_000 }, () => {
  const lines: string[] = [], s = new SessionValues(1)
  for (let i = 0; i < 400; i++) lines.push(`password: ${fake.password()}`)
  const head = lines.join('\n') + '\n', t = head + 'x '.repeat((4_000_000 - head.length) / 2) + (head.length % 2 === 1 ? 'x' : '')
  expect(t.length).toBe(4_000_000)
  const out = applyMask(findIn(t, 'typed', TYPED, s), s)
  expect([out.masked.length, new Set(numbers(out)).size, s.known.size]).toEqual([400, 400, 400])
})

test('the feed is not decided once: an ID-shaped secret first after a keyword, then in a header, is fed', () => {
  const h = fake.hex(64)
  const weak = `{"client_secret": "${h}"}`, strong = `curl -H "CF-Access-Client-Secret: ${h}" https://app.example.com/`
  const s = new SessionValues(1)
  run(weak, s)
  expect(s.known.size).toBe(0)
  run(strong, s)
  expect([s.known.names(), run(`out ${h} out`, s, EXACT, 'tool-result').text.includes(h)]).toEqual([['#1'], false])
  for (const t of [`${weak}\n${strong}`, `${strong}\n${weak}`]) {
    const s2 = new SessionValues(1)
    run(t, s2)
    expect(s2.known.names()).toEqual(['#1'])
  }
})

test('a hit that holds more than a held value takes a number of its own, and restore gives the text back', () => {
  // Basic auth: base64 of user:pass, the password held.
  const p = fake.password() + 'Qz', s = new SessionValues(1)
  run(`password: ${p}`, s)
  const t = `Authorization: Basic ${btoa('ronen:' + p)}`, out = run(t, s)
  expect([numbers(out), restore(out.text, s.vault) === t, s.vault.valueOf(1) === p]).toEqual([[2], true, true])
  // One base64 run with two held values.
  const q = fake.alnum(30), s2 = new SessionValues(1)
  run(`password: ${p}\nX-Auth-Key: ${q}`, s2)
  const t2 = `blob ${b64utf8(`a=${p}&b=${q}`)} end`, o2 = run(t2, s2, EXACT)
  expect([numbers(o2), restore(o2.text, s2.vault) === t2]).toEqual([[3], true])
  // Two held values that overlap in the text.
  const mid = fake.alnum(12), a = fake.alnum(14) + mid, b = mid + fake.alnum(14), s3 = new SessionValues(1)
  s3.setMine([{ name: 'A', value: a }, { name: 'B', value: b }])
  const t3 = `x ${a}${b.slice(mid.length)} y`, o3 = run(t3, s3, EXACT)
  expect([o3.masked.length, restore(o3.text, s3.vault) === t3, o3.text.includes(mid)]).toEqual([1, true, false])
  // First seen with a zero width space inside, then clean.
  const c = fake.alnum(30), s4 = new SessionValues(1)
  run(`X-Auth-Key: ${c.slice(0, 10)}\u200b${c.slice(10)}`, s4)
  const t4 = `clean copy ${c} here`, o4 = run(t4, s4, EXACT)
  expect([numbers(o4), restore(o4.text, s4.vault) === t4]).toEqual([[2], true])
})

test('a placeholder cut short is not fed, and later whole placeholders stay whole', () => {
  const s = new SessionValues(1)
  for (const t of ['export CF_TOKEN=<SECRET:cloudflare-api-to', 'token: <SECRET:cloudflare-api-token#', 'password: <SECRET:pass']) run(t, s)
  expect(s.known.names().some((n) => n.startsWith('#') && (s.vault.valueOf(Number(n.slice(1))) ?? '').includes('<SECRET:'))).toBe(false)
  const later = 'a <SECRET:cloudflare-api-token#7> b <SECRET:password#8> c <SECRET:password#9>'
  const out = run(later, s)
  expect([placeholdersIn(out.text).map((p) => p.n), out.masked.length]).toEqual([[7, 8, 9], 0])
})

test('a typed cookie echoed later under EXACT keeps tier likely and notify false', () => {
  const c = fake.b64url(43), s = new SessionValues(1)
  const o1 = run(`Cookie: sid=${c}`, s)
  const o2 = run(`> Cookie: sid=${c}\n< HTTP/1.1 200`, s, EXACT, 'tool-result')
  expect([o1.masked.map((m) => [m.rule, m.tier, m.notify]), o2.masked.map((m) => [m.rule, m.tier, m.notify])]).toEqual([[['cookie-session', 'likely', false]], [['known-value', 'likely', false]]])
})

test('a release in the gap: the value passes and is not fed again', () => {
  const v = fake.hex(37), s = new SessionValues(1)
  run(`X-Auth-Key: ${v}`, s)
  const t = `again ${v}`, found = findIn(t, 'typed', TYPED, s)
  s.release(1)
  const out = applyMask(found, s)
  expect([out.masked.length, out.text.includes(v), s.known.size, s.vault.entries().length]).toEqual([0, true, 0, 0])
})

test('600 different fed values: the known list keeps the newest 500, the vault holds all 600', () => {
  const s = new SessionValues(1)
  const t = Array.from({ length: 600 }, () => `X-Auth-Key: ${fake.hex(37)}`).join('\n')
  run(t, s)
  const names = s.known.names()
  expect([FED_CAP, names.length, names.includes('#1'), names.includes('#100'), names.includes('#101'), names.includes('#600'), s.vault.entries().length]).toEqual([500, 500, false, false, true, true, 600])
})

test('a call with more new values than the cap masks and numbers every finding and leaves the last ones on the known list', () => {
  const s = new SessionValues(1)
  const values = Array.from({ length: 700 }, () => fake.hex(37))
  const out = run(values.map((v) => `X-Auth-Key: ${v}`).join('\n'), s)
  const names = s.known.names()
  expect([out.masked.length, new Set(numbers(out)).size, holdsAny(out.text, values), names.length, names.includes('#1'), names.includes('#200'), names.includes('#201'), names.includes('#700'), s.vault.entries().length])
    .toEqual([700, 700, false, 500, false, false, true, true, 700])
})

test('past the cap an earlier value that stands a second time where no rule finds it stays, and one of the last is masked there too', () => {
  const s = new SessionValues(1)
  const values = Array.from({ length: 600 }, () => fake.hex(37))
  const first = values[0]!, last = values[599]!
  const out = run(`${values.map((v) => `X-Auth-Key: ${v}`).join('\n')}\nthe first again ${first}\nthe last again ${last}\n`, s)
  const tail = out.text.slice(out.text.lastIndexOf('the first again'))
  // the cost of the cap, pinned on purpose: #1 was not fed, so its bare copy is not masked
  expect([out.masked.length, tail.includes(first), tail.includes(last), /the last again <SECRET:[a-z0-9-]+#600>/.test(tail)]).toEqual([601, true, false, true])
})

// ---------- fix round 2 ----------

const TAIL = 'b#c$d%e^'
// A value of 3,008 characters that is fed when typed after --password and stays fed: its anchor
// (xK7) occurs 10 times in it, so its own text is within its step budget. A later text of the unit
// repeated holds the anchor every 300 characters, each a walk of up to 3,000: over the budget.
const UNIT = 'xK7' + '='.repeat(297)
const nearPeriodic = (): string => UNIT.repeat(10) + TAIL

// applyMask must not walk the text again per finding: on a quiet machine findIn takes about 6 ms
// here and applyMask about 55 ms. The bound is 200 ms (20 times a 10 ms findIn) on a quiet machine,
// scaled by a calibration timed around applyMask (gen/timing.ts), not a ratio of two single timings.
test('a broken period of 34,000 characters: applyMask within its calibrated bound', { timeoutMs: 60_000 }, () => {
  const t = '--password ' + rep('a=', 3980) + TAIL + ' ' + rep('a=', 30_000), s = new SessionValues(1)
  const found = findIn(t, 'typed', TYPED, s)
  const r = timed(200, () => void applyMask(found, s))
  expect([found.findings.length > 0, r.threw, r.ms < r.bound]).toEqual([true, false, true])
})

test('a fed value that overruns its budget on a later text leaves the known list, the vault keeps it, and a third text is fast', { timeoutMs: 60_000 }, () => {
  const v = nearPeriodic(), s = new SessionValues(1)
  run('--password ' + v, s)
  expect([s.known.names(), s.vault.valueOf(1) === v]).toEqual([['#1'], true])
  const later = rep(UNIT, 200_000), epoch = s.epoch
  const out = run(later, s, EXACT, 'tool-result')
  expect([out.masked.length, s.known.size, s.vault.valueOf(1) === v, s.epoch > epoch]).toEqual([0, 0, true, true])
  const cal = calibrate(), t0 = performance.now()
  run(later, s, EXACT, 'tool-result')
  expect(within(performance.now() - t0, 1000, cal)).toBe(true)
})

test('a value that overran its budget in a call that then ran out of time stays off the list, and the change counter says so', { timeoutMs: 60_000 }, () => {
  // the text is read before another call teaches the two values, and holds the second one with an escape
  const v = nearPeriodic(), w = `${fake.alnum(9)}!`, t = `${rep(UNIT, 200_000)} ${w.slice(0, 9)}\\u0021`
  // how many reads of the clock applyMask makes with so many left, whether it threw, and what it did to the list
  const attempt = (left: number): [reads: number, threw: boolean, gone: number, moved: number] => {
    const s = new SessionValues(1)
    let reads = 0, threw = false
    const limits = { now: () => reads++, deadline: 1e9 }, found = findIn(t, 'tool-result', EXACT, s, limits), from = reads
    run(['--password', v].join(' '), s)
    run(`password: ${w}`, s)
    const { epoch } = s, { size } = s.known
    limits.deadline = from + left
    try {
      applyMask(found, s)
    } catch (e) {
      if (!(e instanceof ScanOverrun)) throw e
      threw = true
    }
    return [reads - from, threw, size - s.known.size, s.epoch - epoch]
  }
  const [need] = attempt(1e6), late = Array.from({ length: 6 }, (_, k) => attempt(need - 2 - k))
  // the last read is that of the second value's own text. The first one is off the list by then, for good
  expect([late.every(([, threw]) => threw), late.some(([, , gone]) => gone === 1), late.every(([, , gone, moved]) => gone === moved)]).toEqual([true, true, true])
})

test('a My secrets value that overruns its budget makes the call throw ScanOverrun in known-budget, the session unchanged', { timeoutMs: 60_000 }, () => {
  const s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: nearPeriodic() }])
  const before = stateOf(s), t = rep(UNIT, 200_000)
  let err: unknown
  try { run(t, s, EXACT, 'tool-result') } catch (e) { err = e }
  expect([err instanceof ScanOverrun, String((err as Error).message).endsWith(' in known-budget'), stateOf(s)]).toEqual([true, true, before])
  // In the second pass too: the name is listed between findIn and applyMask.
  const s2 = new SessionValues(1), found = findIn(t, 'tool-result', EXACT, s2)
  s2.setMine([{ name: 'MINE', value: nearPeriodic() }])
  const before2 = stateOf(s2)
  let err2: unknown
  try { applyMask(found, s2) } catch (e) { err2 = e }
  expect([err2 instanceof ScanOverrun, String((err2 as Error).message).endsWith(' in known-budget'), stateOf(s2)]).toEqual([true, true, before2])
})

test('a short doubled password is fed, and a bare copy in a later text is masked', () => {
  const unit = (n: number): string => {
    let u = ''
    do u = fake.password().slice(0, n)
    // a letter that no hash has: twelve hex characters are read as one
    while (!/[g-z]/.test(u) || !/[0-9!@#%]/.test(u))
    return u
  }
  const values: [string, string][] = [['a 6 character unit twice', unit(6).repeat(2)], ['a 7 character unit twice', unit(7).repeat(2)], ['a 4 character unit three times', fake.alnum(4).repeat(3)]]
  for (const [name, v] of values) {
    const s = new SessionValues(1)
    run(`password: ${v}`, s)
    const out = run(`the log echoes ${v} here`, s, EXACT, 'tool-result')
    expect([name, s.known.size, out.text.includes(v), out.masked.length]).toEqual([name, 1, false, 1])
  }
})

test('no overrun on ordinary text: a random value of 4,096 on a megabyte of prose, 500 fed values on a megabyte of base64 lines', { timeoutMs: 60_000 }, () => {
  const prose = rep('the quick brown fox jumps over a lazy dog and has a nap at a bank. ', 1_000_000)
  const s = new SessionValues(1), big = fake.alnum(4096), t = `x ${big}`
  applyMask(foundOf(t, [made(t, big, 'likely')], s), s)
  let cal = calibrate(), t0 = performance.now()
  const o1 = run(prose, s, EXACT, 'tool-result')
  const ms1 = performance.now() - t0
  expect([o1.masked.length, s.known.size, within(ms1, 5000, cal)]).toEqual([0, 1, true])
  const s2 = new SessionValues(1)
  run(Array.from({ length: 500 }, () => `X-Auth-Key: ${fake.hex(37)}`).join('\n'), s2)
  const lines = Array.from({ length: 1_000_000 / 77 }, () => fake.b64(76)).join('\n')
  cal = calibrate()
  t0 = performance.now()
  const o2 = run(lines, s2, EXACT, 'tool-result')
  const ms2 = performance.now() - t0
  expect([o2.masked.length, s2.known.size, within(ms2, 5000, cal)]).toEqual([0, 500, true])
})

test('a finding whose #k or My secrets name left the session in the gap is dropped', () => {
  const v = fake.alnum(30), s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: v }])
  run(`v ${v}`, s)
  const found = findIn(`again ${v}`, 'tool-result', EXACT, s)
  expect(found.findings.map((f) => [f.known, f.n])).toEqual([['MINE', undefined]])
  s.release(1)
  const out = applyMask(found, s)
  expect([out.masked.length, out.text.includes(v), s.known.size, s.vault.entries().length]).toEqual([0, true, 0, 0])
  const w = fake.alnum(30), s2 = new SessionValues(1)
  s2.setMine([{ name: 'MINE', value: w }])
  const f2 = findIn(`w ${w}`, 'tool-result', EXACT, s2)
  s2.setMine([])
  const o2 = applyMask(f2, s2)
  expect([o2.masked.length, s2.known.size]).toEqual([0, 0])
})

test('a keep entry that is not a boolean throws a TypeError and changes nothing', () => {
  const v = fake.hex(37), s = new SessionValues(1), found = findIn(`X-Auth-Key: ${v}`, 'typed', TYPED, s)
  for (const keep of [[1], ['true'], [undefined], [null], new Array(1)] as unknown as boolean[][]) {
    let err: unknown
    try { applyMask(found, s, keep) } catch (e) { err = e }
    expect([err instanceof TypeError, stateOf(s)]).toEqual([true, [0, [], 0]])
  }
  expect(applyMask(found, s, [false]).masked.length).toBe(0)
})

test('the cap drops the values least recently seen: a fed value hit again stays', () => {
  const s = new SessionValues(1), first = fake.hex(37)
  run(`X-Auth-Key: ${first}`, s)
  run(Array.from({ length: 499 }, () => `X-Auth-Key: ${fake.hex(37)}`).join('\n'), s)
  expect(s.known.size).toBe(500)
  expect(run(`echo ${first}`, s, EXACT, 'tool-result').masked.length).toBe(1)
  run(`X-Auth-Key: ${fake.hex(37)}`, s)
  const names = s.known.names()
  expect([names.length, names.includes('#1'), names.includes('#2'), names.includes('#501')]).toEqual([500, true, false, true])
})

test('setMine moves the epoch before it can throw', () => {
  const s = new SessionValues(1), epoch = s.epoch
  let err: unknown
  try { s.setMine(null as unknown as []) } catch (e) { err = e }
  expect([err instanceof TypeError, s.epoch > epoch]).toEqual([true, true])
})

// ---------- final fix round 2 ----------

test('release keeps the value out of reach, unrelease puts it back under the same number, on the known list, with a moved epoch', () => {
  const v = fake.password() + fake.alnum(6), s = new SessionValues(1)
  const first = run(`password: ${v}`, s)
  const n = first.masked[0]!.n
  s.release(n)
  // nothing that walks or serializes the session reaches a kept value
  const walked = JSON.stringify(s) + JSON.stringify(Object.keys(s)) + JSON.stringify(Object.getOwnPropertyNames(s)) + String(s.vault) + JSON.stringify(s.vault)
  const passes = run(`echo ${v}`, s, EXACT, 'tool-result')
  const epoch = s.epoch
  const back = s.unrelease(n)
  const plain = run(`echo ${v}`, s, EXACT, 'tool-result')
  const b64 = run(`echo ${btoa(v)}`, s, EXACT, 'tool-result')
  const again = s.unrelease(n)
  expect([walked.includes(v), passes.masked.length, back, s.epoch > epoch, plain.masked.map((m) => m.n), b64.masked.map((m) => m.n), again]).toEqual([false, 0, true, true, [n], [n], false])
})

test('unrelease is false for a number with nothing kept, and when the value is held under another number by now', () => {
  const v = fake.password() + fake.alnum(6), s = new SessionValues(1)
  const n = run(`password: ${v}`, s).masked[0]!.n
  s.release(n)
  // typed again after the release: a new number
  const m = run(`password: ${v}`, s).masked[0]!.n
  expect([s.unrelease(99), m !== n, s.unrelease(n), s.isHeld(n), s.isHeld(m)]).toEqual([false, true, false, false, true])
})

test('listed gives the values of My secrets now, also one that was masked before it was listed', () => {
  // made up here and not drawn: the test asks nothing of their characters
  const early = 'Early-2026!a', late = 'Late-2026!b', other = 'Other-2026!c', s = new SessionValues(1)
  s.setMine([{ name: 'EARLY', value: early }])
  run(`password: ${early} and\npassword: ${late} and\npassword: ${other}`, s)
  const before = s.listed()
  // the known list keeps the second value under its number, so only the list itself can tell
  s.setMine([{ name: 'EARLY', value: early }, { name: 'LATE', value: late }])
  const after = s.listed(), names = s.known.names().sort()
  s.release(2)
  const released = s.listed()
  s.setMine([])
  expect([before, after, names, released, s.listed()]).toEqual([[early], [early, late], ['#2', '#3', 'EARLY'], [early], []])
})

// ---------- version 5: private key blocks in the rows a machine wrote ----------

test('KEYS keeps private key blocks and known values, and drops every other finding', () => {
  const key = fake.pem('RSA PRIVATE KEY'), cert = fake.pem('CERTIFICATE'), tok = fake.token('ghp_', 36), jwt = fake.jwt().token, tunnel = fake.tunnelToken(), p = fake.password()
  const t = `${key.block}\n${cert.block}\ntoken ${tok}\nauth ${jwt}\ntunnel ${tunnel}\npassword: ${p}\n`
  const empty = findIn(t, 'tool-result', KEYS, new SessionValues(1)).findings
  expect([KEYS.id, empty.map((f) => f.rule), empty[0]?.value === key.body]).toEqual(['keys', ['private-key-block'], true])
  const s = new SessionValues(1)
  s.setMine([{ name: 'MY_TOKEN', value: tok }])
  const listed = findIn(t, 'tool-result', KEYS, s).findings
  expect(listed.map((f) => [f.rule, f.known ?? ''])).toEqual([['private-key-block', ''], ['known-value', 'MY_TOKEN']])
  expect(findIn(t, 'tool-result', EXACT, new SessionValues(1)).findings.length).toBe(0)
})

test('KEYS finds a base64-wrapped private key, and the masked body is matched exactly in a later text', () => {
  const key = fake.pem('PRIVATE KEY'), s = new SessionValues(1)
  const wrapped = run(`data: ${btoa(key.block)}\n`, s, KEYS, 'tool-result')
  expect([wrapped.masked.map((m) => [m.rule, m.slug]), wrapped.text.includes(btoa(key.block))]).toEqual([[['private-key-wrapped', 'private-key']], false])
  const first = run(`cat key\n${key.block}\n`, s, KEYS, 'tool-result')
  const n = first.masked[0]!.n
  const again = run(`again\n${key.block}\n`, s, KEYS, 'tool-result')
  expect([first.text.includes(key.body), first.text.includes('-----BEGIN PRIVATE KEY-----'), again.masked.map((m) => m.n), again.text.includes(key.body), first.isPartly]).toEqual([false, true, [n], false, false])
})

// ---------- version 5 fix wave: KEYS takes only a real private key, in the whole text ----------

const armor = (kind: 'BEGIN' | 'END', label: string): string => `-----${kind} ${label}-----`
// n body lines of 64 base64 characters.
const keyLines = (n: number): string[] => Array.from({ length: n }, () => fake.b64(64))
const keyBlock = (label: string, ls: readonly string[]): string => `${armor('BEGIN', label)}\n${ls.join('\n')}\n${armor('END', label)}`
// The text under KEYS: the findings' rules, whether a body line is left, whether the text went on unchanged.
function keysOf(t: string, ls: readonly string[]): [string[], boolean, boolean] {
  const s = new SessionValues(1), found = findIn(t, 'tool-result', KEYS, s), out = applyMask(found, s)
  return [found.findings.map((f) => f.rule), ls.some((l) => out.text.includes(l)), out.text === t]
}

test('KEYS leaves as it came a block that is no private key: other labels, prose or code between key armor lines, encrypted data', () => {
  const prose = 'Summarise the report below in five short points for the customer and keep every number as it is written.\nThe traffic rose by a third during the week and the error rate stayed flat.\n'
  const ls = keyLines(12), pk = (s: string) => `${armor('BEGIN', 'PRIVATE KEY')}\n${s}\n${armor('END', 'PRIVATE KEY')}\n`
  const shapes: Array<[string, string]> = [
    ['BEGIN DOCUMENT', `You are a careful analyst.\n${armor('BEGIN', 'DOCUMENT')}\n${prose}${armor('END', 'DOCUMENT')}\nAnswer in English.\n`],
    ['BEGIN OUTPUT', `step 3 of 5\n${armor('BEGIN', 'OUTPUT')}\n${prose}${armor('END', 'OUTPUT')}\nexit code 0\n`],
    ['BEGIN UNTRUSTED DATA', `${armor('BEGIN', 'UNTRUSTED DATA')}\n${prose}${armor('END', 'UNTRUSTED DATA')}\n`],
    ['a sentence between key armor lines', pk('Paste the key itself here: base64 text, 64 characters a line, as the tool wrote it.')],
    ['a JS function between key armor lines', `const HEAD = '${armor('BEGIN', 'PRIVATE KEY')}'\nfunction strip(pem) {\n  // remove the armor lines and every line break, then decode the body from base64\n  return atob(pem.replace(HEAD, '').replace(TAIL, '').replace(/\\s+/g, ''))\n}\nconst TAIL = '${armor('END', 'PRIVATE KEY')}'\n`],
    ['a Go function between key armor lines', `if !strings.HasPrefix(s, "${armor('BEGIN', 'RSA PRIVATE KEY')}") {\n\treturn nil, errors.New("not a PEM encoded RSA private key, expected the PKCS1 armor")\n}\nblock, _ := pem.Decode([]byte(s))\nif !strings.HasSuffix(strings.TrimSpace(s), "${armor('END', 'RSA PRIVATE KEY')}") {\n`],
    ['a PGP message', `enc: |\n    ${armor('BEGIN', 'PGP MESSAGE')}\n\n    ${ls.join('\n    ')}\n    =${fake.b64(4)}\n    ${armor('END', 'PGP MESSAGE')}\n`],
    ['an age encrypted file', `${keyBlock('AGE ENCRYPTED FILE', ls)}\n`],
    ['a CMS bundle', `${keyBlock('CMS', ls.slice(0, 2))}\n`],
    ['an ECH config', `${armor('BEGIN', 'ECHCONFIG')}\n${fake.b64(64)}\n${fake.b64(40)}\n${armor('END', 'ECHCONFIG')}\n`],
  ]
  for (const [name, t] of shapes) {
    const [rules, , same] = keysOf(t, ls)
    expect([name, rules, same]).toEqual([name, [], true])
  }
})

test('KEYS still masks every real key a tool prints whole', () => {
  const ls = keyLines(12), k = keyBlock('PRIVATE KEY', ls), lines = k.split('\n')
  const json = (o: unknown) => JSON.stringify(o, null, 2)
  const enc = `${armor('BEGIN', 'RSA PRIVATE KEY')}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,${fake.hex(32).toUpperCase()}\n\n${ls.join('\n')}\n${armor('END', 'RSA PRIVATE KEY')}\n`
  const shapes: Array<[string, string]> = [
    ['cat', `$ cat server.key\n${k}\n`],
    ['type, CRLF', `${k.replace(/\n/g, '\r\n')}\r\n`],
    ['the Read tool, padded numbers', lines.map((l, i) => `${String(i + 1).padStart(6, ' ')}\t${l}`).join('\n')],
    ['the Read tool, compact numbers', lines.map((l, i) => `${i + 1}\t${l}`).join('\n')],
    ['the Read tool, arrow numbers', lines.map((l, i) => `${String(i + 1).padStart(5, ' ')}\u2192${l}`).join('\n')],
    ['the Read tool, numbers from 995', lines.map((l, i) => `${String(i + 995).padStart(6, ' ')}\t${l}`).join('\n')],
    ['grep -n', lines.map((l, i) => `${i + 1}:${l}`).join('\n')],
    ['git diff, added', `+++ b/server.key\n${lines.map((l) => `+${l}`).join('\n')}`],
    ['git diff, removed', `--- a/server.key\n${lines.map((l) => `-${l}`).join('\n')}`],
    ['a YAML block', `tls.key: |\n${lines.map((l) => `    ${l}`).join('\n')}`],
    ['a JSON string', json({ private_key: `${k}\n`, client_email: 'x@example.com' })],
    ['a JSON string with CRLF', JSON.stringify({ private_key: k.replace(/\n/g, '\r\n') })],
    ['JSON in JSON', JSON.stringify({ result: JSON.stringify({ key: k }) })],
    ['one line with spaces', `PRIVATE_KEY="${k.replace(/\n/g, ' ')}"`],
    ['a Proc-Type header', enc],
    ['OpenSSH', keyBlock('OPENSSH PRIVATE KEY', ls)],
    ['an encrypted key', keyBlock('ENCRYPTED PRIVATE KEY', ls)],
    ['EC PARAMETERS before an EC key', `${armor('BEGIN', 'EC PARAMETERS')}\n${fake.b64(12)}\n${armor('END', 'EC PARAMETERS')}\n${keyBlock('EC PRIVATE KEY', ls)}\n`],
    ['a bundle, certificate first', `${keyBlock('CERTIFICATE', keyLines(6))}\n${k}\n`],
    ['a PGP private key block', `${armor('BEGIN', 'PGP PRIVATE KEY BLOCK')}\n\n${ls.join('\n')}\n=${fake.b64(4)}\n${armor('END', 'PGP PRIVATE KEY BLOCK')}`],
    ['a cloudflared cert', keyBlock('ARGO TUNNEL TOKEN', ls)],
    ['head -5', lines.slice(0, 5).join('\n')],
  ]
  for (const [name, t] of shapes) {
    const [rules, left] = keysOf(t, ls)
    expect([name, rules, left]).toEqual([name, ['private-key-block'], false])
  }
  // an OpenVPN static key: 16 lines of 32 hex characters
  const vpn = Array.from({ length: 16 }, () => fake.hex(32))
  expect(keysOf(keyBlock('OpenVPN Static key V1', vpn), vpn).slice(0, 2)).toEqual([['private-key-block'], false])
})

test('KEYS reads the whole text: a key after the first megabyte, and one across it, are masked whole', { timeoutMs: 60_000 }, () => {
  const ls = keyLines(25), k = keyBlock('PRIVATE KEY', ls)
  const after = `${'x'.repeat(1_000_100 - 1)}\n${k}\n`
  const across = `${'x'.repeat(1_000_000 - 100 - 1)}\n${k}\n`
  expect([after.indexOf(armor('BEGIN', 'PRIVATE KEY')), across.indexOf(armor('BEGIN', 'PRIVATE KEY'))]).toEqual([1_000_100, 999_900])
  expect([keysOf(after, ls).slice(0, 2), keysOf(across, ls).slice(0, 2)]).toEqual([[['private-key-block'], false], [['private-key-block'], false]])
})

test('KEYS on 3,900,000 characters with one key near the end stays inside the megabyte bound', { timeoutMs: 60_000 }, () => {
  const ls = keyLines(25), t = `${'log line of plain words\n'.repeat(Math.ceil(3_898_000 / 24)).slice(0, 3_898_000)}${keyBlock('PRIVATE KEY', ls)}\n`
  const cal = calibrate(), t0 = performance.now(), r = keysOf(t, ls), ms = performance.now() - t0
  expect([t.length > 3_899_000, r.slice(0, 2), within(ms, 1500, cal)]).toEqual([true, [['private-key-block'], false], true])
})

test('holdsKeyMarker: the start of a PEM line or its base64, in the raw text', () => {
  const key = fake.pem('EC PRIVATE KEY')
  expect([holdsKeyMarker(key.block), holdsKeyMarker(btoa(key.block)), holdsKeyMarker('plain output, nothing in it'), holdsKeyMarker('-----END X-----'), holdsKeyMarker('')]).toEqual([true, true, false, false, false])
})

// ---------- stage 2: the rows a machine wrote, read by every rule ----------

// What TYPED finds in the text of the OUTPUT test, as it did before stage 2.
const TYPED_RULES = ['github-token', 'auth-header', 'assign-password', 'url-query-secret', 'private-key-block', 'private-key-block']

test('OUTPUT finds every tier, takes the narrow key rule and reads keys in the whole text', { timeoutMs: 60_000 }, () => {
  const tok = fake.token('ghp_', 36), bearer = fake.alnum(40), pw = fake.password(), q = fake.alnum(40)
  const ls = keyLines(12), real = keyBlock('PRIVATE KEY', ls)
  const prose = `${armor('BEGIN', 'PRIVATE KEY')}\nPaste the key itself here: base64 text, 64 characters a line, as the tool wrote it.\n${armor('END', 'PRIVATE KEY')}\n`
  const t = `token ${tok}\nAuthorization: Bearer ${bearer}\npassword: ${pw}\nopen https://h.example.com/cb?token=${q}&page=2\n${real}\n${prose}`
  const s = new SessionValues(1), found = findIn(t, 'tool-result', OUTPUT, s)
  const values = [tok, bearer, pw, q, ls.join('\n')]
  expect([OUTPUT.id, [...OUTPUT.tiers], found.findings.map((f) => f.rule), found.findings.map((f, i) => f.value === values[i])]).toEqual([
    'output',
    ['certain', 'likely', 'suspected'],
    ['github-token', 'auth-header', 'assign-password', 'url-query-secret', 'private-key-block'],
    [true, true, true, true, true],
  ])
  const out = applyMask(found, s)
  expect([holdsAny(out.text, values), out.text.includes('Paste the key itself here'), out.isPartly]).toEqual([false, true, false])
  // The same text under KEYS and TYPED answers as before.
  expect(findIn(t, 'tool-result', KEYS, new SessionValues(1)).findings.map((f) => f.rule)).toEqual(['private-key-block'])
  expect(findIn(t, 'typed', TYPED, new SessionValues(1)).findings.map((f) => f.rule)).toEqual(TYPED_RULES)
  // A key after the first megabyte is found, and the text is partly read by the other rules.
  const k = keyBlock('PRIVATE KEY', ls), after = `${'x'.repeat(1_000_100 - 1)}\n${k}\n`
  const far = new SessionValues(1), late = findIn(after, 'tool-result', OUTPUT, far), lateOut = applyMask(late, far)
  expect([late.findings.map((f) => f.rule), holdsAny(lateOut.text, ls), lateOut.isPartly]).toEqual([['private-key-block'], false, true])
})

test('a listed value masked under a number stays known when its name leaves the list', () => {
  const v = fake.alnum(30), s = new SessionValues(1)
  s.setMine([{ name: 'MINE', value: v }])
  expect(numbers(run(`v ${v}`, s, KEYS, 'tool-result'))).toEqual([1])
  s.setMine([])
  const out = run(`again ${v}`, s, KEYS, 'tool-result')
  expect([out.text.includes(v), numbers(out), s.known.names()]).toEqual([false, [1], ['#1']])
  // listed again under a new name: the name is loaded, the value still masked under 1
  expect(s.setMine([{ name: 'MINE_AGAIN', value: v }]).added).toEqual(['MINE_AGAIN'])
  expect(numbers(run(`third ${v}`, s, KEYS, 'tool-result'))).toEqual([1])
})

// ---------- the owner's typed values leave the known list last ----------

// A tool output as the rows door reads it: every rule, the findings outputAnswer says to mask kept.
const toolOut = (s: SessionValues, t: string): MaskOutcome => {
  const f = findIn(t, 'tool-result', OUTPUT, s)
  return applyMask(f, s, f.findings.map((x) => outputAnswer(x, DEFAULT_OUTPUT_RULES) === 'mask'))
}
const cookies = (n: number): string => Array.from({ length: n }, () => `set-cookie: session=${fake.b64url(43)}; Path=/`).join('\n')
const bearers = (n: number): string => Array.from({ length: n }, () => `> Authorization: Bearer ${fake.alnum(40)}`).join('\n')

test('a value masked in a typed text stays known after 500 values from tool output', () => {
  const s = new SessionValues(1), pw = fake.password()
  const typed = run(`the db password: ${pw}`, s)
  const dump = toolOut(s, cookies(FED_CAP))
  const after = toolOut(s, `echo ${pw}`), keyword = toolOut(s, `DB_PASSWORD=${pw}`)
  expect([typed.masked.length, dump.masked.length, s.known.size, after.masked.length, after.text.includes(pw), keyword.text.includes(pw)]).toEqual([1, FED_CAP, FED_CAP, 1, false, false])
})

test('after 5 tool outputs of 120 distinct values each it stays known', () => {
  const s = new SessionValues(1), pw = fake.password()
  run(`the db password: ${pw}`, s)
  for (let r = 0; r < 5; r++) toolOut(s, bearers(120))
  const after = toolOut(s, `echo ${pw}`)
  expect([s.known.size, after.masked.length, after.text.includes(pw)]).toEqual([FED_CAP, 1, false])
})

test('more than 500 typed values still drop the oldest typed one', () => {
  const s = new SessionValues(1)
  const fromTool = fake.alnum(40), typedFirst = fake.hex(37)
  toolOut(s, `> Authorization: Bearer ${fromTool}`)
  run(`X-Auth-Key: ${typedFirst}`, s)
  const typedLater = Array.from({ length: FED_CAP }, () => fake.hex(37))
  run(typedLater.map((v) => `X-Auth-Key: ${v}`).join('\n'), s)
  // the tool's value went first, then the oldest typed one: the newest 500 typed values stay
  const echo = (v: string) => run(`echo ${v}`, s, EXACT, 'tool-result').masked.length
  expect([s.known.size, echo(fromTool), echo(typedFirst), echo(typedLater[0]!), echo(typedLater[FED_CAP - 1]!)]).toEqual([FED_CAP, 0, 0, 1, 1])
})

// ---------- version 7, task 4: a number that leaves the fed list and comes back keeps what it was ----------

test("a typed value released and put back by Undo is still a person's: 500 values from tool output do not push it out", () => {
  const s = new SessionValues(1), pw = fake.password()
  const typed = run(`the db password: ${pw}`, s)
  const n = typed.masked[0]!.n
  s.release(n)
  const back = s.unrelease(n)
  toolOut(s, cookies(FED_CAP))
  const after = toolOut(s, `echo ${pw}`)
  expect([typed.masked.length, back, s.known.size, numbers(after), after.text.includes(pw)]).toEqual([1, true, FED_CAP, [n], false])
})

test('a value of a tool released and put back by Undo is still a tool\'s: 500 values from tool output push it out', () => {
  const s = new SessionValues(1), v = fake.alnum(40)
  const first = toolOut(s, `> Authorization: Bearer ${v}`)
  const n = first.masked[0]!.n
  s.release(n)
  const back = s.unrelease(n)
  toolOut(s, cookies(FED_CAP))
  expect([first.masked.length, back, s.known.size, toolOut(s, `echo ${v}`).masked.length]).toEqual([1, true, FED_CAP, 0])
})

test('a listed value whose name left keeps what it was', () => {
  // typed while its name held it: a person's once the name leaves
  const s = new SessionValues(1), mine = fake.alnum(30)
  s.setMine([{ name: 'MINE', value: mine }])
  const typed = run(`use ${mine} here`, s)
  s.setMine([])
  toolOut(s, cookies(FED_CAP))
  const typedAfter = toolOut(s, `echo ${mine}`)
  // seen only in tool output while its name held it: a tool's once the name leaves
  const s2 = new SessionValues(1), other = fake.alnum(30)
  s2.setMine([{ name: 'MINE', value: other }])
  const printed = run(`v ${other}`, s2, KEYS, 'tool-result')
  s2.setMine([])
  toolOut(s2, cookies(FED_CAP))
  const printedAfter = toolOut(s2, `echo ${other}`)
  expect([numbers(typed), numbers(typedAfter), typedAfter.text.includes(mine), numbers(printed), printedAfter.masked.length, printedAfter.text.includes(other)])
    .toEqual([[1], [1], false, [1], 0, true])
})

test("a listed value typed by a call that throws is no person's when its name leaves", () => {
  const places = new Set<string>()
  for (let allowed = -1; allowed < 40; allowed++) {
    const s = new SessionValues(1), mine = fake.alnum(30)
    s.setMine([{ name: 'MINE', value: mine }])
    // seen once in tool output while listed, so it has a number before the throwing call: the
    // rollback, not the vault's, must take the person's mark away
    run(`v ${mine}`, s, KEYS, 'tool-result')
    let reads = 0, armed = false
    const limits: ScanLimits = { now: () => (armed ? reads++ : -100), deadline: allowed }
    const found = findIn(`use ${mine} and X-Auth-Key: ${fake.hex(37)}`, 'typed', TYPED, s, limits)
    armed = true
    let err: unknown
    try { applyMask(found, s) } catch (e) { err = e }
    if (err === undefined) continue
    places.add(/ in ([a-z-]+)$/.exec((err as Error).message)?.[1] ?? '')
    // then the name leaves
    s.setMine([])
    toolOut(s, cookies(FED_CAP))
    expect([allowed, err instanceof ScanOverrun, toolOut(s, `echo ${mine}`).masked.length]).toEqual([allowed, true, 0])
  }
  expect([places.has('apply'), [...places].some((p) => p !== 'apply')]).toEqual([true, true])
})

test("a throw rolls the person's set back", () => {
  // a value a tool printed is found again in a typed text whose call then runs out of time: the
  // value stays a tool's value, so 500 later values from tool output push it off the list
  const places = new Set<string>()
  for (let allowed = -1; allowed < 40; allowed++) {
    const s = new SessionValues(1), fromTool = fake.alnum(40)
    toolOut(s, `> Authorization: Bearer ${fromTool}`)
    let reads = 0, armed = false
    const limits: ScanLimits = { now: () => (armed ? reads++ : -100), deadline: allowed }
    const found = findIn(`again ${fromTool} and X-Auth-Key: ${fake.hex(37)}`, 'typed', TYPED, s, limits)
    armed = true
    let err: unknown
    try { applyMask(found, s) } catch (e) { err = e }
    if (err === undefined) continue
    places.add(/ in ([a-z-]+)$/.exec((err as Error).message)?.[1] ?? '')
    toolOut(s, cookies(FED_CAP))
    expect([allowed, err instanceof ScanOverrun, toolOut(s, `echo ${fromTool}`).masked.length]).toEqual([allowed, true, 0])
  }
  // the call ran out of time both before anything changed and after the feed
  expect([places.has('apply'), [...places].some((p) => p !== 'apply')]).toEqual([true, true])
})

test('a second reading: Hebrew letters glued to a placeholder give nothing new', () => {
  for (let i = 0; i < 20; i++) {
    const s = new SessionValues(1), t = `password=${fake.token('ghp_', 36)}${fake.letters('hebrew', 10)}`
    const out = applyMask(findIn(t, 'typed', TYPED, s), s)
    const again = findIn(out.text, 'typed', TYPED, s).findings
    expect([i, out.masked.length > 0, again.filter((f) => f.known === undefined).map((f) => f.rule)]).toEqual([i, true, []])
  }
})

test('a password masked with Hebrew letters glued after it is masked again when it stands alone', () => {
  for (let i = 0; i < 20; i++) {
    const v = fake.password(), s = new SessionValues(1)
    run(`הסיסמה היא ${v}${fake.letters('hebrew', 4)}`, s)
    const out = run(`ok ${v} ok`, s)
    expect([i, out.text.includes(v), out.masked.length]).toEqual([i, false, 1])
  }
})

// The fix wave of version 8 (ruling 12): a symbol glued after a password begun in English stays
// out of the value, so the session knows the password alone.
test('a password masked with an emoji or a check mark glued after it is masked again when it stands alone', () => {
  const lines: Array<[label: string, text: (v: string) => string]> = [
    ['password colon and an emoji', (v) => `password: ${v}\u{1F44D}`],
    ['the Hebrew password is and a check mark', (v) => `הסיסמה היא ${v}\u2714`],
  ]
  for (const [label, text] of lines) for (let i = 0; i < 20; i++) {
    const v = fake.password(), s = new SessionValues(1)
    const first = run(text(v), s)
    const out = run(`ok ${v} ok`, s)
    expect([label, i, first.text.includes(v), out.text.includes(v), out.masked.length]).toEqual([label, i, false, false, 1])
  }
})

// The re-review of the fix wave (ruling 24): a qualifier with a number put aside by the walk is
// masked in the first reading, so a second reading of the masked text finds nothing at all.
test('a second reading: a line with a qualifier and a value after it gives no finding at all', () => {
  const d = (): string => fake.digits(1)
  const lines: Array<[label: string, text: (v: string) => string]> = [
    ['a server, an owner and the verb', (v) => `הסיסמה לשרת${d()} של דני היא ${v}`],
    ['a server and a dash', (v) => `הסיסמה לשרת${d()} - ${v}`],
    ['a server and the value', (v) => `הסיסמה לשרת${d()} ${v}`],
    ['a version, a place and the verb', (v) => `הסיסמה בגרסה${d()} בענן היא ${v}`],
    ['a server and a comma', (v) => `הסיסמה לשרת${d()}, ${v}`],
    ['I changed the password for a server to', (v) => `שיניתי את הסיסמה לשרת${d()} ל-${v}`],
    ['a user, a place and the verb', (v) => `הסיסמה למשתמש${d()} בשרת היא ${v}`],
  ]
  for (const [label, text] of lines) for (let i = 0; i < 20; i++) {
    const s = new SessionValues(1), out = applyMask(findIn(text(fake.password()), 'typed', TYPED, s), s)
    const again = findIn(out.text, 'typed', TYPED, s).findings
    expect([label, i, out.masked.length > 0, again.map((f) => f.rule)]).toEqual([label, i, true, []])
  }
})

// The last round (ruling 33): ל glued to a password with a Hebrew word glued behind it masks the
// password alone, so a later use of it is masked too.
test('a password after ל with a Hebrew word glued behind it is masked again when it stands alone', () => {
  const lines: Array<[label: string, text: (v: string) => string]> = [
    ['after an owner, with a comma', (v) => `שיניתי את הסיסמה של דני ל${v},${fake.letters('hebrew', 4)}`],
    ['after an owner and the new, with a semicolon', (v) => `שיניתי את הסיסמה של דני החדשה ל${v};${fake.letters('hebrew', 4)}`],
  ]
  for (const [label, text] of lines) for (let i = 0; i < 20; i++) {
    const v = fake.password(), s = new SessionValues(1)
    const first = run(text(v), s), out = run(`ok ${v} ok`, s)
    expect([label, i, first.text.includes(v), out.text.includes(v)]).toEqual([label, i, false, false])
  }
})

// ---------- version 9: what a mark of the local model teaches the session ----------

// A finding as model-marks.ts makes it of a mark.
const byModel = (t: string, value: string): Finding => made(t, value, 'suspected', 'secret', MODEL_RULE)

test('teachable: a value that looks like a password by itself, never words, numbers, or words and numbers joined', () => {
  const rows: [string, string, boolean][] = [
    ['two classes, letters and digits', 'ab12cd34', false],
    ['three classes in one part', 'kL9mNq2x', true],
    ['three classes, 7 characters', 'kL9mNq2', false],
    ['three classes, no two parts with more than two', 'ab12-CD-ef34', false],
    ['letters, a digit and a sign', 'sunflower7!', true],
    ['two cases and a sign between letters', 'Sun!Flower', true],
    ['a word with a capital and a number', 'Windows11', true],
    ['a word, a year and a sign', 'Winter2026!', true],
    ['parts joined by a hyphen, one of them mixed', 'x9-Kd82mQ', true],
    ['a word, a sign and a year', 'Winter!2026', true],
    ['Hebrew letters and digits', 'שלום2026', false],
    ['Hebrew letters, digits and a sign', 'שלום2026!', true],
    ['a phrase that holds such a value', 'dana kL9mNq2x', true],
    ['a password of the samples', drawn(seeded(1), fake.password), true],
    // an encoder writes no letter and no digit of ASCII as a code, so such a % is a sign of the password
    ['a % before two hex characters that are no code', 'AbCd%a9xYz', true],
    ['a % before the code of a letter', 'AbCd%41xYz', true],
    ['a % before the code of a digit', 'AbCd%37xYz', true],
    ['a % before the code of a sign, which can be two words', 'AbCd%29xYz', false],
    ['a word', 'sunflower', false],
    ['a word in two cases', 'SunFlower', false],
    ['a word and a sign after it', 'sunflower!', false],
    ['an apostrophe', "Dana's", false],
    ['a Hebrew word', 'חמנייה', false],
    ['a Hebrew word with points', 'ש\u05B8לו\u05B9ם', false],
    ['a Hebrew abbreviation', 'מנכ"לית', false],
    ['Cyrillic letters', fake.letters('cyrillic', 10), false],
    ['Greek letters', fake.letters('greek', 10), false],
    ['Arabic letters', fake.letters('arabic', 10), false],
    ['words and spaces', 'correct horse battery staple', false],
    ['a word with a capital and the sign of a sentence', 'Perfect!', false],
    ['a variable of PowerShell', '$ErrorActionPreference', false],
    ['a flag', '--no-verify', false],
    // names with a digit in them: joined words with at most two digits at their end
    ['a flag with a digit', '--oauth2-bearer', false],
    ['a branch with a digit', 'plan2-doors-and-interface', false],
    ['a file with digits', 'known-base64.ts', false],
    ['a host with digits', 'web01.lab.example.com', false],
    ['a user and an IP address', 'dana@10.0.0.5', false],
    ['a password with an @ and digits', 'Dana@2026', true],
    ['a variable with a digit', 'CF_API_Token3', false],
    ['a version', 'v24.15.0', false],
    ['a name with a capital and digits', 'Win11-Enterprise', false],
    // a dot and a short extension
    ['a file that looks like a password but for its ending', 'kL9mNq2x.pdf', false],
    ['a password and a word behind a full stop', 'kL9mNq2x.Thanks', true],
    ['a mail address with capitals', 'Dana.Levi@Example.com', false],
    ['words joined by percent codes', 'My%20Drive%2FNotes', false],
    ['a Hebrew word in percent codes', encodeURIComponent('\u05E9\u05DC\u05D5\u05DD'), false],
    ['words, a bracket and a line break in percent codes', 'Final%20Version%20%5B2%5D%0ADana', false],
    ['a file name', 'my-file-2026.txt', false],
    ['a branch', 'feature/login_fix', false],
    ['a name and a number', 'server_12', false],
    ['a Hebrew word and a number, joined', 'שרת-12', false],
    ['a Windows path', '\\Users\\dana\\notes', false],
    ['an address', 'https://example.com/docs/setup', false],
    ['a mail address', 'dana.levi@example.com', false],
    ['digits', '1234567890', false],
    ['a date', '2026-12-22', false],
    ['an IP address', '192.168.10.24', false],
    ['a phone number', '+972-52-1234567', false],
    ['a word and a raised number', 'footnotes\u00B2', false],
    ['signs', '!@#$%^&*', false],
    ['nothing', '', false],
  ]
  expect(rows.map(([label, v]) => [label, teachable(v)])).toEqual(rows.map(([label, , want]) => [label, want]))
})

test('a mark of the model feeds only what teachable takes, and any other rule feeds as before', () => {
  const rows: [label: string, value: string, model: number, rule: number][] = [
    ['a word', 'sunflower', 0, 1],
    ['a Hebrew word', 'חמניותיים', 0, 1],
    ['a file name', 'my-file-2026.txt', 0, 1],
    ['a password', 'Winter2026!', 1, 1],
    ['a password under 8 characters', 'ab12cd', 0, 0],
  ]
  for (const [label, v, model, rule] of rows) {
    const t = `use ${v} here`, s = new SessionValues(1), s2 = new SessionValues(1)
    const out = applyMask(foundOf(t, [byModel(t, v)], s), s)
    const out2 = applyMask(foundOf(t, [made(t, v, 'suspected')], s2), s2)
    expect([label, out.text.includes(v), s.known.size, out2.text.includes(v), s2.known.size]).toEqual([label, false, model, false, rule])
    // a later text that no rule and no mark finds it in
    expect([label, run(`again ${v} there`, s).text.includes(v)]).toEqual([label, model === 0])
  }
})

// Names with a number in them, as a day's work is full of them: products, versions, branches, hosts, variables, and
// people and tickets with their sign.
const NUMBERED = {
  products: 'Windows11 Office365 Exchange2019 SharePoint2019 Server2022 Server2019 Postgres16 MacBookPro16 Outlook2021 Python313 Ubuntu2404 Debian12 Android15 Chrome143 Firefox146 Node24 Kali2026 Jira10 Confluence9 Fortinet200 ' +
    'Exchange2016 Outlook365 Windows10 Server2025 Ubuntu2204 iOS26 Teams2026 Azure2026 Mongo8 Redis72 Vmware80 Intune2026 Zabbix7 Grafana12 Elastic9 OpenSSL36 Kernel68 Firmware74 Release2026 Sprint42 ' +
    'iPhone15Pro iPad2025Air GalaxyS24Ultra vSphere8 macOS26Tahoe Windows11Pro Win11Pro Office365E5 SQLServer2022 Exchange2019-CU14 FortiGate100F CheckPointR81 Log4Shell OAuth2Proxy RTX-4090Ti Catalyst9300-48P',
  versions: 'Ubuntu24LTS Node22LTS Server2012R2 Version2Final Beta3Release Release2026Q1 Claude45Sonnet Html5Player',
  branches: 'Feature42Login Hotfix12Prod Sprint42Review Release2026-Final fix/Error1033Tunnel Plan2Doors_v3',
  hosts: 'Srv02Haifa DC01Prod HaifaDC01 VMHost12 Web01Lab FW01TelAviv Server2022-DC01 Laptop27Dana Win2019-Haifa',
  variables: 'sha256Digest base64Encode ipv4Address http2Server userName2 apiToken3 HttpStatus404 RG_Prod2026 Azure2026_Backup $result2 $Token3Value $env:Path2',
  mentions: '@Dana2026 @ronen82x #Ticket6978',
}

test('a name with a number in it that a mark alone fell on is masked in its own text and taught to nobody, and a password beside such names is taught', () => {
  // the name, whether its own text hides it, what the session knows then, and whether a later text hides it
  const after = (v: string): unknown[] => {
    const t = `use ${v} here`, s = new SessionValues(1), out = applyMask(foundOf(t, [byModel(t, v)], s), s)
    return [!out.text.includes(v), s.known.size, !run(`again ${v} there`, s, EXACT, 'tool-result').text.includes(v)]
  }
  for (const [sort, names] of Object.entries(NUMBERED)) {
    const wrong = names.split(' ').filter((v) => String(after(v)) !== 'true,0,false')
    expect([sort, wrong]).toEqual([sort, []])
  }
  const passwords = [['letters and digits', 'kL9mNq2x'], ['a word, a year and a sign', 'Winter2026!'], ['a sign between a word and a year', 'Haifa@2026'], ['parts of a drawn one', 'x9-Kd82mQ'], ['three letters and five digits', 'Duj72516'], ['two letters at a time', 'Ab12Cd34'], ['a sign in front of a drawn one', '#kL9mNq2x'], ['one of the samples', drawn(seeded(1), fake.password)]] as const
  expect(passwords.map(([label, v]) => [label, ...after(v)])).toEqual(passwords.map(([label]) => [label, true, 1, true]))
  // an Undo of Not a secret does not teach the name either
  const s = new SessionValues(1), t = 'use Office365E5 here'
  applyMask(foundOf(t, [byModel(t, 'Office365E5')], s), s)
  s.release(1)
  expect([s.unrelease(1), s.isHeld(1), s.known.size]).toEqual([true, true, 0])
  // and once a rule finds it, it is the rule's
  run('password: Office365E5', s)
  expect(s.known.names()).toEqual(['#1'])
})

test('few generated passwords look like a name with a number in it: that share of them is masked where a mark finds it and not known in a later text', () => {
  const small = 'abcdefghijklmnopqrstuvwxyz', capital = small.toUpperCase(), digit = '0123456789', all = small + capital + digit
  const r = seeded(2026), one = (from: string): string => from[Math.floor(r() * from.length)]!, many = (n: number, from: string): string => Array.from({ length: n }, () => one(from)).join('')
  // three groups of six small letters, one of them a capital and one at the end of a group a digit, as a phone proposes them
  const grouped = (): string => {
    const chars = [...many(18, small)], at = Math.floor(r() * 18), ends = [0, 5, 6, 11, 12, 17].filter((k) => k !== at)
    chars[at] = one(capital)
    chars[ends[Math.floor(r() * ends.length)]!] = one(digit)
    return [0, 6, 12].map((k) => chars.slice(k, k + 6).join('')).join('-')
  }
  // the kind, the most of a hundred taught ones that may be taken for a name, and one of the kind
  const kinds: [string, number, () => string][] = [
    ['8 letters and digits', 5, () => many(8, all)], ['12 letters and digits', 2, () => many(12, all)], ['16 letters and digits', 0.6, () => many(16, all)],
    ['12 with signs', 0.5, () => many(12, all + '!@#$%^&*')], ['three groups of six', 0, grouped], ['a capital, two letters and five digits', 0, () => one(capital) + many(2, small) + many(5, digit)],
  ]
  for (const [kind, most, make] of kinds) {
    let taught = 0, names = 0
    for (let i = 0; i < 10_000; i++) {
      const v = make()
      if (!teachable(v)) continue
      taught++
      if (isNumberedName(v)) names++
    }
    expect([kind, taught > 1000, (100 * names) / taught <= most]).toEqual([kind, true, true])
  }
})

test('a word the model marked is taught once a rule finds it too, in the same text or in a later one', () => {
  const w = 'sunflower', both = `pass ${w} or password: ${w}`
  const s = new SessionValues(1)
  const found = findIn(both, 'typed', TYPED, s), first = both.indexOf(w)
  expect(found.findings.map((f) => [f.rule, f.start === both.lastIndexOf(w)])).toEqual([['assign-password', true]])
  const mark: Finding = { ...byModel(both, w), start: first, end: first + w.length }
  const out = applyMask({ ...found, findings: [mark, ...found.findings] }, s)
  expect([out.text.includes(w), numbers(out), s.known.names()]).toEqual([false, [1, 1], ['#1']])
  const s2 = new SessionValues(1), t = `use ${w} here`
  applyMask(foundOf(t, [byModel(t, w)], s2), s2)
  const before = s2.known.size
  run(`password: ${w}`, s2)
  expect([before, s2.known.names()]).toEqual([0, ['#1']])
})

test('an Undo of Not a secret does not teach a word only the model found, and teaches what it taught before', () => {
  const after = (v: string, also?: string): [held: boolean, known: number, laterMasked: number] => {
    const s = new SessionValues(1), t = `use ${v} here`
    applyMask(foundOf(t, [byModel(t, v)], s), s)
    if (also !== undefined) run(also, s)
    s.release(1)
    const back = s.unrelease(1)
    // twice, so the second Undo still knows who found the value
    s.release(1)
    s.unrelease(1)
    return [back && s.isHeld(1), s.known.size, run(`again ${v} there`, s, EXACT, 'tool-result').masked.length]
  }
  expect(after('sunflower')).toEqual([true, 0, 0])
  expect(after('my-file-2026.txt')).toEqual([true, 0, 0])
  expect(after('Winter2026!')).toEqual([true, 1, 1])
  // a rule found the word in a later text: from then on it is the rule's, also after an Undo
  expect(after('sunflower', 'password: sunflower')).toEqual([true, 1, 1])
})

test("a word a rule found first stays the rule's when the model marks it later, also after the cap pushed it off the known list", () => {
  const w = 'sunflower', s = new SessionValues(1), t = `use ${w} here`
  run(`password: ${w}`, s)
  run(Array.from({ length: FED_CAP }, () => `X-Auth-Key: ${fake.hex(37)}`).join('\n'), s)
  const isKnown = s.known.names().includes('#1')
  const out = applyMask(foundOf(t, [byModel(t, w)], s), s)
  s.release(1)
  s.unrelease(1)
  expect([isKnown, numbers(out), s.known.names().includes('#1')]).toEqual([false, [1], true])
})

test("a call that throws leaves a word the model's: an Undo after it teaches nothing", () => {
  const w = 'sunflower', places = new Set<boolean>()
  for (let allowed = -1; allowed < 40; allowed++) {
    const s = new SessionValues(1), t = `use ${w} here`
    applyMask(foundOf(t, [byModel(t, w)], s), s)
    let reads = 0, armed = false
    const limits: ScanLimits = { now: () => (armed ? reads++ : -100), deadline: allowed }
    // a rule finds the word, in a call that runs out of time
    const found = findIn(`password: ${w}`, 'typed', TYPED, s, limits)
    armed = true
    let err: unknown
    try { applyMask(found, s) } catch (e) { err = e }
    places.add(err === undefined)
    s.release(1)
    s.unrelease(1)
    expect([allowed, s.known.size]).toEqual([allowed, err === undefined ? 1 : 0])
  }
  expect(places.size).toBe(2)
})

// ---------- version 9: the rules go first ----------

// The session as the outside sees it: the known names, the entries of the vault with their labels, the epoch.
const wholeOf = (s: SessionValues): unknown => [s.known.names().sort(), s.vault.entries().map((e) => [e.n, e.slug, e.type, s.vault.entry(e.n)!.first?.tier]), s.epoch]

test('a call that throws takes back what marks taught in it, and the labels it gave a value that marks had taught', () => {
  const x = fake.password(), y = fake.password(), t = `password: ${x} and then ${y} there`, places = new Set<boolean>()
  for (let allowed = -1; allowed < 60; allowed++) {
    const s = new SessionValues(1), first = `use ${x} here`
    applyMask(foundOf(first, [byModel(first, x)], s), s)
    let reads = 0, armed = false
    const found = findIn(t, 'typed', TYPED, s, { now: () => (armed ? reads++ : -100), deadline: allowed }), before = JSON.stringify(wholeOf(s))
    armed = true
    let err: unknown
    try { applyMask({ ...found, findings: [...found.findings, byModel(t, y)] }, s) } catch (e) { err = e }
    places.add(err === undefined)
    if (err === undefined) expect([allowed, s.vault.entry(1)!.slug, s.vault.entry(1)!.type, s.known.names()]).toEqual([allowed, 'password', 'Password', ['#1', '#2']])
    else expect([allowed, JSON.stringify(wholeOf(s)) === before]).toEqual([allowed, true])
    // x is still the model's after a throw: only its mark can teach it again
    s.release(1)
    s.unrelease(1)
    expect([allowed, s.known.names().includes('#1')]).toEqual([allowed, true])
  }
  expect(places.size).toBe(2)
})

test('a value that marks taught is masked in its other forms too, also where a mark covers a piece of one', () => {
  const v = fake.password() + '@z', forms = [v, encodeURIComponent(v), b64utf8(v)]
  for (const [i, form] of forms.entries()) {
    const t = `use ${v} here, and ${form} there`, at = t.lastIndexOf(form), s = new SessionValues(1)
    const whole: Finding = { ...byModel(t, v), start: 4, end: 4 + v.length }, piece: Finding = { ...whole, start: at + 2, end: at + 6, value: t.slice(at + 2, at + 6) }
    for (const findings of [[whole], [whole, piece]]) {
      const out = applyMask(foundOf(t, findings, new SessionValues(1)), findings.length === 1 ? new SessionValues(1) : s)
      expect([i, findings.length, numbers(out), out.masked.map((m) => m.length), holdsAny(out.text, forms)]).toEqual([i, findings.length, [1, 1], [v.length, form.length], false])
    }
    // the number of the piece is gone again, and nothing of it is known
    expect([s.vault.entries().length, s.known.names()]).toEqual([1, ['#1']])
  }
})

test('a finding of the model that a hit of the rules cuts is masked beside it, and what is left of it teaches nothing that is a word', () => {
  const v = fake.password(), t = `password: ${v} or ${v}-sunflower ok`, at = t.lastIndexOf(v), s = new SessionValues(1)
  const found = findIn(t, 'typed', TYPED, s), mark: Finding = { ...byModel(t, v), start: at, end: at + v.length + 10, value: t.slice(at, at + v.length + 10) }
  const out = applyMask({ ...found, findings: [...found.findings, mark] }, s)
  expect([out.masked.map((m) => [m.n, m.slug, m.length]), s.known.names()]).toEqual([[[1, 'password', v.length], [1, 'password', v.length], [2, 'secret', 10]], ['#1']])
  expect(restore(out.text, s.vault)).toBe(t)
})

test('known holds both lists: its size, its names, a search and a removal reach what rules found and what marks taught', () => {
  const x = fake.password(), y = fake.password(), s = new SessionValues(1), t = `use ${y} here`
  run(`password: ${x}`, s)
  applyMask(foundOf(t, [byModel(t, y)], s), s)
  expect([s.known.size, s.known.names()]).toEqual([2, ['#1', '#2']])
  expect(s.known.find(`${y} ${x} ${y}`).map((h) => [h.name, h.start])).toEqual([['#2', 0], ['#1', y.length + 1], ['#2', x.length + y.length + 2]])
  // where the two overlap a value of the rules wins
  const s2 = new SessionValues(1), t2 = `use ${x}77 here`
  applyMask(foundOf(t2, [byModel(t2, `${x}77`)], s2), s2)
  run(`password: ${x}`, s2)
  expect(s2.known.find(`a ${x}77`).map((h) => [h.name, h.end])).toEqual([['#2', 2 + x.length]])
  expect([s.known.remove('#2'), s.known.remove('#2'), s.known.names()]).toEqual([true, false, ['#1']])
  s.known.clear()
  expect([s.known.size, s.known.names()]).toEqual([0, []])
})

test('a value that marks taught and that overruns its budget on a later text leaves its list alone', { timeoutMs: 60_000 }, () => {
  const v = nearPeriodic(), s = new SessionValues(1), x = fake.password(), t = `use ${v} here`
  run(`password: ${x}`, s)
  applyMask(foundOf(t, [byModel(t, v)], s), s)
  const before = s.known.names(), epoch = s.epoch, out = run(`${rep(UNIT, 200_000)} ${x}`, s, EXACT, 'tool-result')
  expect([before, s.known.names(), numbers(out), s.epoch > epoch]).toEqual([['#1', '#2'], ['#1'], [1], true])
})

// ---------- version 10: marks in what a tool brought ----------

// Values that a mark teaches, and a text that holds them with a mark on each: one a person typed, or one of a tool.
const taughtOnes = (n: number): string[] => Array.from({ length: n }, () => {
  for (;;) {
    const v = `Kd8${fake.alnum(9)}`
    if (teachable(v) && !isNumberedName(v)) return v
  }
})
function markedIn(s: SessionValues, values: readonly string[], policy: Policy, limits?: ScanLimits): MaskOutcome {
  const t = values.map((v) => `they said ${v} there`).join('\n')
  return applyMask({ ...foundOf(t, values.map((v) => byModel(t, v)), s, policy), limits }, s)
}
const isKnownNow = (s: SessionValues, v: string): boolean => run(`echo ${v}`, s, EXACT, 'tool-result').masked.length === 1

test('what a mark taught in a typed text stays known when marks in what tools brought teach more than the list holds, and the oldest of those goes', () => {
  const s = new SessionValues(1), [first, his, later] = taughtOnes(3) as [string, string, string]
  markedIn(s, [first], OUTPUT)
  markedIn(s, [his], TYPED)
  // one that a tool's text taught and that he typed since, with no mark on it then
  markedIn(s, [later], OUTPUT)
  run(`and ${later} too`, s)
  for (let i = 0; i < 5; i++) markedIn(s, taughtOnes(120), OUTPUT)
  expect([s.known.size, isKnownNow(s, first), isKnownNow(s, his), isKnownNow(s, later)]).toEqual([FED_CAP, false, true, true])
  // among his own the oldest goes, as before
  const many = taughtOnes(FED_CAP)
  markedIn(s, many, TYPED)
  expect([s.known.size, isKnownNow(s, his), many.filter((v) => !isKnownNow(s, v)).length]).toEqual([FED_CAP, false, 0])
})

test('it is his still after Not a secret and its Undo, and what a tool\'s text taught is not', () => {
  for (const policy of [TYPED, OUTPUT]) {
    const s = new SessionValues(1), [v] = taughtOnes(1) as [string]
    const [n] = numbers(markedIn(s, [v], policy))
    s.release(n!)
    const back = s.unrelease(n!)
    markedIn(s, taughtOnes(FED_CAP), OUTPUT)
    expect([policy.id, back, s.known.size, isKnownNow(s, v)]).toEqual([policy.id, true, FED_CAP, policy === TYPED])
  }
})

test('a typed text whose mask fails makes no value of a tool his', { timeoutMs: 30_000 }, () => {
  const places = new Set<boolean>()
  for (const allowed of [-1, 0, 2, 4, 6, 8, 11, 15, 30]) {
    const s = new SessionValues(1), [v] = taughtOnes(1) as [string]
    markedIn(s, [v], OUTPUT)
    let reads = 0, armed = false
    const limits: ScanLimits = { now: () => (armed ? reads++ : -100), deadline: allowed }
    const found = findIn(`again ${v} and X-Auth-Key: ${fake.hex(37)}`, 'typed', TYPED, s, limits)
    armed = true
    let isMasked = true
    try { applyMask(found, s) } catch { isMasked = false }
    places.add(isMasked)
    markedIn(s, taughtOnes(FED_CAP), OUTPUT)
    expect([allowed, isKnownNow(s, v)]).toEqual([allowed, isMasked])
  }
  expect(places.size).toBe(2)
})
