import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'
import { comboText } from './gen/combos'
import { FORMS } from './gen/forms'
import { MEGABYTES, MEGABYTES_KNOWN, seeded } from './gen/megabytes'
import { KnownValues } from './known'
import { checkTime, CHECK_EVERY, HARD_LIMIT, ScanOverrun, Steps, TooLarge, type ScanLimits } from './limits'
import { fake } from './samples'
import { PREFIX_RULES } from './rules-prefix'
import { SLOT_RULES } from './rules-slot'
import { isPartlyScanned, KNOWN_ONLY, scan, scanWith, SOURCES, type ScanContext, type Source } from './scan'
import type { Candidate } from './types'
import type { Finding } from './types'

// The scan bounds its own time and size. A failure shows ids, counts and booleans, never a value.
const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
const FAR: ScanLimits = { now: () => 0, deadline: Number.MAX_SAFE_INTEGER }
const OVERRUN = /^Shield scan passed its deadline in [a-z-]+$/

// Findings compared whole, as one boolean.
const same = (a: Finding[], b: Finding[]): boolean => JSON.stringify(a) === JSON.stringify(b)

// The error a call throws, or undefined.
function thrown(f: () => unknown): unknown {
  try {
    f()
  } catch (e) {
    return e
  }
  return undefined
}

// Twenty stored values of mixed shapes, as the owner's list would hold them.
function twenty(): { known: KnownValues; values: string[] } {
  const shapes = [() => fake.alnum(40), () => fake.token('cfut_', 48), () => fake.password(), () => fake.b64(44), () => fake.b64url(43)]
  const known = new KnownValues(), values: string[] = []
  for (let i = 0; values.length < 20; i++) {
    const v = shapes[i % shapes.length]!()
    if (known.add(`LIMITS_VALUE_${i}`, v)) values.push(v)
  }
  return { known, values }
}

test('checkTime reads nothing without limits, and throws past the deadline only', () => {
  let reads = 0
  const now = (): number => (reads++, 7)
  checkTime(undefined, 'known')
  checkTime({ now, deadline: 7 }, 'known')
  const e = thrown(() => checkTime({ now, deadline: 6 }, 'known'))
  expect([reads, e instanceof ScanOverrun, (e as Error).message]).toEqual([2, true, 'Shield scan passed its deadline in known'])
})

test('a clock or a deadline that is not a number counts as passed', () => {
  expect(thrown(() => checkTime({ now: () => NaN, deadline: 10 }, 'known')) instanceof ScanOverrun).toBe(true)
  expect(thrown(() => checkTime({ now: () => 0, deadline: NaN }, 'known')) instanceof ScanOverrun).toBe(true)
})

test('the two errors hold no text: a place id or a length alone', () => {
  expect(new ScanOverrun('keyword').message).toBe('Shield scan passed its deadline in keyword')
  expect(OVERRUN.test(new ScanOverrun('password=X token').message)).toBe(true)
  expect(new TooLarge(4_000_001).message).toBe('Shield scan refused 4000001 characters')
})

test('Steps reads the clock once every CHECK_EVERY steps, and never without limits', () => {
  let reads = 0
  const steps = new Steps({ now: () => (reads++, 0), deadline: 1 }, 'known')
  for (let i = 0; i < CHECK_EVERY * 3; i++) steps.step()
  steps.step(CHECK_EVERY * 2)
  const free = new Steps(undefined, 'known')
  for (let i = 0; i < CHECK_EVERY * 3; i++) free.step()
  expect(reads).toBe(4)
})

test('KNOWN_ONLY is the known values source alone', () => {
  expect([KNOWN_ONLY.length, KNOWN_ONLY[0] === SOURCES[0]]).toEqual([1, true])
})

test('a clock already past the deadline throws ScanOverrun before the first source', () => {
  expect(() => scan('x', { ...CTX, limits: { now: () => 10, deadline: 5 } })).toThrow(ScanOverrun)
  let ran = false
  const spy: Source = { run: () => ((ran = true), []) }
  const e = thrown(() => scanWith('x', { ...CTX, limits: { now: () => 10, deadline: 5 } }, [spy]))
  expect([e instanceof ScanOverrun, ran]).toEqual([true, false])
})

// The brief's test. The clock passes at read 4, which every shape reaches before its second
// source: it shows that every shape stops with a place id, not where. The tests below pass the
// clock inside the walk of each source.
test('a clock that passes at the fourth read stops every megabyte shape with ScanOverrun and a place id', { timeoutMs: 60_000 }, () => {
  for (const shape of MEGABYTES) {
    let reads = 0
    const limits = { now: () => (++reads > 3 ? 1e12 : 0), deadline: 1 }
    let err: unknown
    try {
      scan(shape.build(), { ...CTX, limits })
    } catch (e) {
      err = e
    }
    expect([shape.id, err instanceof ScanOverrun]).toEqual([shape.id, true])
    expect(/^Shield scan passed its deadline in [a-z-]+$/.test((err as Error).message)).toBe(true)
  }
})

// ---------- a throw inside the walk of each source ----------

// The place id in a ScanOverrun message.
const placeOf = (e: unknown): string => (e instanceof ScanOverrun ? e.message.replace('Shield scan passed its deadline in ', '') : 'no throw')

// The clock reads a scan of text makes before its first source: the scan copy, the cut, the
// placeholders. A scan with no source reads them, then its last check before it returns.
function readsBefore(text: string, known: KnownValues): number {
  let reads = 0
  scanWith(text, { door: 'typed', known, limits: { now: () => (reads++, 0), deadline: 1 } }, [])
  return reads - 1
}

// source alone on text, with a clock that passes at read k. The place id of the throw.
function stopAt(text: string, known: KnownValues, source: Source, k: number): string {
  let reads = 0
  return placeOf(thrown(() => scanWith(text, { door: 'typed', known, limits: { now: () => (++reads >= k ? 1e12 : 0), deadline: 1 } }, [source])))
}

// Read r0 + 1 is the check before the source. For a function source read r0 + 2 is its first
// read inside its own walk. For a rule source it is the check before its first rule, and read
// r0 + 3 sits inside the matches of that rule when the rule matches at least 2 x CHECK_EVERY times.
const NONE = (): KnownValues => new KnownValues()
const once = (v: string): KnownValues => { const k = new KnownValues(); k.add('MANY', v); return k }
const knownCase = (): { text: string; known: KnownValues } => { const v = fake.password(); return { text: (v + ' ').repeat(20_000), known: once(v) } }
const INSIDE: Array<{ id: string; build: () => { text: string; known: KnownValues }; at: number; first?: RegExp }> = [
  // Read r0 + 2 is the check for the one stored value, r0 + 3 a step of its search.
  { id: 'known', build: knownCase, at: 3 },
  { id: 'prefix', build: () => ({ text: (fake.token('cfut_', 48) + ' ').repeat(20_000), known: NONE() }), at: 3, first: PREFIX_RULES[0]!.re },
  { id: 'structural', build: () => ({ text: 'eyJ.'.repeat(250_000), known: NONE() }), at: 2 },
  { id: 'slot', build: () => ({ text: ('Authorization: Bearer ' + fake.alnum(30) + '\n').repeat(20_000), known: NONE() }), at: 3, first: SLOT_RULES[0]!.re },
  { id: 'cookie-query', build: () => ({ text: ('https://h/?token=' + fake.alnum(20) + '\n').repeat(20_000), known: NONE() }), at: 2 },
  { id: 'keyword', build: () => ({ text: ('password=' + fake.alnum(20) + '\n').repeat(20_000), known: NONE() }), at: 2 },
]

for (const c of INSIDE) {
  test(`a clock that passes inside the walk of ${c.id} stops the scan in ${c.id}`, { timeoutMs: 30_000 }, () => {
    const { text, known } = c.build(), source = SOURCES.find((x) => x.id === c.id)!
    const r0 = readsBefore(text, known)
    // A rule source: its first rule matches at least 2 x CHECK_EVERY times, so read r0 + 3 is in its walk.
    const matches = c.first === undefined ? -1 : [...text.matchAll(new RegExp(c.first.source, c.first.flags))].length
    expect([c.id, c.first === undefined || matches >= 2 * CHECK_EVERY, stopAt(text, known, source, r0 + c.at)]).toEqual([c.id, true, c.id])
  })
}

test('a clock that passes inside the overlap step stops the scan in resolve', { timeoutMs: 30_000 }, () => {
  const text = 'a'.repeat(1_000_000)
  const many: Source = { run: () => Array.from({ length: 40_000 }, (_, i): Candidate => ({ rule: 'stub', slug: 'stub', type: 'Stub', tier: 'certain', start: i * 20, end: i * 20 + 16, reason: 'stub', notify: false })) }
  let total = 0
  scanWith(text, { ...CTX, limits: { now: () => (total++, 0), deadline: 1 } }, [many])
  // Read total is the check before the scan returns. 100 reads before it are inside the walk of the resolver.
  expect([total > 200, stopAt(text, CTX.known, many, total - 100)]).toEqual([true, 'resolve'])
})

test('a scan that ends past its deadline throws instead of returning late', () => {
  let t = 0
  const late: Source = { run: () => ((t = 100), []) }
  const e = thrown(() => scanWith('x', { ...CTX, limits: { now: () => t, deadline: 50 } }, [late]))
  expect([e instanceof ScanOverrun, placeOf(e)]).toEqual([true, 'resolve'])
})

test('with a far deadline every form gives what it gives with none', { timeoutMs: 60_000 }, () => {
  for (const f of FORMS) for (let i = 0; i < 5; i++) {
    const t = f.build(f.value())
    expect([f.id, i, same(scan(t, CTX), scan(t, { ...CTX, limits: FAR }))]).toEqual([f.id, i, true])
  }
})

test('with a far deadline 500 seeded combinations give what they give with none', { timeoutMs: 60_000 }, () => {
  for (let seed = 1; seed <= 500; seed++) {
    const rand = seeded(seed), d = comboText(rand)
    const known = new KnownValues()
    if (rand() < 0.3 && d.secrets.length > 0) known.add('MY_SECRET', d.secrets[Math.floor(rand() * d.secrets.length)]!)
    const ctx: ScanContext = { door: 'typed', known }
    expect([seed, same(scan(d.text, ctx), scan(d.text, { ...ctx, limits: FAR }))]).toEqual([seed, true])
  }
})

test('a text over HARD_LIMIT throws TooLarge and reads no clock', () => {
  let reads = 0
  const limits = { now: () => (reads++, 0), deadline: 1 }
  const big = 'a'.repeat(HARD_LIMIT + 1)
  let ran = false
  const spy: Source = { run: () => ((ran = true), []) }
  const e = thrown(() => scanWith(big, { ...CTX, limits }, [spy]))
  const free = thrown(() => scan(big, CTX))
  expect([e instanceof TooLarge, (e as Error).message, reads, ran, free instanceof TooLarge]).toEqual([
    true, `Shield scan refused ${HARD_LIMIT + 1} characters`, 0, false, true,
  ])
})

// A real clock, a deadline 50 ms away: the scan either ends or throws ScanOverrun, within 1,000 ms.
for (const shape of MEGABYTES) {
  test(`with a real clock and a deadline 50 ms away, a crafted megabyte ends within 1,000 ms: ${shape.id}`, { timeoutMs: 30_000 }, () => {
    const text = shape.build()
    const cal = calibrate(), t0 = Date.now()
    const e = thrown(() => scan(text, { ...CTX, limits: { now: Date.now, deadline: t0 + 50 } }))
    const ms = Date.now() - t0
    expect([shape.id, e === undefined || e instanceof ScanOverrun, within(ms, 1000, cal)]).toEqual([shape.id, true, true])
  })
}

// Known values see the whole text, up to HARD_LIMIT: a door that scans only them (KNOWN_ONLY)
// takes 4,000,000 characters of ordinary lines with the twenty values planted in them.
test('known values on 4,000,000 characters finish under 6,000 ms', { timeoutMs: 60_000 }, () => {
  const { known, values } = twenty()
  const lines = [
    '  const total = items.reduce((sum, item) => sum + item.price * item.qty, 0)',
    `{"zone_id": "${fake.hex(32)}", "ray_id": "${fake.hex(16)}", "status": 200, "colo": "TLV"}`,
    '2026-12-17T10:15:32.456Z WARN origin slow upstream=10.0.3.17:443 elapsed=2380ms retry=1',
    'הלקוח ביקש לבדוק את הגדרות ה-WAF באתר הראשי ולוודא שהחוקים החדשים לא חוסמים משתמשים אמיתיים.',
  ]
  const parts: string[] = [], planted: Array<[number, number]> = []
  let size = 0
  for (let i = 0; size < HARD_LIMIT - 200; i++) {
    const line = i % 997 === 0 ? `value ${values[(i / 997) % values.length]!} here` : lines[i % lines.length]!
    if (i % 997 === 0) planted.push([size + 6, size + 6 + values[(i / 997) % values.length]!.length])
    parts.push(line)
    size += line.length + 1
  }
  const text = parts.join('\n').padEnd(HARD_LIMIT, ' ')
  const cal = calibrate(), t0 = Date.now()
  const f = scanWith(text, { door: 'tool-result', known, limits: { now: Date.now, deadline: t0 + 60_000 } }, KNOWN_ONLY)
  const ms = Date.now() - t0
  const covered = planted.every(([s, e]) => f.some((x) => x.start <= s && e <= x.end))
  expect([text.length, planted.length > 20, covered, within(ms, 6000, cal)]).toEqual([HARD_LIMIT, true, true, true])
})

// ---------- the longest stretch between two clock reads ----------

const clock = typeof performance !== 'undefined' ? (): number => performance.now() : (): number => Date.now()

// A clock that never passes and keeps the longest wall time between two reads, the start and
// the end of the scan included.
function stretch(run: (limits: ScanLimits) => unknown): { longest: number; ms: number; out: unknown } {
  let last = clock(), longest = 0
  const t0 = last
  const out = run({ now: () => { const t = clock(); longest = Math.max(longest, t - last); last = t; return 0 }, deadline: Number.MAX_SAFE_INTEGER })
  const t1 = clock()
  return { longest: Math.max(longest, t1 - last), ms: t1 - t0, out }
}

// The aim is under 100 ms in node (measured with tools outside the suite). The mod runtime is up
// to about 8 times slower, so the suite asserts the order of magnitude.
const STRETCH_MS = 800
const known4 = (id: string) => MEGABYTES_KNOWN.find((s) => s.id === id)!.build(HARD_LIMIT)

test('the base64 core search reads the clock per core: 4,000,000 ordinary characters, 340 stored values', { timeoutMs: 60_000 }, () => {
  const { text, known } = known4('ordinary lines with 340 stored values')
  const r = stretch((limits) => scanWith(text, { door: 'tool-result', known, limits }, KNOWN_ONLY))
  // A deadline that passes inside the search: 250 ms away (node takes about 390 ms here), or a
  // third of the measured scan where the runtime is faster.
  const t0 = clock()
  const e = thrown(() => scanWith(text, { door: 'tool-result', known, limits: { now: clock, deadline: t0 + Math.min(250, r.ms / 3) } }, KNOWN_ONLY))
  expect([r.longest < STRETCH_MS, e instanceof ScanOverrun]).toEqual([true, true])
})

const BLANKS = [
  'two lines indented 8, the first line then blanks',
  'four lines indented 4, the first line then blanks',
  'two lines, no indent, the first line then blanks',
  'a PEM block, its start to a line break then blanks',
  'two lines, the longer second line after a line break and blanks',
]
for (const id of BLANKS) {
  test(`a line break of a stored value before 4,000,000 blanks: ${id}`, { timeoutMs: 60_000 }, () => {
    const { text, known } = known4(id)
    const r = stretch((limits) => scanWith(text, { door: 'tool-result', known, limits }, KNOWN_ONLY))
    expect([id, r.ms < 6000, r.longest < STRETCH_MS, (r.out as unknown[]).length]).toEqual([id, true, true, 0])
  })
}

test('one stored value found again and again in 4,000,000 characters', { timeoutMs: 60_000 }, () => {
  const { text, known } = known4('one stored value repeated')
  const r = stretch((limits) => scanWith(text, { door: 'tool-result', known, limits }, KNOWN_ONLY))
  expect([r.longest < STRETCH_MS, (r.out as unknown[]).length > 100_000]).toEqual([true, true])
})

for (const id of ['one capital and one Hebrew letter in turn', 'U+3392 after a Hebrew letter']) {
  test(`the walks before the first source read the clock: ${id}`, { timeoutMs: 30_000 }, () => {
    const text = MEGABYTES.find((s) => s.id === id)!.build()
    const r = stretch((limits) => scan(text, { ...CTX, limits }))
    expect([id, r.longest < STRETCH_MS]).toEqual([id, true])
  })
}

// ---------- the size bound on the scan copy ----------

// A function source that records the length of the text it is given.
function viewOf(raw: string): { length: number; ran: boolean; err: unknown } {
  let length = -1, ran = false
  const spy: Source = { run: (text) => ((ran = true), (length = text.length), []) }
  const err = thrown(() => scanWith(raw, CTX, [spy]))
  return { length, ran, err }
}

test('a scan copy over 2 x HARD_LIMIT throws TooLarge before any source: 4,000,000 x U+FDFA', { timeoutMs: 30_000 }, () => {
  const v = viewOf('\ufdfa'.repeat(4_000_000))
  expect([v.err instanceof TooLarge, /^Shield scan refused \d+ characters$/.test((v.err as Error).message), v.ran]).toEqual([true, true, false])
})

test('the pattern view is cut at 2 x PATTERN_LIMIT characters of the copy, and the text counts as partly scanned', { timeoutMs: 30_000 }, () => {
  // 400,000 x U+FDFA folds to 7,200,000: under the copy bound, over the view bound.
  const raw = '\ufdfa'.repeat(400_000), v = viewOf(raw)
  expect([v.err, v.length, isPartlyScanned(raw)]).toEqual([undefined, 2_000_000, true])
})

test('a copy under the view bound is scanned whole: 400,000 x U+FB03', { timeoutMs: 30_000 }, () => {
  const raw = '\ufb03'.repeat(400_000), v = viewOf(raw)
  expect([v.err, v.length, isPartlyScanned(raw)]).toEqual([undefined, 1_200_000, false])
})
