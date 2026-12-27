// What the session learns without masking it: what a surer rule found in the place of a value that is
// masked as one (Finding.hidden, and learned in applyMask of pipeline.ts). Here at the engine, the doors are
// in learned-doors.test.tsx. Every value is made up at run time from a fixed seed, and every assertion compares
// numbers, names, counts and booleans, never a text that could hold one.
import { expect, test } from 'claude-code/testing'
import { seeded } from './gen/megabytes'
import { growsEvenly } from './gen/timing'
import { ScanOverrun, type ScanLimits } from './limits'
import { restore } from './mask'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import { placeholder } from './placeholder'
import { applyMask, EXACT, FED_CAP, findIn, MODEL_RULE, OUTPUT, SessionValues, STRONG, TYPED, type MaskOutcome } from './pipeline'
import { drawFrom, fake, index } from './samples'
import type { Finding } from './types'

drawFrom(seeded(98))

const typed = (t: string, s: SessionValues, limits?: ScanLimits): MaskOutcome => applyMask(findIn(t, 'typed', TYPED, s, limits), s)
// tool output, as its door answers by the default rule file, for what a finding hides too (outputKeep of door-rows.ts)
const tool = (t: string, s: SessionValues): MaskOutcome => {
  const found = findIn(t, 'tool-result', OUTPUT, s), isMasked = (f: Finding): boolean => outputAnswer(f, DEFAULT_OUTPUT_RULES) === 'mask'
  return applyMask({ ...found, findings: found.findings.filter(isMasked).map((f) => ({ ...f, hidden: f.hidden?.filter(isMasked) })) }, s)
}
const numbers = (out: MaskOutcome): number[] => out.masked.map((m) => m.n)
const password = (): string => fake.alnum(14)
const pair = (v: string): string => `admin:${v}`
const step1 = (v: string): string => `credentials: ${pair(v)}`
const step2 = (v: string): string => `curl -u ${pair(v)} https://api.corp-internal.net/x`
const alone = (v: string): string => `${v} does not work for me`
const lines = (values: readonly string[], write: (v: string) => string): string => values.map(write).join('\n')
// How many of these values the session knows by heart, each on a line of its own. Nothing is masked for the question.
const known = (values: readonly string[], s: SessionValues): number => {
  const covered = new Set(findIn(lines(values, (v) => `echo ${v} end`), 'other', EXACT, s).findings.map((f) => f.value))
  return values.filter((v) => covered.has(v)).length
}
const some = (n: number): string[] => Array.from({ length: n }, password)

test('a learned value has no number and no entry until it is masked, and then every form of it has that one', () => {
  const v = password(), s = new SessionValues(1)
  typed(step1(v), s)
  const out = typed(step2(v), s)
  expect([numbers(out), s.vault.next, s.vault.entries().map((e) => e.n), s.known.size]).toEqual([[1], 2, [1], 2])
  const later = [`log ${btoa(v)} end`, alone(v), step2(v), step1(v), alone(v)].map((t) => typed(t, s))
  expect([later.map(numbers), s.vault.next, s.vault.entries().map((e) => e.n), s.vault.valueOf(2) === v]).toEqual([[[2], [2], [1], [1], [2]], 3, [1, 2], true])
  expect(later.every((o, i) => restore(o.text, s.vault) === [`log ${v} end`, alone(v), step2(v), step1(v), alone(v)][i])).toBe(true)
  // its labels are those of the rule that found it, as after that rule alone
  const other = new SessionValues(1)
  typed(step2(v), other)
  const labels = (o: MaskOutcome): unknown[] => o.masked.map((m) => [m.slug, m.type, m.tier, m.notify, m.reason, m.rule])
  expect(labels(later[1]!)).toEqual(labels(typed(alone(v), other)))
})

test('it is masked at once where it stands a second time in the text that taught it, and the text is not read again when nothing is new', () => {
  const v = password(), s = new SessionValues(1), both = `${alone(v)}\n${step2(v)}\n${btoa(v)} too`
  typed(step1(v), s)
  const out = typed(both, s), { epoch } = s
  expect([numbers(out), out.text.includes(v), out.text.includes(btoa(v)), out.masked.map((m) => m.isNew)]).toEqual([[2, 1, 2], false, false, [true, false, false]])
  typed(both, s)
  tool(both, s)
  expect([s.epoch === epoch, s.known.size]).toEqual([true, 2])
})

test('My secrets keeps its name for a value that is listed, and one that is listed together with its user name teaches as any known value does', () => {
  const [v, w] = [password(), password()], s = new SessionValues(1)
  const list = [{ name: 'DB_LOGIN', value: pair(v) }, { name: 'DB_PASS', value: v }, { name: 'API_LOGIN', value: pair(w) }]
  s.setMine(list)
  tool(step2(v), s)
  // a Basic header says the two in base64, and the listed value says what the password is
  tool(`Authorization: Basic ${btoa(pair(w))}`, s)
  // the list is loaded again every minute
  s.setMine(list)
  const names = (t: string): (string | undefined)[] => findIn(t, 'typed', TYPED, s).findings.map((f) => f.known)
  expect([names(alone(v)), s.known.names().filter((n) => n.startsWith('#')).length]).toEqual([['DB_PASS'], 1])
  expect(typed(alone(w), s).masked.map((m) => m.type.startsWith('your '))).toEqual([false])
  expect(typed(alone(v), s).masked.map((m) => m.type)).toEqual(['your DB_PASS'])
})

test('what the feed takes from no rule, and what a tool only counts, is not learned and is held nowhere', () => {
  const s = new SessionValues(1), short = fake.alnum(7), jwt = fake.jwt(), hook = `https://hooks.corp-internal.net/x?token=${password()}`
  s.setMine([{ name: 'SHORT', value: pair(short) }, { name: 'LOGIN', value: `Bearer ${jwt.token}` }, { name: 'HOOK', value: hook }])
  const before = s.known.names()
  const outs = [typed(step2(short), s), typed(`Authorization: Bearer ${jwt.token}`, s), tool(`curl ${hook}`, s)]
  expect([outs.map((o) => o.masked.length), s.known.names(), s.vault.valueOf(-1)]).toEqual([[1, 1, 1], before, undefined])
  // typed, the parameter of the address is a secret he wrote himself
  typed(`curl ${hook}`, s)
  expect(known([hook.slice(hook.indexOf('=') + 1)], s)).toBe(1)
})

test('two finds in the place of one known value are both learned, each with the labels of its own rule', () => {
  const [v, w] = [password(), password()], s = new SessionValues(1), other = new SessionValues(1)
  const address = `postgres://app:${v}@db.corp-internal.net:5432/prod?password=${w}`
  s.setMine([{ name: 'DB_URL', value: address }])
  const labels = (t: string, of: SessionValues): unknown[] => typed(t, of).masked.map((m) => [m.slug, m.type, m.tier])
  expect([typed(`psql ${address}`, s).masked.map((m) => m.type), typed(`psql ${address}`, other).masked.length]).toEqual([['your DB_URL'], 2])
  expect([labels(alone(v), s), labels(alone(w), s)]).toEqual([labels(alone(v), other), labels(alone(w), other)])
  expect(labels(alone(v), s)).not.toEqual(labels(alone(w), s))
})

test('a find inside a longer one is learned as its own rule finds it, and what no rule would teach by itself is not learned from another form', () => {
  const y = fake.alnum(20), address = `https://hooks.corp-internal.net/x?token=${y}`, labels = (o: MaskOutcome): unknown[] => o.masked.map((m) => [m.slug, m.type, m.tier, m.notify])
  const s = new SessionValues(1), other = new SessionValues(1)
  typed(`mytool --token=${address} --verbose`, s)
  typed(`curl ${address}`, other)
  expect(labels(typed(alone(y), s))).toEqual(labels(typed(alone(y), other)))
  // printed by a tool, the parameter is only watched, also inside the value of a flag
  const s2 = new SessionValues(1)
  expect([tool(`mytool --token=${address} --verbose`, s2).masked.length, known([y], s2)]).toEqual([1, 0])
  // a password beside a JWT in one address, and the signature, which no session learns
  const jwt = fake.jwt(), [w, s3] = [password(), new SessionValues(1)]
  typed(`mytool --token=https://admin:${w}@hooks.corp-internal.net/x?id=${jwt.token} --verbose`, s3)
  expect([known([w], s3), known([jwt.signature], s3)]).toEqual([1, 0])
  // public by design, and read in base64 beside the user name of a known pair
  const site = `0x4${fake.alnum(21)}`, key = [['pk', 'live'].join('_'), fake.alnum(24)].join('_')
  for (const v of [site, key]) {
    const s4 = new SessionValues(1)
    typed(step1(v), s4)
    typed(`Authorization: Basic ${btoa(pair(v))}`, s4)
    expect([v.length, known([pair(v)], s4), known([v], s4)]).toEqual([v.length, 1, 0])
  }
})

test('the bound: neither a tool nor the owner himself pushes what he typed off the list with values that are only learned', () => {
  const s = new SessionValues(1)
  // he types 300 values, a hundred pairs and one more pair, and that last one stands at a surer place too
  const values = some(300), pairs = some(100), one = password()
  typed(lines(values, (v) => `X-Auth-Key: ${v}aB3${v}`), s)
  typed(lines([...pairs, one], step1), s)
  typed(step2(one), s)
  const own = [...values.map((v) => `${v}aB3${v}`), ...pairs.map(pair), pair(one)]
  expect([known(own, s), known([one], s), s.known.size]).toEqual([401, 1, 402])
  // a tool prints the hundred pairs, and 600 more that nobody knew
  tool(lines([...pairs, ...some(600)], step2), s)
  expect([known(own, s), known([one], s), s.known.size]).toEqual([401, 1, FED_CAP])
  // he types the hundred himself: of what they teach there is room for all but two, and the oldest go
  typed(lines(pairs, step2), s)
  expect([known(own, s), known([one, ...pairs], s), s.known.size]).toEqual([401, 99, FED_CAP])
  // one that was masked by itself is a value as any other of his, and stays while the rest make room
  typed(alone(pairs[50]!), s)
  typed(lines(some(90), (v) => `X-Auth-Key: ${v}aB3${v}`), s)
  expect([known(own, s), known([pairs[50]!], s), known([one, ...pairs], s), s.known.size]).toEqual([401, 1, 9, FED_CAP])
  // with a full list of what he typed nothing more is learned, and nothing is lost
  const full = new SessionValues(1), typedPairs = some(FED_CAP)
  typed(lines(typedPairs, step1), full)
  typed(lines(typedPairs, step2), full)
  expect([known(typedPairs.map(pair), full), full.known.size]).toEqual([FED_CAP, FED_CAP])
})

test('a call that throws learns nothing, and the same text teaches the next time', () => {
  const v = password(), t = `${step2(v)}\n${alone(v)}\npassword: ${password()}`, ends = new Set<boolean>()
  for (let allowed = -1; allowed < 90; allowed++) {
    const s = new SessionValues(1)
    typed(step1(v), s)
    const before = [s.known.names(), s.epoch, String(s.vault)]
    let reads = 0, armed = false, err: unknown
    const found = findIn(t, 'typed', TYPED, s, { now: () => (armed ? reads++ : -100), deadline: allowed })
    armed = true
    try { applyMask(found, s) } catch (e) { err = e }
    ends.add(err === undefined)
    if (err !== undefined) expect([err instanceof ScanOverrun, [s.known.names(), s.epoch, String(s.vault)], known([v], s)]).toEqual([true, before, 0])
    typed(t, s)
    expect([allowed, known([v], s), new Set(numbers(typed(alone(v), s))).size]).toEqual([allowed, 1, 1])
  }
  expect(ends.size).toBe(2)
})

test('two calls at once: what one of them learns or masks in the gap of the other is masked there, under one number', () => {
  // learned in the gap: the first call read the text before the session knew the value
  const v = password(), s = new SessionValues(1)
  typed(step1(v), s)
  const early = findIn(alone(v), 'typed', TYPED, s)
  tool(step2(v), s)
  expect([early.findings.length, numbers(applyMask(early, s))]).toEqual([0, [2]])
  // masked by another call in the gap, so the value has its number by now
  const w = password()
  typed(step1(w), s)
  tool(step2(w), s)
  const read = findIn(alone(w), 'typed', TYPED, s), n = numbers(tool(alone(w), s))
  expect([read.findings.map((f) => f.n), numbers(applyMask(read, s)), known([w], s)]).toEqual([[undefined], n, 1])
  // off the list in the gap, by a burst of a tool: it was found, so it is masked
  const x = password()
  typed(step1(x), s)
  tool(step2(x), s)
  const late = findIn(alone(x), 'typed', TYPED, s)
  tool(lines(some(FED_CAP), step2), s)
  expect([known([x], s), applyMask(late, s).masked.length, known([x], s)]).toEqual([0, 1, 1])
})

test('a learned value that My secrets lists for the first time in the gap of a call is masked there, and so is a longer value around it', () => {
  const list = (v: string): { name: string; value: string }[] => [{ name: 'DB_PASS', value: v }]
  for (const isMachine of [false, true]) for (const times of [1, 2]) {
    const v = password(), w = `${v}-${fake.alnum(7)}`, s = new SessionValues(1)
    for (const step of [step1, step2]) typed(step(v), s)
    const found = isMachine ? findIn(`mytool --password=${w}\n${alone(v)}`, 'tool-result', OUTPUT, s) : findIn(`mytool --password=${w}\n${alone(v)}`, 'typed', TYPED, s)
    for (let i = 0; i < times; i++) s.setMine(list(v))
    expect([isMachine, times, applyMask(found, s).masked.map((m) => m.length)]).toEqual([isMachine, times, [w.length, v.length]])
    // from then on it goes by the name he gave it, and stays known when that name leaves
    expect(typed(`it is ${btoa(v)} there`, s).masked.map((m) => m.type)).toEqual(['your DB_PASS'])
    s.setMine([])
    expect(known([v, w], s)).toBe(2)
  }
})

// Places where a surer rule finds a credential, alone or behind a word that a keyword rule reads.
const secret = (): string => fake.alnum([5, 7, 12, 24][index(4)]!)
const PLACES: (() => string)[] = [
  () => `curl -u admin:${secret()} https://api.corp-internal.net/x`, () => `postgres://app:${secret()}@db.corp-internal.net:5432/prod`, () => `Authorization: Basic ${btoa(`admin:${secret()}`)}`,
  () => `mysql -u root -p${secret()} app`, () => `sshpass -p ${secret()} ssh root@10.0.0.1`, () => `https://api.corp-internal.net/x?password=${secret()}&token=${secret()}`, () => `Authorization: Bearer ${fake.alnum(32)}`,
  () => `Cookie: session=${secret()}; id=${secret()}`, () => fake.token('ghp_', 36), () => `Authorization: Bearer ${fake.jwt().token}`, () => `jdbc:mysql://db:3306/app?user=root&password=${secret()}`,
]
const LEADS = ['', '', 'password: ', 'DB_SECRET=', 'credentials: ', 'the password is ', 'secret="', '- ']

test('whatever parts of a text the session knew before, it learns from that text what surer rules teach one that knows nothing', { timeoutMs: 30_000 }, () => {
  const seen = { taught: 0, hidden: 0, lost: 0, plain: 0 }
  for (let i = 0; i < 500; i++) {
    const text = Array.from({ length: 1 + index(3) }, () => LEADS[index(LEADS.length)]! + PLACES[index(PLACES.length)]!()).join(['\n', ' ', ', '][index(3)]!)
    const fresh = new SessionValues(1), alone = findIn(text, 'typed', STRONG, fresh)
    applyMask(alone, fresh)
    const taught = alone.findings.map((f) => f.value).filter((v) => known([v], fresh) === 1)
    // parts cut anywhere: around a find, in the middle of one, across two, side by side
    const s = new SessionValues(1)
    for (let k = alone.findings.length === 0 ? 0 : 1 + index(4); k > 0; k--) {
      const f = alone.findings[index(alone.findings.length)]!, from = Math.max(0, f.start - index(12))
      const to = [f.end + index(12), f.start + 1 + index(Math.min(256, f.value.length)), from + 8 + index(30)][index(3)]!
      for (const part of [text.slice(from, to).trim(), text.slice(to, to + 8 + index(8)).trim()]) {
        if (part.length < 8) continue
        const raw = `x ${part}`, finding = { rule: 'assign-password', slug: 'password', type: 'Password', tier: 'suspected', start: 2, end: raw.length, value: part, reason: 'a test finding', notify: false } as const
        applyMask({ raw, door: 'typed', policy: TYPED, findings: [finding], limits: undefined, epoch: s.epoch, marked: new Set() }, s)
      }
    }
    const found = findIn(text, 'typed', TYPED, s), out = applyMask(found, s)
    seen.hidden += found.findings.filter((f) => f.hidden !== undefined).length
    seen.taught += taught.length
    seen.lost += taught.length - known(taught, s)
    seen.plain += taught.filter((v) => out.text.includes(v)).length
  }
  expect([seen.taught > 500, seen.hidden > 500, seen.lost, seen.plain]).toEqual([true, true, 0, 0])
})

test('a learned value that was masked counts once, and as a person\'s when his words taught it, whoever wrote it the first time by itself', () => {
  // the oldest value of a tool, 200 pairs of the owner's, and what a tool's lines teach of them
  const s = new SessionValues(1), old = password(), pairs = some(200)
  tool(`mytool --password=${old} --verbose`, s)
  typed(lines(pairs, step1), s)
  tool(lines(pairs, step2), s)
  tool(lines(pairs, alone), s)
  expect([s.known.size, known([old], s), known(pairs, s), known(pairs.map(pair), s)]).toEqual([401, 1, 200, 200])
  // his own line teaches this one, and a tool writes it alone first. A burst of the tool does not push it off
  const his = password()
  typed(step1(his), s)
  typed(step2(his), s)
  tool(alone(his), s)
  tool(lines(some(FED_CAP), (v) => `mytool --password=${v} --verbose`), s)
  expect([known([his], s), known(pairs, s), known(pairs.map(pair), s), s.known.size]).toEqual([1, 0, 200, FED_CAP])
})

test('past the cap of one call its numbers go before what it teaches', () => {
  const s = new SessionValues(1), v = password(), values = some(FED_CAP)
  typed(step1(v), s)
  tool(`${step2(v)}\n${lines(values, (x) => `mytool --password=${x} --verbose`)}`, s)
  // one is the owner's pair, so the oldest of the tool's has to go
  expect([known([v], s), known(values, s), known([pair(v)], s)]).toEqual([0, FED_CAP - 1, 1])
})

test('his press lets go of what was learned too: a text on its way passes it, and it is known under no other name', () => {
  const v = password(), s = new SessionValues(1)
  typed(step1(v), s)
  typed(step2(v), s)
  // two texts are read before the first of them masks the value, and the press comes in between
  const [first, late] = [findIn(alone(v), 'typed', TYPED, s), findIn(`it is ${btoa(v)} and ${v} there`, 'typed', TYPED, s)]
  const n = applyMask(first, s).masked[0]!.n
  s.release(n)
  expect([applyMask(late, s).masked.length, known([v], s), numbers(typed(`it is ${btoa(v)} there`, s)).length]).toEqual([0, 0, 0])
  expect([s.unrelease(n), numbers(typed(`it is ${btoa(v)} there`, s))]).toEqual([true, [n]])
})

test('his press in the gap of a call lets go of the value alone: a longer password of a rule around it stays masked, however the session knew the value', () => {
  const KNEW: [string, (v: string, s: SessionValues) => void][] = [['masked before', (v, s) => void typed(`password: ${v}`, s)], ['learned from a known pair', (v, s) => void (typed(step1(v), s), typed(step2(v), s))]]
  for (const [how, know] of KNEW) for (const isMachine of [false, true]) {
    const v = password(), w = `${v}-${fake.alnum(7)}`, s = new SessionValues(1), t = `mytool --password=${w}\nit is ${btoa(v)} and ${v} there`
    know(v, s)
    const found = isMachine ? findIn(t, 'tool-result', OUTPUT, s) : findIn(t, 'typed', TYPED, s)
    // another text masks the value meanwhile, and he presses on that mask
    s.release(typed(alone(v), s).masked[0]!.n)
    expect([how, isMachine, applyMask(found, s).masked.map((m) => m.length), known([v], s), known([w], s)]).toEqual([how, isMachine, [w.length], 0, 1])
  }
})

test('a value that the model found first is the rules\' once one of them teaches it, so an Undo gives it back', () => {
  const v = fake.alnum(12).toLowerCase(), t = `I tried ${v} there`, s = new SessionValues(1), at = t.indexOf(v), found = findIn(t, 'typed', TYPED, s)
  const mark: Finding = { rule: MODEL_RULE, slug: 'secret', type: 'Secret value', tier: 'suspected', start: at, end: at + v.length, value: v, reason: 'r', notify: false }
  const n = applyMask({ ...found, findings: [mark] }, s).masked[0]!.n
  expect(known([v], s)).toBe(0)
  typed(step1(v), s)
  typed(step2(v), s)
  expect(known([v], s)).toBe(1)
  s.release(n)
  expect([known([v], s), s.unrelease(n), known([v], s)]).toEqual([0, true, 1])
})

test('a value that is listed in My secrets after it was learned goes by the name it has there', () => {
  const v = password(), s = new SessionValues(1)
  typed(step1(v), s)
  typed(step2(v), s)
  expect(s.setMine([{ name: 'DB_PASS', value: v }])).toEqual({ added: ['DB_PASS'], refused: [] })
  expect(typed(alone(v), s).masked.map((m) => m.type)).toEqual(['your DB_PASS'])
})

test('the vault holds no more of what a text only taught than the list takes, and nothing of what it had no time for', () => {
  const many = some(900), whole = many.map((x) => `--password=${x}`).join(' '), s = new SessionValues(1)
  const held = (): number => Number(/\d+/.exec(String(s.vault))![0])
  s.setMine([{ name: 'DEPLOY', value: whole }])
  let reads = 0
  const limits = { now: () => reads++, deadline: 1e9 }, found = findIn(`run ${whole} now`, 'typed', TYPED, s, limits)
  limits.deadline = reads + 1
  expect([applyMask(found, s).masked.length, held()]).toEqual([1, 1])
  typed(`run ${whole} now`, s)
  expect([s.known.size, held()]).toEqual([FED_CAP + 1, FED_CAP + 1])
})

// ---------- a new value around one that is known ----------

// How the session came to know the old one, and how the new one is written around it.
const KNOWN_BY: [string, (v: string, s: SessionValues) => void][] = [
  ['learned from a known pair', (v, s) => void (typed(step1(v), s), typed(step2(v), s))], ['masked by itself', (v, s) => void typed(`password: ${v}`, s)], ['one of My secrets', (v, s) => void s.setMine([{ name: 'DB_PASS', value: v }])],
]
const AROUND: ((v: string) => string)[] = [(v) => `${v}!7`, (v) => `${v}${fake.alnum(24)}`, (v) => `acme-${v}-${fake.alnum(24)}`]
const FORMS: ((v: string) => string)[] = [(v) => v, encodeURIComponent, (v) => `\\u0027${v}\\u0027`]

test('a value that a text brings is masked whole at every place of that text, also around one that the session knew, and the known one keeps its name', () => {
  for (const [how, teach] of KNOWN_BY) for (const [i, around] of AROUND.entries()) for (const read of [typed, tool]) {
    const old = password(), v = around(old), s = new SessionValues(1)
    teach(old, s)
    const t = [`mytool --password=${v}`, ...FORMS.map((form) => `${form(v)} is the new one`), alone(old), `and in base64 ${btoa(v)} too`].join('\n'), out = read(t, s), n = numbers(out)
    // one number for the new value at its four places, and another for the old one that stands by itself
    expect([how, i, new Set(n.slice(0, 4)).size, n.length, n[4] === n[0]]).toEqual([how, i, 1, 6, false])
    expect([how, i, restore(out.text, s.vault).split(v).length - 1, out.text.includes(`${v.slice(-2)} is`), out.text.includes(v.slice(0, 4)), out.text.includes(btoa(v).slice(-12))]).toEqual([how, i, 4, false, false, false])
  }
})

test('a known value that gives way to a longer one has no number of its own for it, and is known on', () => {
  const old = password(), v = `${old}!7`, s = new SessionValues(1)
  KNOWN_BY[0]![1](old, s)
  const size = s.known.size, out = typed(`mytool --password=${v}\n${v} is the new one`, s)
  const held = s.vault.entries().map((e) => s.vault.valueOf(e.n))
  expect([out.masked.map((m) => m.length), held.includes(old), held.includes(v), s.known.size - size]).toEqual([[v.length, v.length], false, true, 1])
  // it takes no second place in the bound either
  typed(lines(some(FED_CAP - s.known.size), (x) => `password: ${x}`), s)
  expect([s.known.size, known([old, v], s)]).toEqual([FED_CAP, 2])
  // also where a door drops the known one alone, which was marked Not a secret in another session
  const s2 = new SessionValues(1), both = `mytool --password=${v}\n${v} is the new one, ${old} is not`
  KNOWN_BY[0]![1](old, s2)
  const found = findIn(both, 'typed', TYPED, s2), dropped = applyMask(found, s2, found.findings.map((f) => f.value !== old))
  expect([dropped.masked.map((m) => m.length), dropped.text.endsWith(`${old} is not`)]).toEqual([[v.length, v.length], true])
})

// A new password that begins as the old one, said beside the old pair. The second reading knows the pair, the old one and
// the new one, and takes the three as one longer hit at the place where a rule found the new one.
const TAILS = ['!7', '2', '-2026', `-${fake.alnum(12)}`]
const both = (old: string, v: string): string => `${step1(old)} was the old one, now ${step2(v)}`

test('a new value that gives way to a longer hit is known whole in every later text, and has a number once it is masked there', () => {
  let gaveWay = 0
  for (const [how, teach] of KNOWN_BY) for (const tail of TAILS) for (const read of [typed, tool]) {
    const old = password(), v = old + tail, s = new SessionValues(1)
    teach(old, s)
    const first = read(both(old, v), s), has = (n: number): boolean => s.vault.valueOf(n) === v
    // no entry of the vault without a mask
    expect([how, tail, s.vault.entries().some((e) => has(e.n))]).toEqual([how, tail, numbers(first).some(has)])
    if (!numbers(first).some(has)) gaveWay++
    const later = [tool(`login failed for ${v}, try again`, s), typed(alone(v), s), typed(`it is ${btoa(v)} there`, s)]
    expect([how, tail, later.map((o) => o.masked.map((m) => m.length)), new Set(later.flatMap(numbers)).size]).toEqual([how, tail, [[v.length], [v.length], [btoa(v).length]], 1])
    expect([how, tail, s.vault.valueOf(numbers(later[0]!)[0]!) === v, known([old, v], s)]).toEqual([how, tail, true, 2])
  }
  expect(gaveWay > 10).toBe(true)
})

test('such a value takes one place in the bound, as a person\'s when he typed it, and the youngest one', () => {
  for (const read of [typed, tool]) {
    const old = password(), v = `${old}!7`, s = new SessionValues(1)
    typed(`password: ${old}`, s)
    read(both(old, v), s)
    expect(s.known.size).toBe(3)
    // a tool prints as many new values as the list takes: what he typed stays, the last one a tool brought goes too
    tool(lines(some(FED_CAP), (x) => `mytool --password=${x}`), s)
    expect([s.known.size, known([old], s), known([v], s)]).toEqual([FED_CAP, 1, read === typed ? 1 : 0])
  }
  // on a list full of what he typed it is no less than a number: the three oldest leave for it, the old one and the pair
  const first = some(FED_CAP), [old, full] = [password(), new SessionValues(1)]
  typed(lines(first, (x) => `password: ${x}`), full)
  typed(`password: ${old}`, full)
  typed(both(old, `${old}!7`), full)
  expect([full.known.size, known([old, `${old}!7`, pair(old)], full), known(first.slice(0, 3), full), known(first, full)]).toEqual([FED_CAP, 3, 0, FED_CAP - 3])
  // two values learned from their pairs, and the first is found by itself behind another user name, new as one too
  const [v, w] = [password(), password()], s = new SessionValues(1)
  for (const x of [v, w]) for (const step of [step1, step2]) typed(step(x), s)
  typed(`credentials: dana:${v}\ncurl -u dana:${v} https://api.corp-internal.net/x`, s)
  typed(lines(some(FED_CAP + 1 - s.known.size), (x) => `password: ${x}`), s)
  expect([s.known.size, known([v], s), known([w], s)]).toEqual([FED_CAP, 1, 0])
})

test('a known value that gives way was seen all the same: it goes to the young end of the list, and is the rules\' though the model found it first', () => {
  const again = (v: string): string => `credentials: dana:${v}\ncurl -u dana:${v} https://api.corp-internal.net/x`
  // the oldest of a full list, and then one value more
  const [v, w] = [password(), password()], s = new SessionValues(1)
  for (const x of [v, w]) tool(`mytool --password=${x}`, s)
  tool(lines(some(FED_CAP - 2), (x) => `mytool --password=${x}`), s)
  expect([tool(again(v), s).masked.map((m) => m.length), s.known.size, known([v], s), known([w], s)]).toEqual([[19, 19], FED_CAP, 1, 0])
  // a value that no mark teaches, found by one, then by a rule whose find gives way
  const x = fake.alnum(12).toLowerCase(), t = `I tried ${x} there`, s2 = new SessionValues(1), start = t.indexOf(x), found = findIn(t, 'typed', TYPED, s2)
  const mark: Finding = { rule: MODEL_RULE, slug: 'secret', type: 'Secret value', tier: 'suspected', start, end: start + x.length, value: x, reason: 'r', notify: false }
  const n = applyMask({ ...found, findings: [mark] }, s2).masked[0]!.n
  expect([typed(again(x), s2).masked.map((m) => m.length), known([x], s2)]).toEqual([[17, 17], 1])
  s2.release(n)
  expect([known([x], s2), s2.unrelease(n), known([x], s2)]).toEqual([0, true, 1])
})

// A password with a semicolon, at which the rule of a cookie ends. a: what that rule takes of it.
const cut = (): { a: string; w: string } => { const a = fake.alnum(9); return { a, w: `${a};${fake.alnum(8)}` } }
const cookie = (w: string): string => `Cookie: sessionid=${w} ok`

test('any find of the rules gives way to a longer value that the session knows by then, and what gave way is known on', () => {
  for (const read of [typed, tool]) {
    const { a, w } = cut(), s = new SessionValues(1), out = read(`mytool --password='${w}' and ${cookie(w)}`, s)
    expect([out.masked.map((m) => m.length), new Set(numbers(out)).size, known([a, w], s)]).toEqual([[w.length, w.length], 1, 2])
  }
  // a find that a door dropped, marked Not a secret in another session, hides nothing of the longer value either
  const { a, w } = cut(), s = new SessionValues(1), t = `mytool --password='${w}' and ${cookie(w)}, ${a} is not`, found = findIn(t, 'typed', TYPED, s)
  const out = applyMask(found, s, found.findings.map((f) => f.value !== a))
  expect([out.masked.map((m) => m.length), out.text.endsWith(`${a} is not`)]).toEqual([[w.length, w.length], true])
})

test('a surer rule whose find gives way has its say, so the longer value is as sure as in the next text, and a weak rule has none', () => {
  const { a, w } = cut(), [s, next] = [new SessionValues(1), new SessionValues(1)]
  expect(typed(`password: '${w}' and ${cookie(w)}`, s).masked.map((m) => m.length)).toEqual([w.length, w.length])
  for (const t of [`password: '${w}'`, cookie(w)]) typed(t, next)
  expect([next.vault.surerTexts().includes(a), s.vault.surerTexts().includes(a)]).toEqual([true, true])
  // a rule of sentences takes the first word of a passphrase, and it is no surer than the word in front of it
  const phrase = `${fake.alnum(9)} ${fake.alnum(8)}`, weak = new SessionValues(1)
  expect(typed(`password: '${phrase}'\nthe password is ${phrase} ok`, weak).masked.map((m) => m.length)).toEqual([18, 18])
  expect(weak.vault.surer()).toEqual([])
})

test('a value that a mark taught in the place of a known pair takes the name of the rule that finds it, also where that find gives way', () => {
  const v = password(), both2 = `credentials: dana:${v}\ncurl -u dana:${v} https://api.corp-internal.net/x`
  const labels = (hasMark: boolean): unknown[] => {
    const s = new SessionValues(1), t = step1(v), at = t.indexOf(v)
    typed(t, s)
    const mark: Finding = { rule: MODEL_RULE, slug: 'secret', type: 'Secret value', tier: 'suspected', start: at, end: at + v.length, value: v, reason: 'r', notify: false }
    if (hasMark) applyMask({ ...findIn(t, 'typed', TYPED, s), lessons: [mark] }, s)
    const taught = known([v], s), first = typed(both2, s).masked.map((m) => m.length)
    return [taught, first, typed(alone(v), s).masked.map((m) => [m.slug, m.type, m.tier, m.notify, m.length])]
  }
  const [[, lengths, names], [taught, ...marked]] = [labels(false), labels(true)]
  expect([lengths, taught, marked]).toEqual([[19, 19], 1, [lengths, names]])
})

// How the session came to know a value that My secrets holds, before the name came or since. v: old and a tail.
const HELD: [string, (old: string, v: string, s: SessionValues, read: typeof typed) => void][] = [
  ['it gave way under its name', (_, v, s, read) => void (s.setMine(mine(v)), read(`${step1(v)}\n${step2(v)}`, s))],
  ['it gave way under its name, around a known one', (old, v, s, read) => void (typed(`password: ${old}`, s), s.setMine(mine(v)), read(both(old, v), s))],
  ['it gave way before it had the name', (old, v, s, read) => void (typed(`password: ${old}`, s), read(both(old, v), s))],
  ['it was learned before it had the name', (_, v, s, read) => void (typed(step1(v), s), read(step2(v), s))],
]
const mine = (value: string): { name: string; value: string }[] => [{ name: 'DB_PASS', value }]

test('what the session knew of a value is known again when the name that holds it leaves My secrets, as a person\'s when he typed it', () => {
  for (const [how, know] of HELD) for (const read of [typed, tool]) for (const isMasked of [false, true]) {
    const old = password(), v = `${old}!7`, s = new SessionValues(1)
    know(old, v, s, read)
    // the list is loaded again every ten minutes
    for (let i = 0; i < 2; i++) s.setMine(mine(v))
    if (isMasked) expect(typed(alone(v), s).masked.map((m) => m.type)).toEqual(['your DB_PASS'])
    s.setMine([])
    expect([how, isMasked, known([v], s)]).toEqual([how, isMasked, 1])
    // one place in the bound, and what he typed stays there longest
    tool(lines(some(FED_CAP), (x) => `mytool --password=${x}`), s)
    expect([how, isMasked, s.known.size, known([v], s)]).toEqual([how, isMasked, FED_CAP, isMasked || read === typed ? 1 : 0])
    // his press lets go of all of it
    const n = typed(`password: ${v}`, s).masked[0]!.n
    s.setMine(mine(v))
    s.release(n)
    s.setMine([])
    expect([how, isMasked, known([v], s)]).toEqual([how, isMasked, 0])
  }
})

test('a known value gives way to one that holds it whole alone, and hands on what a surer rule found in its place', () => {
  // a weak rule takes a value of the shape of an ID, which it does not teach, and the new one begins inside it
  const id = fake.uuid(), s = new SessionValues(1), t = `password: ${id} ${password()}`
  typed(`password: ${id.slice(0, 18)}`, s)
  const out = typed(`${t}\nDB_PASS="${t.slice(-27)}"`, s)
  expect([out.masked[0]!.length, out.masked[0]!.reason.startsWith('matches a value masked earlier'), out.masked.length]).toEqual([36, true, 2])
  // the user name and the password are new as one, and hold the password that curl says
  const w = password(), s2 = new SessionValues(1)
  typed(`password: ${w}`, s2)
  expect(s2.vault.surerTexts()).toEqual([])
  expect(typed(`${step2(w)}\n${step1(w)}`, s2).masked.map((m) => m.length)).toEqual([20, 20])
  expect(s2.vault.surerTexts().includes(w)).toBe(true)
})

test('what a session knows uncovers nothing: 2,000 drawn texts, each masked at least as in a session that knows none of its values', { timeoutMs: 60_000 }, () => {
  const SIGNS = ['!7', '-', '.', ':', '=', '/', '_', '@', '#', ' ', ',', '|', "'", '%', '+']
  const said: ((v: string) => string)[] = [(v) => `password: ${v}`, (v) => `{"password": "${v}"}`, (v) => `mytool --token=${v}`, (v) => `curl -u admin:${v} https://api.corp-internal.net/x`, (v) => `-H "Authorization: Bearer ${v}"`, (v) => `the password is ${v}`]
  const again: ((v: string) => string)[] = [(v) => `and ${v} again`, (v) => `"${v}"`, (v) => `(${v})`, (v) => `see ${encodeURIComponent(v)} there`, (v) => `it is ${btoa(v)} now`, (v) => `dana:${v}`, (v) => `${v}, ${v}`]
  const coverOf = (t: string, out: MaskOutcome): boolean[] => {
    const c = Array.from(t, () => false)
    let shift = 0
    for (const m of out.masked) {
      const start = m.at - shift
      shift += placeholder(m.slug, m.n).length - m.length
      c.fill(true, start, start + m.length)
    }
    return c
  }
  const any = <T>(list: readonly T[]): T => list[index(list.length)]!
  let wider = 0
  for (let i = 0; i < 2000; i++) {
    const old = fake.alnum(8 + index(8)), sign = any(SIGNS), [a, b] = [fake.alnum(3 + index(8)), fake.alnum(3 + index(8))]
    const values = [old, old + sign + a, b + sign + old, b + sign + old + sign + a, old + a, b + old]
    const t = Array.from({ length: 2 + index(4) }, () => any(index(2) === 0 ? said : again)(any(values))).join(any([' ', '\n', ', ']))
    const s = new SessionValues(1), read = index(3) === 0 ? tool : typed
    KNOWN_BY[index(2)]![1](old, s)
    const none = coverOf(t, read(t, new SessionValues(1))), some = coverOf(t, read(t, s))
    const lost = none.filter((is, k) => is && !some[k]).length
    expect([i, lost]).toEqual([i, 0])
    if (some.filter((x) => x).length > none.filter((x) => x).length) wider++
  }
  expect(wider > 200).toBe(true)
})

// ---------- a text with a great many of them ----------

const tokens = (n: number): string => Array.from({ length: n }, () => ['AK', 'IA'].join('') + fake.base32(16)).join('/')
// One place that holds n surer finds: a known value in base64 at the head of a run, and the value of a keyword rule.
const FULL: [string, (n: number) => { text: string; known: string }][] = [
  // 15 characters: their base64 has no = at its end, so the run goes on
  ['behind a known value', (n) => { const v = fake.alnum(15); return { text: `data ${btoa(v)}/${tokens(n)} end`, known: v } }],
  ['in the value of a variable', (n) => ({ text: `DB_SECRET=x/${tokens(n)}`, known: password() })],
]

test('the time grows evenly with the surer finds of one place', { timeoutMs: 120_000 }, () => {
  for (const [name, make] of FULL) {
    let hidden = 0
    const isEven = growsEvenly(500, (n) => {
      const { text, known } = make(n), s = new SessionValues(1)
      typed(`password: ${known}`, s)
      return () => void (hidden = findIn(text, 'typed', TYPED, s).findings[0]?.hidden?.length ?? 0)
    })
    expect([name, isEven, hidden]).toEqual([name, true, 2000])
  }
})

test('past its share of the time a text teaches nothing beside its masks, and it is masked as ever', { timeoutMs: 60_000 }, () => {
  for (const [name, make] of FULL) {
    const { text, known } = make(1100)
    // a clock that goes one on at each read
    const read = (deadline: number): { masks: string; size: number; reads: number } | undefined => {
      const s = new SessionValues(1)
      typed(`password: ${known}`, s)
      let reads = 0
      const limits = { now: () => reads++, deadline }
      try {
        const out = typed(text, s, limits)
        return { masks: out.masked.map((m) => [m.at, m.length].join()).join(' '), size: s.known.size, reads }
      } catch (e) {
        if (!(e instanceof ScanOverrun)) throw e
        return undefined
      }
    }
    const full = read(1e9)!, seen: string[] = []
    for (let deadline = 0; deadline < 20_000; deadline += deadline < 300 ? 10 : deadline) {
      const got = read(deadline)
      seen.push(got === undefined ? 'held' : got.masks !== full.masks ? 'another mask' : got.size === full.size ? 'taught' : 'masked alone')
    }
    // from the time on that the rules need for their masks no more time holds it, or takes a mask
    expect([name, seen.filter((x, i) => x !== seen[i - 1])]).toEqual([name, ['held', 'masked alone', 'taught']])
  }
})
