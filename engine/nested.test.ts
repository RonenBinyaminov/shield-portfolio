import { expect, test } from 'claude-code/testing'
import { seeded } from './gen/megabytes'
import { nestedText } from './gen/nested'
import { KnownValues } from './known'
import { fake } from './samples'
import { scan, type ScanContext } from './scan'

// A secret inside the value of a secret-named outer key (plan 1, final review C2 and the last
// fix round), and the final reviewer's nested generator. A failure shows labels, seeds, rule
// ids, spans relative to the value, lengths and booleans, never a value.
const CTX: ScanContext = { door: 'typed', known: new KnownValues() }
const DRAWS = 40
const pw = (): string => fake.password()
const a32 = (): string => fake.alnum(32)

type Shape = [label: string, text: (v: string) => string, make: () => string]

// Final review C2: the 15 ruled shapes, the ten that leaked on the reviewed head and the five
// that leaked on the commit before it too.
const EARLIER: Shape[] = [
  ['JSON credentials then password', (v) => `{"credentials": {"password": "${v}"}}`, pw],
  ['minified JSON credentials then password', (v) => `{"credentials":{"password":"${v}"}}`, pw],
  ['JSON secrets then api_token', (v) => `{"secrets": {"api_token": "${v}"}}`, a32],
  ['a Python dict under secrets', (v) => `secrets = {"api_key": "${v}", "region": "eu"}`, a32],
  ['single quotes under credentials', (v) => `credentials = {'password': '${v}'}`, pw],
  ['an env line that holds JSON', (v) => `SECRETS={"token":"${v}"}`, a32],
  ['a docker env flag that holds JSON', (v) => `-e CREDENTIALS={"password":"${v}"}`, pw],
  ['a curl body', (v) => `curl -d '{"credentials":{"password":"${v}"}}' https://h/x`, pw],
  ['password then JSON with password', (v) => `password: {"password":"${v}"}`, pw],
  ['token then a list of objects', (v) => `token: [{"password": "${v}"}]`, pw],
  ['a JS object under secrets', (v) => `const secrets = {token: "${v}"}`, a32],
  ['YAML flow under credentials', (v) => `credentials: {password: ${v}}`, pw],
  ['a PowerShell hashtable under secrets', (v) => `$secrets = @{Password="${v}"}`, pw],
  ['API_KEY then api_key', (v) => `API_KEY: api_key: ${v}`, a32],
  ['token then password', (v) => `token = password: ${v}`, pw],
]
// The last fix round, item 1: the same fault one level deeper, a neutral key between the
// secret-named outer key and the secret. With the 15 above, the 19 shapes of its rows.
const DEEPER: Shape[] = [
  ['secrets, db, password', (v) => `{"secrets":{"db":{"password":"${v}"}}}`, pw],
  ['credentials, aws, secret_access_key', (v) => `{"credentials":{"aws":{"secret_access_key":"${v}"}}}`, a32],
  ['token, data, access_token', (v) => `{"token":{"data":{"access_token":"${v}"}}}`, a32],
  ['an env line with secrets, db, password', (v) => `SECRETS={"db":{"password":"${v}"}}`, pw],
]

// The findings that touch the planted value: exactly one, with the value's own span.
function expectInner(label: string, t: string, v: string): void {
  const s = t.indexOf(v), e = s + v.length
  const touching = scan(t, CTX).filter((x) => x.start < e && x.end > s)
  expect({ label, f: touching.map((x) => [x.rule, x.start - s, x.end - e]), n: v.length })
    .toEqual({ label, f: touching.length === 1 ? [[touching[0]!.rule, 0, 0]] : [['one finding', 0, 0]], n: v.length })
}

test('the 19 shapes of a secret under a secret-named outer key are found with their own span, 40 draws each', { timeoutMs: 30_000 }, () => {
  expect([EARLIER.length, DEEPER.length]).toEqual([15, 4])
  for (const [label, text, make] of [...EARLIER, ...DEEPER]) {
    for (let i = 0; i < DRAWS; i++) {
      const v = make()
      expectInner(label, text(v), v)
    }
  }
})

test('an account ID two levels under a secret-named outer key gives nothing, 40 draws', () => {
  for (let i = 0; i < DRAWS; i++) {
    const f = scan(`{"secrets":{"db":{"account_id":"${fake.hex(32)}"}}}`, CTX)
    expect([i, f.map((x) => x.rule)]).toEqual([i, []])
  }
})

// E1, routed to Task 1C: after a secret-named outer key with no opener, a pair name="quoted"
// under a name that is no secret name is read as the outer key's value, so its ID is masked, as
// in `secret: tag="<ID>"; api_key="X"`. These are the seeds of 1 to 1,000 where it happens, on
// 709daf7 and on 2ddfea1, the same 32 in 60 runs and 20 runs. Every one has a secret-named outer
// key. The set may shrink and never grow: a task that fixes a draw removes its seed in its own
// commit and names it in its report. Task 1C fix round 1 (an ID under an ID name, keyword-value.ts)
// removed 20 of the 32: 17, 113, 142, 166, 193, 371, 473, 529, 561, 583, 633, 648, 722, 735, 773,
// 775, 780, 796, 875, 983. The 12 left hold the pairs in a quoted body after the outer name.
const ID_UNDER_SECRET_OUTER_TODAY: ReadonlySet<number> = new Set([
  78, 198, 254, 334, 413, 415, 432, 488, 565, 634, 731, 906,
])

const SEEDS = 1000

// One seeded draw: whether scan threw, whether its findings are sorted and apart, and whether a
// finding lies inside or overlaps an ID of the draw.
function draw(seed: number): { secretOuter: boolean; threw: boolean; apart: boolean; touched: boolean } {
  const d = nestedText(seeded(seed))
  let threw = false, apart = false, touched = false
  try {
    const f = scan(d.text, CTX)
    apart = f.every((x, k) => x.start < x.end && (k === 0 || f[k - 1]!.end <= x.start))
    touched = d.ids.some((id) => {
      const a = d.text.indexOf(id)
      return f.some((x) => x.start < a + id.length && x.end > a)
    })
  } catch {
    threw = true
  }
  return { secretOuter: d.outerIsSecretName, threw, apart, touched }
}

test('every pinned seed of E1 has a secret-named outer key', () => {
  for (const seed of ID_UNDER_SECRET_OUTER_TODAY) expect([seed, nestedText(seeded(seed)).outerIsSecretName]).toEqual([seed, true])
})

test('seeded nested texts under a neutral outer name: no throw, findings sorted and apart, no ID inside or overlapping a finding', { timeoutMs: 30_000 }, () => {
  for (let seed = 1; seed <= SEEDS; seed++) {
    if (nestedText(seeded(seed)).outerIsSecretName) continue
    const r = draw(seed)
    expect([seed, r.threw, r.apart, r.touched]).toEqual([seed, false, true, false])
  }
})

test('seeded nested texts under a secret-named outer name: no throw, findings sorted and apart, an ID touched only in the pinned seeds of E1', { timeoutMs: 30_000 }, () => {
  for (let seed = 1; seed <= SEEDS; seed++) {
    if (!nestedText(seeded(seed)).outerIsSecretName) continue
    const r = draw(seed), pinned = ID_UNDER_SECRET_OUTER_TODAY.has(seed)
    const verdict = r.touched === pinned ? 'as pinned'
      : r.touched ? 'a new ID touch, never add it to the pinned set: fix the change'
        : 'no ID touched any more: remove this seed from ID_UNDER_SECRET_OUTER_TODAY'
    expect([seed, r.threw, r.apart, verdict]).toEqual([seed, false, true, 'as pinned'])
  }
})
