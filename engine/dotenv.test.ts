// The dotenv reader of My secrets and the refusal rule of a listed value. Every value is made up
// at run time, and a failing assertion prints labels, names, line numbers and booleans, never a
// value.
import { expect, test } from 'claude-code/testing'
import { calibrate, within } from './gen/timing'

import { countSkipped, CERTAIN_MAX, holdsCertainSecret, isSecretListName, isVariableName, listedRefusal, NOT_SECRET_NAME, parseDotenv, refusal } from './dotenv'
import { fake } from './samples'

const BOM = '\uFEFF'
const BS = '\\'

type Want = { name: string; value: string; line: number }
// A row: a label, the file text, and the entries it must give.
type Row = [string, string, Want[]]

// Compares names, lines and whether each value is the one wanted, never printing a value.
function shapeOf(got: { name: string; value: string; line: number }[], want: Want[]): unknown[] {
  return got.map((g, i) => [g.name, g.line, g.value === want[i]?.value])
}
const wantShape = (want: Want[]): unknown[] => want.map((w) => [w.name, w.line, true])

test('parseDotenv reads each kind of line, and skips what is not an entry', () => {
  const a = fake.alnum(24), b = fake.alnum(30), c = fake.password(), d = fake.alnum(20), e = fake.alnum(26)
  const rows: Row[] = [
    ['plain', `API_KEY=${a}`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['export', `export API_KEY=${a}`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['spaces around =', `API_KEY = ${a}`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['double quotes', `API_KEY="${a}"`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['single quotes', `API_KEY='${c}'`, [{ name: 'API_KEY', value: c, line: 1 }]],
    // two readings: the npm package's (a backslash kept before any character but n and r), then the one that takes \" as a quote
    ['escaped quote', `API_KEY="${a}${BS}"${b}"`, [{ name: 'API_KEY', value: `${a}${BS}"${b}`, line: 1 }, { name: 'API_KEY', value: `${a}"${b}`, line: 1 }]],
    ['comment after a value', `API_KEY=${a} # the old one`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['comment after a quoted value', `API_KEY="${a}" # note`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['blank line and a comment line', `# head\n\nAPI_KEY=${a}\n   \nDB_PASS=${b}`, [{ name: 'API_KEY', value: a, line: 3 }, { name: 'DB_PASS', value: b, line: 5 }]],
    ['CRLF', `API_KEY=${a}\r\nDB_PASS="${b}"\r\n`, [{ name: 'API_KEY', value: a, line: 1 }, { name: 'DB_PASS', value: b, line: 2 }]],
    ['BOM', `${BOM}API_KEY=${a}`, [{ name: 'API_KEY', value: a, line: 1 }]],
    ['a quoted value over two lines', `PEM="${d}\n${e}"\nNEXT=${a}`, [{ name: 'PEM', value: `${d}\n${e}`, line: 1 }, { name: 'NEXT', value: a, line: 3 }]],
    ['no = is no entry', `API_KEY ${a}\njust words`, []],
    ['a name that is not a name is no entry', `9KEY=${a}\n-KEY=${b}\n=${a}`, []],
  ]
  expect(rows.length).toBe(14)
  expect(rows.map(([label, text, want]) => [label, shapeOf(parseDotenv(text), want)])).toEqual(rows.map(([label, , want]) => [label, wantShape(want)]))
})

test('parseDotenv: an empty value is kept as empty, a quote that never closes is no entry and the next line is read', () => {
  const a = fake.alnum(24)
  const got = parseDotenv(`EMPTY=\nOPEN="${a}\nNEXT=x`)
  expect(got.map((g) => [g.name, g.line, g.value.length])).toEqual([['EMPTY', 1, 0], ['NEXT', 3, 1]])
})

test('refusal names why a value is not a secret, and accepts a token', () => {
  const rows: [string, string, string, string | undefined][] = [
    ['32 hex', 'CF_ACCOUNT', fake.hex(32), 'an ID or hash'],
    ['an ID name', 'ACCOUNT_ID', fake.alnum(40), 'an ID name'],
    ['a host name', 'API_HOST', 'api.example.com', 'a host name'],
    ['a URL with no password', 'API_URL', 'https://example.com/x', 'a URL with no password'],
    ['a number', 'PORT', '8080', 'a number'],
    ['a boolean', 'IS_LIVE', 'true', 'a boolean'],
    ['7 characters', 'PIN', fake.alnum(7), 'shorter than 8'],
    ['a template', 'TOKEN', '${TOKEN}', 'a placeholder'],
    ['a fake 40-character token', 'API_TOKEN', fake.alnum(40), undefined],
  ]
  expect(rows.map(([label, name, value]) => [label, refusal(name, value)])).toEqual(rows.map(([label, , , why]) => [label, why]))
})

test('refusal accepts a URL that holds a password, and refuses an empty value', () => {
  const url = `postgres://app:${fake.alnum(20)}@db.example.com:5432/main`
  expect([refusal('DATABASE_URL', url), refusal('X', '')]).toEqual([undefined, 'shorter than 8'])
})

// ---------- fix round 1 ----------

const TICK = '`'

test('parseDotenv reads what the npm dotenv package reads (P1 to P4, P6, P16, P17)', () => {
  // b never starts with n or r: after a backslash those make an escape of their own (P4b)
  const a = fake.alnum(24), b = 'Q' + fake.alnum(29)
  const p1 = parseDotenv(`API_KEY=${a}\r`)
  const p2 = parseDotenv(`API_KEY=${a}\rDB_PASS=${b}\r`)
  const p17 = parseDotenv(`API_KEY=${a}\r\r\nDB_PASS=${b}\r\n`)
  const p3 = parseDotenv(`API_KEY=${TICK}${a}${TICK}`)
  const p4 = parseDotenv(`API_KEY="${a}${BS}t${b}"`)
  const p4b = parseDotenv(`API_KEY="${a}${BS}${BS}${b}"`)
  const p4n = parseDotenv(`API_KEY="${a}${BS}n${b}"`)
  const p6 = parseDotenv('API_KEY= # set this in production')
  const p6b = parseDotenv('API_KEY=   # set this in production')
  const p16 = parseDotenv(`API_KEY=${a}\u2028${b}\nNEXT_ONE=${b}`)
  expect([
    p1.map((e) => [e.name, e.value === a]),
    p2.map((e) => [e.name, e.line]),
    p17.map((e) => [e.name, e.line]),
    p3.map((e) => [e.name, e.value === a]),
    // the package's reading first, the second reading beside it
    p4.map((e) => [e.name, e.value === `${a}${BS}t${b}`, e.value === `${a}\t${b}`]),
    p4b.map((e) => [e.name, e.value === `${a}${BS}${BS}${b}`, e.value === `${a}${BS}${b}`]),
    // \n alone: one reading
    p4n.map((e) => [e.name, e.value === `${a}\n${b}`]),
    p6.map((e) => [e.name, e.value.length]),
    p6b.map((e) => [e.name, e.value.length]),
    p16.map((e) => [e.name, e.value === `${a}\u2028${b}` || e.value === b]),
  ]).toEqual([
    [['API_KEY', true]],
    [['API_KEY', 1], ['DB_PASS', 2]],
    [['API_KEY', 1], ['DB_PASS', 3]],
    [['API_KEY', true]],
    [['API_KEY', true, false], ['API_KEY', false, true]],
    [['API_KEY', true, false], ['API_KEY', false, true]],
    [['API_KEY', true]],
    [['API_KEY', 0]],
    [['API_KEY', 0]],
    [['API_KEY', true], ['NEXT_ONE', true]],
  ])
})

test('countSkipped counts the lines with an = that gave no entry or an empty one', () => {
  const a = fake.alnum(24)
  const text = [
    '# a comment = not counted',
    `API_KEY=${a}`,
    'no equals sign here',
    `9BAD=${a}`,
    `=${a}`,
    'EMPTY=',
    `${fake.alnum(30)}==`,
    `OPEN="${a}`,
    '',
  ].join('\n')
  // 9BAD, =a, EMPTY, the =-only tail, and the quote that never closes
  expect(countSkipped(text)).toBe(5)
})

test('one open quote then 8,000 plain lines parses in time, and every line after it is read (T1)', () => {
  const v = fake.alnum(30)
  const lines = ['OPEN_ONE="' + fake.alnum(20)]
  for (let i = 0; i < 8000; i++) lines.push(`NAME_${i}=${v}${i}`)
  const cal = calibrate(), t0 = Date.now()
  const got = parseDotenv(lines.join('\n'))
  const ms = Date.now() - t0
  expect([within(ms, 1500, cal), got.length, got[0]?.name, got[0]?.line]).toEqual([true, 8000, 'NAME_0', 2])
})

test('a quoted value spans at most 200 lines', () => {
  const a = fake.alnum(20)
  const inner = Array.from({ length: 198 }, () => fake.alnum(10))
  const fits = parseDotenv(`PEM="${a}\n${inner.join('\n')}\nend"`)
  const longer = parseDotenv(`PEM="${a}\n${inner.join('\n')}\nmore\nend"\nNEXT=${a}`)
  expect([fits.map((e) => [e.name, e.value.split('\n').length]), longer.map((e) => e.name)]).toEqual([[['PEM', 200]], ['NEXT']])
})

test('isVariableName: words of letters and up to 2 digits, or of digits, joined by _', () => {
  const rows: [string, string, boolean][] = [
    ['CF_API_TOKEN2', 'CF_API_TOKEN2', true],
    ['CF_API_Token3', 'CF_API_Token3', true],
    ['S3_KEY', 'S3_KEY', true],
    ['PASSWORD', 'PASSWORD', true],
    ['_PRIVATE_KEY', '_PRIVATE_KEY', true],
    ['V_2024', 'V_2024', true],
    ['a 40 character token', fake.alnum(40), false],
    ['base64 with digits inside', 'k' + fake.alnum(9) + '7x' + fake.alnum(9), false],
    ['letters over 24', fake.alnum(40).replace(/[0-9]/g, 'q').slice(0, 30), false],
    ['a dot', 'app.key', false],
    ['a hyphen', 'APP-KEY', false],
    ['over 64', Array.from({ length: 14 }, () => 'WORD').join('_'), false],
    ['an empty word', 'A__B', false],
  ]
  expect(rows.map(([label, name]) => [label, isVariableName(name)])).toEqual(rows.map(([label, , want]) => [label, want]))
})

test('refusal hears the name before the shape of the value', () => {
  const letters = (n: number) => fake.alnum(40).replace(/[0-9]/g, 'q').slice(0, n)
  const rows: [string, string, string, string | undefined][] = [
    ['R1 64 hex under JWT_SECRET', 'JWT_SECRET', fake.hex(64), undefined],
    ['R2 32 hex under DD_API_KEY', 'DD_API_KEY', fake.hex(32), undefined],
    ['R3 40 hex under GITHUB_TOKEN', 'GITHUB_TOKEN', fake.hex(40), undefined],
    // a letter first: nine hex digits drawn at random are all digits (a number) about once in 70 runs
    ['R11 9 hex under DB_PASSWORD', 'DB_PASSWORD', 'a' + fake.hex(8), undefined],
    ['R12 uuid under API_KEY', 'API_KEY', fake.uuid(), undefined],
    ['R4 word.word password', 'ADMIN_PASSWORD', `${fake.alnum(10)}.${letters(6)}`, undefined],
    ['R25 dotted token', 'BOT_TOKEN', `${fake.alnum(24)}.${letters(6)}.${letters(27)}`, undefined],
    // R5 to R8 pin refusal() alone: under a name that does not say secret the loader's name gate
    // (listedRefusal) refuses them after it, and the config's names list brings them back.
    ['R5 webhook URL with a secret path', 'SLACK_WEBHOOK_URL', `https://hooks.example.com/services/${fake.upperAlnum(11)}/${fake.upperAlnum(11)}/${fake.alnum(24)}`, undefined],
    ['R6 URL with a token as the user', 'REPO_URL', `https://${fake.alnum(40)}@example.com/x.git`, undefined],
    ['R7 URL with a token in the query', 'CALLBACK', `https://api.example.com/v1/run?token=${fake.alnum(40)}`, undefined],
    ['R20 URL password with / inside', 'DATABASE_URL', `postgres://app:${fake.alnum(8)}/${fake.alnum(8)}@db.example.com/main`, undefined],
    ['R21 URL password with # inside', 'DATABASE_URL', `postgres://app:${fake.alnum(8)}#${fake.alnum(8)}@db.example.com/main`, undefined],
    ['R8 Bearer under AUTH_HEADER', 'AUTH_HEADER', `Bearer ${fake.alnum(40)}`, undefined],
    ['R8c token under CF_TOKEN_ZONE', 'CF_TOKEN_ZONE', fake.alnum(40), undefined],
    ['ZONE_ID stays refused', 'ZONE_ID', fake.alnum(40), 'an ID name'],
    ['32 hex under a name that says nothing', 'CF_ZONE', fake.hex(32), 'an ID or hash'],
    ['R27 IPv4 under ORIGIN', 'ORIGIN', '203.0.113.10', 'a host name'],
    ['a plain URL under a secret name', 'AUTH_TOKEN', 'https://example.com/x', 'a URL with no password'],
    ['a number under a secret name', 'API_TOKEN', '8080', 'a number'],
    ['a boolean under a secret name', 'API_SECRET', 'false', 'a boolean'],
    ['7 characters under a secret name', 'DB_PASSWORD', fake.alnum(7), 'shorter than 8'],
    ['a template under a secret name', 'API_KEY', '${API_KEY}', 'a placeholder'],
  ]
  expect(rows.map(([label, name, value]) => [label, refusal(name, value)])).toEqual(rows.map(([label, , , why]) => [label, why]))
})

// ---------- final fix wave, group B ----------

test('a listed entry is taken by its name or its shape: an authorization word counts only as the last word', () => {
  expect(['DB_PASSWORD', 'API_TOKEN', 'BASIC_AUTH', 'PROXY_AUTHORIZATION', 'CF_AUTH_EMAIL', 'AUTHOR', 'ENVIRONMENT', 'TOKEN_ID'].map(isSecretListName))
    .toEqual([true, true, true, true, false, false, false, false])
  const token = fake.token('cfut_', 48)
  expect([holdsCertainSecret(token), holdsCertainSecret(`x ${token}`), holdsCertainSecret('production')]).toEqual([true, true, false])
  expect([
    listedRefusal('ENVIRONMENT', 'production', false), listedRefusal('CLOUDFLARE', token, false), listedRefusal('GREETING', 'hello world', true),
    listedRefusal('GREETING', 'hi', true), listedRefusal('ACCOUNT_ID', fake.hex(32), false),
  ]).toEqual([NOT_SECRET_NAME, undefined, undefined, 'shorter than 8', 'an ID or hash'])
})

// ---------- final fix round 2 ----------

test('a certain rule that finds a secret anywhere in a value takes it under a neutral name, a URL shape alone does not', () => {
  const pem = fake.pem('PRIVATE KEY').block
  const rows: [string, string, string][] = [
    ['a JWT', 'SUPABASE_SERVICE_ROLE', fake.jwt().token],
    ['a PEM private key', 'SETTING_A', pem],
    ['a key JSON that holds one', 'SETTING_B', JSON.stringify({ type: 'service_account', project: 'demo', private_key: pem })],
    ['a webhook URL', 'SETTING_C', `https://hooks.example.com/services/${fake.upperAlnum(11)}/${fake.upperAlnum(11)}/${fake.alnum(24)}`],
    ['a DSN', 'SETTING_D', `https://${fake.alnum(32)}@o123.ingest.example.io/456`],
  ]
  expect(rows.map(([label, name, v]) => [label, listedRefusal(name, v, false) ?? 'taken'])).toEqual([
    ['a JWT', 'taken'], ['a PEM private key', 'taken'], ['a key JSON that holds one', 'taken'],
    ['a webhook URL', NOT_SECRET_NAME], ['a DSN', NOT_SECRET_NAME],
  ])
})

// ---------- version 2, fix 1 ----------

test('a value in which a certain rule finds a secret is taken whatever its name ends in, an ID under an ID name is still refused', () => {
  const pem = fake.pem('PRIVATE KEY').block
  const rows: [string, string, string][] = [
    ['a JWT under LOGIN_STATE', 'LOGIN_STATE', fake.jwt().token],
    ['a key JSON under SERVICE_ACCOUNT', 'SERVICE_ACCOUNT', JSON.stringify({ type: 'service_account', project: 'demo', private_key: pem })],
    ['32 hex under ACCOUNT_ID', 'ACCOUNT_ID', fake.hex(32)],
    ['a boolean under SERVICE_ACCOUNT', 'SERVICE_ACCOUNT', 'true'],
  ]
  expect(rows.map(([label, name, v]) => [label, listedRefusal(name, v, false) ?? 'taken'])).toEqual([
    ['a JWT under LOGIN_STATE', 'taken'], ['a key JSON under SERVICE_ACCOUNT', 'taken'],
    ['32 hex under ACCOUNT_ID', 'an ID or hash'], ['a boolean under SERVICE_ACCOUNT', 'a boolean'],
  ])
})

test('the certain check never throws: a value it cannot scan and a value over 65,536 characters are not certain', { timeoutMs: 30_000 }, () => {
  const token = fake.token('cfut_', 48)
  const long = 'ab '.repeat(1_333_334).slice(0, 4_000_001)
  const over = token + ' ' + 'x'.repeat(CERTAIN_MAX)
  let threw = false
  let answers: boolean[] = []
  try {
    answers = [holdsCertainSecret(long), holdsCertainSecret(over), holdsCertainSecret(token), holdsCertainSecret(null as never)]
  } catch {
    threw = true
  }
  expect([threw, answers, CERTAIN_MAX, listedRefusal('BLOB', long, false)]).toEqual([false, [false, false, true, false], 65_536, NOT_SECRET_NAME])
})
