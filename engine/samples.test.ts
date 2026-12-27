import { expect, test } from 'claude-code/testing'
import { drawFrom, fake, index, inSyntaxes } from './samples'
import { classCopy, isAscii } from './classes'
import { seeded } from './gen/megabytes'

test('alnum has the length and all three classes', () => {
  const v = fake.alnum(40)
  expect(v.length).toBe(40)
  expect(/^[A-Za-z0-9]+$/.test(v)).toBe(true)
  expect(/[a-z]/.test(v)).toBe(true)
  expect(/[A-Z]/.test(v)).toBe(true)
  expect(/\d/.test(v)).toBe(true)
  expect(fake.alnum(40) === v).toBe(false)
})

test('alnum keeps all three classes on short draws', () => {
  for (let i = 0; i < 200; i++) {
    const v = fake.alnum(3)
    expect(v.length).toBe(3)
    expect(/[a-z]/.test(v) && /[A-Z]/.test(v) && /\d/.test(v)).toBe(true)
  }
})

test('hex is lowercase with a letter and a digit', () => {
  for (let i = 0; i < 200; i++) {
    const v = fake.hex(32)
    expect(v.length).toBe(32)
    expect(/^[0-9a-f]+$/.test(v)).toBe(true)
    expect(/[a-f]/.test(v)).toBe(true)
    expect(/\d/.test(v)).toBe(true)
  }
  expect(fake.hex(32) === fake.hex(32)).toBe(false)
})

test('b64 uses the standard alphabet with no padding', () => {
  const v = fake.b64(50)
  expect(v.length).toBe(50)
  expect(/^[A-Za-z0-9+/]+$/.test(v)).toBe(true)
  expect(fake.b64(50) === v).toBe(false)
})

test('b64url uses the url alphabet', () => {
  const v = fake.b64url(50)
  expect(v.length).toBe(50)
  expect(/^[A-Za-z0-9_-]+$/.test(v)).toBe(true)
  expect(fake.b64url(50) === v).toBe(false)
})

test('base32 uses the alphabet A-Z and 2-7', () => {
  const v = fake.base32(40)
  expect(v.length).toBe(40)
  expect(/^[A-Z2-7]+$/.test(v)).toBe(true)
  expect(fake.base32(40) === v).toBe(false)
})

test('digits holds decimal digits only', () => {
  const v = fake.digits(40)
  expect(v.length).toBe(40)
  expect(/^[0-9]+$/.test(v)).toBe(true)
  expect(fake.digits(40) === v).toBe(false)
})

test('upperAlnum is capitals and digits with at least one of each', () => {
  const v = fake.upperAlnum(32)
  expect(v.length).toBe(32)
  expect(/^[A-Z0-9]+$/.test(v)).toBe(true)
  expect(fake.upperAlnum(32) === v).toBe(false)
  for (let i = 0; i < 200; i++) {
    const s = fake.upperAlnum(3)
    expect([s.length, /^[A-Z0-9]+$/.test(s), /[A-Z]/.test(s), /\d/.test(s)]).toEqual([3, true, true, true])
  }
})

test('mixedHex is hex with exactly one capital letter, a lowercase letter and a digit', () => {
  for (const n of [3, 32]) {
    for (let i = 0; i < 100; i++) {
      const v = fake.mixedHex(n)
      const capitals = (v.match(/[A-F]/g) || []).length
      expect([n, v.length, /^[0-9a-fA-F]+$/.test(v), capitals, /[a-f]/.test(v), /\d/.test(v)]).toEqual([n, n, true, 1, true, true])
    }
  }
  expect(fake.mixedHex(32) === fake.mixedHex(32)).toBe(false)
})

test('index refuses a range that is not an integer from 1 to 256', () => {
  for (const n of [0, -1, 257, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) expect(() => index(n)).toThrow(RangeError)
  expect(index(1)).toBe(0)
  for (let i = 0; i < 200; i++) {
    const a = index(256), b = index(3)
    expect([Number.isInteger(a), a >= 0 && a < 256, Number.isInteger(b), b >= 0 && b < 3]).toEqual([true, true, true, true])
  }
})

test('password is 11 chars with every class', () => {
  const v = fake.password()
  expect(v.length).toBe(11)
  expect(/[a-z]/.test(v)).toBe(true)
  expect(/[A-Z]/.test(v)).toBe(true)
  expect(/\d/.test(v)).toBe(true)
  expect(fake.password() === v).toBe(false)
})

test('password starts and ends with a letter and holds exactly one of !@#%', () => {
  for (let i = 0; i < 200; i++) {
    const v = fake.password()
    expect(v.length).toBe(11)
    expect(/^[A-Za-z]/.test(v)).toBe(true)
    expect(/[A-Za-z]$/.test(v)).toBe(true)
    expect((v.match(/[!@#%]/g) || []).length).toBe(1)
    expect(/^[A-Za-z0-9!@#%]+$/.test(v)).toBe(true)
  }
})

test('uuid has the 8-4-4-4-12 hex shape', () => {
  const v = fake.uuid()
  expect(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v)).toBe(true)
  expect(fake.uuid() === v).toBe(false)
})

test('token is the prefix plus an alnum body', () => {
  const v = fake.token('pfx_', 30)
  expect(v.length).toBe(34)
  expect(v.startsWith('pfx_')).toBe(true)
  const body = v.slice(4)
  expect(/^[A-Za-z0-9]+$/.test(body)).toBe(true)
  expect(/[a-z]/.test(body) && /[A-Z]/.test(body) && /\d/.test(body)).toBe(true)
  expect(fake.token('pfx_', 30) === v).toBe(false)
})

test('jwt token is head plus signature and the payload has exp', () => {
  const j = fake.jwt()
  expect(j.token).toBe(j.head + '.' + j.signature)
  const parts = j.head.split('.')
  expect(parts.length).toBe(2)
  const [header = '', payload = ''] = parts
  expect(header.startsWith('eyJ')).toBe(true)
  expect(payload.startsWith('eyJ')).toBe(true)
  expect(/^[A-Za-z0-9_-]+$/.test(header + payload + j.signature)).toBe(true)
  expect(j.signature.length).toBe(43)
  // 32 bytes: the last character holds 4 bits, so it is one of 16
  for (let i = 0; i < 300; i++) expect('AEIMQUYcgkosw048'.includes(fake.jwt().signature.slice(-1))).toBe(true)
  const json = atob(payload.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (payload.length % 4)) % 4))
  expect(typeof JSON.parse(json).exp).toBe('number')
  expect(fake.jwt().token === j.token).toBe(false)
})

test('tunnel token decodes to JSON with keys a, s, t', () => {
  const v = fake.tunnelToken()
  expect(v.startsWith('eyJ')).toBe(true)
  expect(v.length > 60).toBe(true)
  expect(/^[A-Za-z0-9+/]+=*$/.test(v)).toBe(true)
  const o = JSON.parse(atob(v))
  expect(Object.keys(o).join(',')).toBe('a,t,s')
  expect(/^[0-9a-f]{32}$/.test(o.a)).toBe(true)
  expect(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(o.t)).toBe(true)
  expect(atob(o.s).length).toBe(32)
  expect(fake.tunnelToken() === v).toBe(false)
})

test('pem block wraps a body of three 64-char lines', () => {
  const p = fake.pem('TEST KEY')
  const lines = p.body.split('\n')
  expect(lines.length).toBe(3)
  for (const l of lines) {
    expect(l.length).toBe(64)
    expect(/^[A-Za-z0-9+/]+$/.test(l)).toBe(true)
  }
  expect(p.block).toBe('-----BEGIN TEST KEY-----\n' + p.body + '\n-----END TEST KEY-----')
  expect(fake.pem('TEST KEY').body === p.body).toBe(false)
})

test('inSyntaxes gives 7 forms that each hold the value', () => {
  const forms = inSyntaxes('API_TOKEN', 'v')
  expect(forms.length).toBe(7)
  for (const f of forms) expect(f.includes('v')).toBe(true)
  expect(forms).toEqual([
    'API_TOKEN=v',
    'API_TOKEN="v"',
    'api_token: v',
    '"api_token": "v"',
    '$env:API_TOKEN = "v"',
    'export API_TOKEN=v',
    "api_token = 'v'",
  ])
})

test('fake.letters: letters of the script asked for', () => {
  const SCRIPTS: Array<['hebrew' | 'cyrillic' | 'arabic' | 'greek', RegExp]> = [
    ['hebrew', /^\p{scx=Hebr}$/u],
    ['cyrillic', /^\p{scx=Cyrl}$/u],
    ['arabic', /^\p{scx=Arab}$/u],
    ['greek', /^\p{scx=Grek}$/u],
  ]
  const bad: string[] = []
  for (const [script, ofScript] of SCRIPTS) {
    for (let i = 0; i < 50; i++) {
      const v = fake.letters(script, 8)
      if (v.length !== 8) bad.push(`${script}: length ${v.length}`)
      for (const c of v) if (!/^\p{L}$/u.test(c) || !ofScript.test(c)) bad.push(`${script}: a character off the script`)
      if ((script === 'cyrillic' || script === 'greek') && !(/\p{Lu}/u.test(v) && /\p{Ll}/u.test(v))) bad.push(`${script}: not both cases`)
    }
  }
  expect(bad).toEqual([])
})

test('fake.scriptPassword: the fixed order, in each script', () => {
  const ORDER = /^[A-Za-z]{4}\d\d[A-Za-z]{3}[!@#%]\d\d[A-Za-z]$/
  const bad: string[] = []
  for (const script of ['hebrew', 'cyrillic', 'arabic', 'greek', 'mixed'] as const) {
    for (let i = 0; i < 50; i++) {
      const v = fake.scriptPassword(script)
      if (v.length !== 13) bad.push(`${script}: length ${v.length}`)
      if (!ORDER.test(classCopy(v))) bad.push(`${script}: the classes are out of order`)
      if (isAscii(v)) bad.push(`${script}: ASCII only`)
    }
  }
  expect(bad).toEqual([])
})

test('fake.layoutPassword: a Hebrew scriptPassword with / and \' in place of two letters, each followed by a letter', () => {
  const bad: string[] = []
  for (let i = 0; i < 200; i++) {
    const v = fake.layoutPassword(), c = classCopy(v)
    if (v.length !== 13) bad.push(`length ${v.length}`)
    const slash = v.indexOf('/'), quote = v.indexOf("'")
    if (slash < 1 || quote < 1 || v.lastIndexOf('/') !== slash || v.lastIndexOf("'") !== quote) bad.push('not one / and one quote inside')
    for (const at of [slash, quote]) if (!/[A-Za-z]/.test(c[at + 1] ?? '')) bad.push(`no letter after the sign at ${at}`)
    if (!/^[A-Za-z][A-Za-z/']{3}\d\d[A-Za-z/']{3}[!@#%]\d\d[A-Za-z]$/.test(c)) bad.push('the classes are out of order')
  }
  expect(bad).toEqual([])
})

test('drawFrom: a seed draws the same values every time, another seed others, and with none they are random again', () => {
  const draw = () => [fake.alnum(20), fake.password(), fake.uuid(), fake.tunnelToken(), fake.scriptPassword('hebrew')].join(' ')
  const under = (seed: number) => {
    drawFrom(seeded(seed))
    return draw()
  }
  const [first, again, other] = [under(5), under(5), under(6)]
  drawFrom()
  const random = draw()
  expect([again === first, other === first, random === first, draw() === random]).toEqual([true, false, false, false])
})
