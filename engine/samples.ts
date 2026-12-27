// Fake values for tests. Every value is built at run time from
// crypto.getRandomValues, so no test file holds a token-shaped literal.
// drawFrom puts a seed in its place.

const LOWER = 'abcdefghijklmnopqrstuvwxyz'
const UPPER = LOWER.toUpperCase()
const DIGITS = '0123456789'
const ALNUM = LOWER + UPPER + DIGITS
const HEX = DIGITS + LOWER.slice(0, 6)
const B64 = ALNUM.slice(26, 52) + LOWER + DIGITS + '+/'
const B64URL = B64.slice(0, 62) + '-_'
const BASE32 = UPPER + '234567'
const SPECIALS = '!@#%'

// Where the bytes of every draw below come from.
let fill = (bytes: Uint8Array): Uint8Array => crypto.getRandomValues(bytes)

// From here on every draw takes its bytes from rand, a number in [0, 1) per call (seeded() of
// gen/megabytes.ts), so a test file that names a seed draws the same values in every run. With none
// they are random again. Each test file has this module to itself, so a seed reaches no other file.
export function drawFrom(rand?: () => number): void {
  fill = rand === undefined ? (bytes) => crypto.getRandomValues(bytes) : (bytes) => {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(rand() * 256)
    return bytes
  }
}

// A uniform index below n, by rejection over one random byte. n must be an integer from
// 1 to 256: outside that range the rejection loop would never end.
export function index(n: number): number {
  if (!Number.isInteger(n) || n < 1 || n > 256) throw new RangeError('index needs an integer from 1 to 256')
  const limit = 256 - (256 % n)
  const buf = new Uint8Array(1)
  for (;;) {
    fill(buf)
    const b = buf[0] ?? 0
    if (b < limit) return b % n
  }
}

function pick(alphabet: string, n: number): string {
  let out = ''
  for (let i = 0; i < n; i++) out += alphabet.charAt(index(alphabet.length))
  return out
}

// Draws until every pattern matches. Each class is likely, so few rounds run.
function drawWith(draw: () => string, needs: RegExp[]): string {
  for (;;) {
    const v = draw()
    if (needs.every((r) => r.test(v))) return v
  }
}

function toB64url(b64: string): string {
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function randomBytesAsBinary(n: number): string {
  const bytes = fill(new Uint8Array(n))
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return s
}

function alnum(n: number): string {
  if (n < 3) throw new Error('alnum needs a length of at least 3')
  return drawWith(() => pick(ALNUM, n), [/[a-z]/, /[A-Z]/, /\d/])
}

function hex(n: number): string {
  if (n < 2) throw new Error('hex needs a length of at least 2')
  return drawWith(() => pick(HEX, n), [/[a-f]/, /\d/])
}

// Hex in mixed case: a lowercase draw with two or more letters, its first letter raised.
// So it holds exactly one capital, at least one lowercase letter and a digit.
function mixedHex(n: number): string {
  if (n < 3) throw new Error('mixedHex needs a length of at least 3')
  return drawWith(() => hex(n), [/[a-f].*[a-f]/]).replace(/[a-f]/, (c) => c.toUpperCase())
}

function uuid(): string {
  const h = pick(HEX, 32)
  const variant = '89ab'.charAt(index(4))
  return h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-' + variant + h.slice(17, 20) + '-' + h.slice(20, 32)
}

// A % before two hex digits is how an encoder writes a sign, so the engine parts a value there and may not keep it
// (teachable.ts). One password in 500 had one, and a test that counts on a value being kept failed as often.
const NO_CODE = /^(?!.*%[\dA-Fa-f]{2})/
function password(): string {
  return drawWith(() => {
    const middle = pick(ALNUM, 8)
    const at = index(9)
    const inner = middle.slice(0, at) + SPECIALS.charAt(index(SPECIALS.length)) + middle.slice(at)
    return pick(LOWER + UPPER, 1) + inner + pick(LOWER + UPPER, 1)
  }, [/[a-z]/, /[A-Z]/, /\d/, NO_CODE])
}

// The characters from one code point to another, both included, skipping the ones in skip.
function codeRange(from: number, to: number, skip: number[] = []): string {
  let out = ''
  for (let cp = from; cp <= to; cp++) if (!skip.includes(cp)) out += String.fromCodePoint(cp)
  return out
}

// Letters of four scripts, by Unicode range. Hebrew and Arabic have no letter case. Cyrillic
// and Greek hold both cases, and Greek skips U+03A2, a code point with no character.
const SCRIPT_LETTERS = {
  hebrew: codeRange(0x05d0, 0x05ea),
  arabic: codeRange(0x0627, 0x063a),
  cyrillic: codeRange(0x0410, 0x044f),
  greek: codeRange(0x0391, 0x03c9, [0x03a2]),
}

// n letters of a script. A Cyrillic or Greek draw of 2 or more holds a capital and a lowercase letter.
function letters(script: keyof typeof SCRIPT_LETTERS, n: number): string {
  const alphabet = SCRIPT_LETTERS[script]
  const cased = script === 'cyrillic' || script === 'greek'
  return cased && n >= 2 ? drawWith(() => pick(alphabet, n), [/\p{Lu}/u, /\p{Ll}/u]) : pick(alphabet, n)
}

// A password of 13 characters in a fixed order: four letters, two digits, three letters, a sign,
// two digits and a letter. The digits are ASCII and the sign is one of SPECIALS. The letters come
// from the script asked for. mixed takes its first two letters from Hebrew and the rest in turn
// from Hebrew, ASCII lowercase and ASCII capitals, so the third letter is Hebrew and two Hebrew
// prefix letters at its start are never followed by an ASCII letter.
const SCRIPT_PASSWORD_ORDER = 'LLLLDDLLLSDDL'
const MIXED_TURN = ['hebrew', LOWER, UPPER] as const

function scriptPassword(script: keyof typeof SCRIPT_LETTERS | 'mixed'): string {
  let out = ''
  let li = 0
  for (const k of SCRIPT_PASSWORD_ORDER) {
    if (k === 'D') out += pick(DIGITS, 1)
    else if (k === 'S') out += pick(SPECIALS, 1)
    else {
      const from = script !== 'mixed' ? script : li < 2 ? 'hebrew' : MIXED_TURN[(li - 2) % MIXED_TURN.length]!
      out += from === 'hebrew' || from === 'cyrillic' || from === 'arabic' || from === 'greek' ? letters(from, 1) : pick(from, 1)
      li++
    }
  }
  return out
}

// A made-up password as typed on the Hebrew keyboard layout, where two letter keys give / and ':
// a Hebrew scriptPassword with two of its letters replaced by those two, never the first or the
// last character, and each followed by a letter. The letters that are followed by a letter sit at
// 1, 2, 6 and 7 of SCRIPT_PASSWORD_ORDER, and two places that touch would leave one of the two
// signs without a letter after it, so the pair is one of four.
const LAYOUT_PAIRS: ReadonlyArray<readonly [number, number]> = [[1, 6], [1, 7], [2, 6], [2, 7]]

function layoutPassword(): string {
  const chars = [...scriptPassword('hebrew')]
  const [a, b] = LAYOUT_PAIRS[index(LAYOUT_PAIRS.length)]!
  const slashFirst = index(2) === 0
  chars[a] = slashFirst ? '/' : "'"
  chars[b] = slashFirst ? "'" : '/'
  return chars.join('')
}

export const fake = {
  alnum,
  hex,
  // A length with n % 4 == 1 is not decodable base64.
  b64: (n: number): string => pick(B64, n),
  b64url: (n: number): string => pick(B64URL, n),
  password,
  uuid,
  // Base32 of RFC 4648: capitals and the digits 2 to 7.
  base32: (n: number): string => pick(BASE32, n),
  digits: (n: number): string => pick(DIGITS, n),
  // Capitals and digits, with at least one of each. n is at least 3.
  upperAlnum: (n: number): string => alnum(n).toUpperCase(),
  mixedHex,
  letters,
  scriptPassword,
  layoutPassword,
  token: (prefix: string, body: number): string => prefix + alnum(body),
  jwt(): { token: string; head: string; signature: string } {
    const header = toB64url(btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' })))
    const exp = Math.floor(Date.now() / 1000) + 3600
    const payload = toB64url(btoa(JSON.stringify({ sub: alnum(12), exp })))
    const head = header + '.' + payload
    const signature = toB64url(btoa(randomBytesAsBinary(32)))
    return { token: head + '.' + signature, head, signature }
  },
  tunnelToken(): string {
    return btoa(JSON.stringify({ a: hex(32), t: uuid(), s: btoa(randomBytesAsBinary(32)) }))
  },
  pem(label: string): { block: string; body: string } {
    const body = [pick(B64, 64), pick(B64, 64), pick(B64, 64)].join('\n')
    const block = '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----'
    return { block, body }
  },
}

// The value as: NAME=value, NAME="value", name: value (YAML), "name": "value" (JSON),
// $env:NAME = "value", export NAME=value, name = 'value' (INI)
export function inSyntaxes(name: string, value: string): string[] {
  const lower = name.toLowerCase()
  return [
    name + '=' + value,
    name + '="' + value + '"',
    lower + ': ' + value,
    '"' + lower + '": "' + value + '"',
    '$env:' + name + ' = "' + value + '"',
    'export ' + name + '=' + value,
    lower + " = '" + value + "'",
  ]
}
