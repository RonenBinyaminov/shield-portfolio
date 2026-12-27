// Lines of a small grammar of Hebrew and English sentences, the final reviewer's differential fuzz
// of version 8 made permanent: one line is a piece before the lead, a lead (a password, a token or
// a key named by a name, a sentence or the space form), a qualifier, a value and a tail, joined.
// The qualifiers hold the Hebrew words with a number glued on that a walk after a Hebrew lead
// meets, and the tails hold the words and signs of another script that a wide run meets.
//
// rand drives every structure choice, so a draw's structure reruns from its seed, as in
// combos.ts. The values come from samples.ts and stay random. secrets lists the value when its
// piece is a secret (a quoted value without its quotes), ids lists it when it is the 32 hex.

import { SCHEME_START } from '../rules-keyword'
import { fake } from '../samples'

type Rand = () => number
// secret: the piece is a value and a secret. id: the piece is a value and an ID. quoted: the
// piece holds the value inside one pair of quotes.
type Piece = { text: string; secret?: boolean; id?: boolean; quoted?: boolean }

const he = (n: number): string => fake.letters('hebrew', n)
const d = (n: number): string => fake.digits(n)
// A password that starts with the name of a hash, a cipher or an encoding is drawn again: the
// space form refuses it on purpose (SCHEME_START).
const pw = (): string => {
  for (;;) {
    const v = fake.password()
    if (!SCHEME_START.test(v)) return v
  }
}

const plain = (text: string): Piece => ({ text })

const BEFORE: ReadonlyArray<(r: Rand) => Piece> = [
  () => plain(''),
  () => plain('שלום דני, '),
  () => plain('hi, '),
  () => plain('שיניתי את '),
]

const LEADS: ReadonlyArray<(r: Rand) => Piece> = [
  () => plain('password: '),
  () => plain('password='),
  () => plain('pwd: '),
  () => plain('db_password='),
  () => plain('the password is '),
  () => plain('password '),
  () => plain('passwrod '),
  () => plain('הסיסמה היא '),
  () => plain('סיסמה: '),
  () => plain('הסיסמה: '),
  () => plain('הסיסמה '),
  () => plain('סיסמה '),
  () => plain('הסיסמה החדשה היא '),
  () => plain('סיסמת '),
  () => plain('ה-password '),
  () => plain('password שלי הוא '),
  () => plain('token: '),
  () => plain('הטוקן הוא '),
  () => plain('הטוקן '),
  () => plain('api_key='),
  () => plain('secret: '),
  () => plain('המפתח הוא '),
]

const QUAL: ReadonlyArray<(r: Rand) => Piece> = [
  () => plain(''),
  () => plain(''),
  () => plain(''),
  () => plain(`ל${he(3)}${d(1)} `),
  () => plain(`ב${he(4)}${d(1)} `),
  () => plain(`ל${he(3)} ${d(1)} `),
  () => plain(`ב20${d(2)} `),
  () => plain('ל-VPN '),
  () => plain(`של ${he(3)} `),
  () => plain(`של ${he(3)}${d(1)} `),
  () => plain(`ל${he(3)}${d(1)} של ${he(3)} `),
  () => plain(`ל${he(3)}${d(1)} היא `),
  () => plain(`${he(4)}${d(1)} `),
  () => plain('החדשה '),
  () => plain('for the lab is '),
  () => plain(`ל${he(3)}${d(1)}: `),
  () => plain(`ל${he(3)}${d(1)} - `),
]

const secret = (text: string): Piece => ({ text, secret: true })

const VALUES: ReadonlyArray<(r: Rand) => Piece> = [
  () => secret(pw()),
  () => secret(pw()),
  () => secret(d(8)),
  () => secret(d(4)),
  () => secret(d(3) + '-' + d(3)),
  () => secret(fake.alnum(12)),
  () => secret(fake.alnum(40)),
  () => secret('k' + fake.alnum(6).toLowerCase() + d(2)),
  () => ({ text: '"' + pw() + '"', secret: true, quoted: true }),
  () => ({ text: fake.hex(32), id: true }),
  () => plain(he(5)),
  () => secret('Blue-Sky' + d(2)),
  () => secret(d(4) + '!' + d(3)),
]

// The signs and letters of the tails: an emoji, an arrow, a shekel sign, Cyrillic letters.
const TAILS: ReadonlyArray<(r: Rand) => Piece> = [
  () => plain(''),
  () => plain(''),
  () => plain(he(4)),
  () => plain(',' + he(4)),
  () => plain(', ' + he(4)),
  (r) => plain('.' + he(2 + Math.floor(r() * 3))),
  () => plain('.' + he(5)),
  () => plain('. ' + he(4)),
  () => plain(' ' + he(4)),
  () => plain(';' + he(4)),
  () => plain('!' + he(4)),
  () => plain('-' + he(4)),
  () => plain(')' + he(4)),
  () => plain('"' + he(4)),
  () => plain("'" + he(4)),
  () => plain('/' + he(4)),
  () => plain(he(3) + d(1)),
  () => plain('\u{1F44D}'),
  () => plain(he(4) + '?'),
  () => plain(he(4) + '!'),
  () => plain(he(4) + ', ' + he(3)),
  () => plain(fake.letters('cyrillic', 4)),
  () => plain('\n' + he(4)),
  () => plain(' ו' + he(4)),
  () => plain('\u2192x'),
  () => plain('\u20AA'),
]

function pick<T>(rand: Rand, list: readonly T[]): T {
  return list[Math.floor(rand() * list.length)]!
}

// One line: a piece of each group in order, joined.
export function sentenceText(rand: Rand): { text: string; secrets: string[]; ids: string[] } {
  const groups = [BEFORE, LEADS, QUAL, VALUES, TAILS]
  let text = ''
  const secrets: string[] = [], ids: string[] = []
  for (const g of groups) {
    const p = pick(rand, g)(rand)
    const value = p.quoted === true ? p.text.slice(1, -1) : p.text
    if (p.secret === true) secrets.push(value)
    if (p.id === true) ids.push(value)
    text += p.text
  }
  return { text, secrets, ids }
}
