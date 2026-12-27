// Whether a value carries something that is known more surely than by the word in front of it. Asked
// before a value of a kind the owner switched off may pass, and before a press of Not a secret is
// counted for a kind (hooks/ignore.ts). Every doubt is a yes: the value stays masked, and the press
// uncounted.
//
// Two things are surer. A token of the catalog, or what begins as one. And the secret of a value that
// a surer rule found, however each of the two is written. The matcher of known values (known.ts)
// cannot tell that by itself: it finds a value it holds in plain behind every encoding, and here the
// plain one is the value in doubt, or neither of the two is plain. So both are decoded, by every
// encoding that matcher reads, one inside another too, and compared by the characters they have in a
// row.
//
// Values are not compared two by two: a long message has tens of thousands of them. The pieces of all
// the values are looked for at once in all that is surer, so the work grows with the characters read
// and not with the pairs. It is counted in steps, and a call takes a bounded number of them, so it
// needs no clock. Nothing here logs, keeps or throws a value.

import { scanCopy } from './normalize'
import { CERTAIN, findIn, holdsKeyMarker, SessionValues } from './pipeline'
import { PREFIX_RULES } from './rules-prefix'

// The steps one call takes at most for the values and the surer ones of their message. When they are
// used up every answer is yes: that is past some thousand values in one message.
export const ROOM = 120_000
// The steps for what the session holds, some thousand tokens. The rest of it is not read: a yes for it
// would hold back every value of a long session.
const HELD_ROOM = 200_000
// A held value longer than this is passed over, so that one alone does not take the steps of the others.
const HELD_LONGEST = 50_000
// One step is a character read. A text costs TEXT more, and each place in it that is decoded PLACE more.
// So a step takes about the same whatever is read, 0.1 to 0.25 microseconds in the mod's runtime, and
// the longest call under 100 ms (the owner's machine, 2026-12-22).
const TEXT = 60
const PLACE = 10
// Two texts hold the same secret when they have this many characters in a row in common, the least
// the known list takes for a value. A shorter text counts when the other holds it whole. What is left
// is a shorter secret with more beside it in both texts: it is not seen.
const RUN = 8
// A text shorter than this says nothing.
const SHORT = 4
// How many encodings are undone, one inside another: base64, percent-encoded, in a JSON string.
const ROUNDS = 3

// Counts steps before they are taken. Throws FULL when there is no room for them.
type Take = (steps: number) => void
const FULL: unique symbol = Symbol('no room')

function roomOf(steps: number): Take {
  let left = steps
  return (n) => {
    left -= n
    if (left < 0) throw FULL
  }
}

// Whether one call has room for these values at all. Without it carriesSurer says yes to each.
export function hasRoomFor(values: readonly string[]): boolean {
  return values.reduce((n, v) => n + TEXT + v.length, 0) <= ROOM
}

// ---------- decoding ----------

const WRITTEN: Readonly<Record<string, string>> = { n: '\n', r: '\r', t: '\t' }
const NAMED: Readonly<Record<string, string>> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" }

const UTF8 = new TextDecoder()

// Each run of %XX as the text it stands for. Bytes that are no UTF-8 come out as U+FFFD.
function unpercent(t: string, take: Take): string {
  return t.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run)
    } catch {
      take(3 * PLACE)
      return UTF8.decode(Uint8Array.from(run.slice(1).split('%'), (h) => parseInt(h, 16)))
    }
  })
}

// The escapes of a string: \u0040, \x40, \n, and any other character for itself. The letter u or x may
// be a capital, as the matcher takes it.
function unescaped(t: string, take: Take): string {
  return t.replace(/\\(?:u([0-9a-f]{4})|x([0-9a-f]{2})|([^]))/gi, (_, u?: string, x?: string, c?: string) => {
    take(PLACE)
    return c === undefined ? String.fromCharCode(parseInt((u ?? x)!, 16)) : WRITTEN[c] ?? c
  })
}

function unentity(t: string, take: Take): string {
  return t.replace(/&(?:#(\d{1,6})|#x([0-9a-f]{1,5})|(amp|lt|gt|quot|apos));/gi, (_, d?: string, h?: string, name?: string) => {
    take(PLACE)
    return name !== undefined ? NAMED[name.toLowerCase()]! : String.fromCodePoint(d !== undefined ? Number(d) : parseInt(h!, 16))
  })
}

// Text in bytes, each byte a character of the string: characters of UTF-8 that are no control
// character, RUN of them or more, or SHORT when they are a whole line or all between two zero bytes.
const CHAR = String.raw`(?:[ -~]|\xc2[\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3})`
const READABLE = new RegExp(`${CHAR}{${RUN},}|(?<![^\\0\\r\\n])${CHAR}{${SHORT},}(?![^\\0\\r\\n])`, 'g')

// The readable texts in the base64 and base64url runs of t, a run over several lines read as one.
// What is glued before the base64 moves it, so a run is read from each of its first four characters.
// All those readings are decoded at once, with AAAA between two of them: three zero bytes.
function unbase64(t: string, take: Take): string[] {
  const std = /[-_\r\n]/.test(t) ? t.replace(/[\r\n]+[ \t]*/g, '').replace(/-/g, '+').replace(/_/g, '/') : t
  const parts: string[] = []
  for (const run of std.match(/[A-Za-z0-9+/]{6,}/g) ?? []) {
    take(PLACE + run.length)
    for (let k = 0; k < 4; k++) {
      const part = run.slice(k, run.length - ((run.length - k) % 4 === 1 ? 1 : 0))
      parts.push(part.padEnd(4 * Math.ceil(part.length / 4), 'A'))
    }
  }
  if (parts.length === 0) return []
  return (atob(parts.join('AAAA')).match(READABLE) ?? []).map((text) => {
    take(PLACE)
    return UTF8.decode(Uint8Array.from(text, (c) => c.charCodeAt(0)))
  })
}

// The encodings but for base64, each with a sign that every text written so holds.
const UNDO: readonly (readonly [string, (t: string, take: Take) => string])[] = [
  ['%', unpercent], ['\\', unescaped], ['&', unentity], ['+', (t) => t.replace(/\+/g, ' ')],
]

// value as the scan reads it, and every text it decodes to, each without the blanks and line breaks
// around it.
function decodings(value: string, take: Take): string[] {
  const forms = new Set<string>()
  let texts = [value]
  for (let round = 0; round <= ROUNDS; round++) {
    const next: string[] = []
    for (const text of texts) {
      if (forms.has(text)) continue
      // a letter outside ASCII is folded by itself, which takes as long again, and may give several
      take(TEXT + text.length * (/[^\x00-\x7f]/.test(text) ? 2 : 1))
      const f = scanCopy(text).text.trim()
      if (f.length < SHORT || forms.has(f)) continue
      take(Math.max(0, f.length - text.length))
      forms.add(f)
      // What stands behind a user name and a colon, as in a Basic header: under RUN characters it must
      // count by itself. That is no encoding, so it is read in this same round.
      const colon = f.indexOf(':', f.length - RUN)
      if (colon >= 0) texts.push(f.slice(colon + 1))
      if (round === ROUNDS) continue
      for (const t of unbase64(f, take)) next.push(t)
      for (const [sign, undo] of UNDO) if (f.includes(sign)) next.push(undo(f, take))
    }
    texts = next
  }
  return [...forms]
}

// The texts of what the session holds, in its order, as far as HELD_ROOM goes.
function textsHeld(held: readonly string[]): string[] {
  const texts: string[] = []
  const take = roomOf(HELD_ROOM)
  try {
    for (const v of held) if (v.length <= HELD_LONGEST) texts.push(...decodings(v, take))
  } catch (e) {
    if (e !== FULL) throw e
  }
  return texts
}

// ---------- a token of the catalog ----------

// What stands in every token of the catalog, in lowercase, and the start of a JWT and of a tunnel token.
const MARKS = [...PREFIX_RULES.flatMap((r) => r.keywords), 'eyj']
const isLetters = (mark: string): boolean => /^[a-z]+$/.test(mark)
const oneOf = (marks: readonly string[]): string => `(?:${marks.map((m) => m.replace(/[^a-z0-9]/g, '\\$&')).join('|')})`
// The catalog lists sk_live_ and rk_live_ as k_live_.
const LETTERS = oneOf(MARKS.filter(isLetters)), WITH_SIGN = `[sr]?${oneOf(MARKS.filter((m) => !isLetters(m)))}`
// A text that begins with a mark, or holds one behind a sign (user:<token>) and 16 characters of a
// token after it: behind a sign a mark may be a plain word (my_secret_123). A mark of letters alone may
// be the start of a word (asia, pat), so it counts at the start and behind a colon only.
const BEGINS = new RegExp(`^(?:${LETTERS}|${WITH_SIGN})|:${LETTERS}|(?<![a-z0-9])${WITH_SIGN}[\\w.~+/=-]{16}`, 'i')
const HOLDS = new RegExp(oneOf(MARKS), 'i')

// Whether one of the texts begins as a token does, or holds one that the certain rules know by itself.
// Those rules start none right behind a hyphen or an underscore, so what follows each of them is read
// too. Each of them needs a mark, so a text with none is not given to them.
function holdsToken(texts: readonly string[], take: Take): boolean {
  if (texts.some((t) => BEGINS.test(t) || holdsKeyMarker(t))) return true
  const lines = texts.filter((t) => HOLDS.test(t))
  if (lines.length === 0) return false
  for (const t of [...lines]) for (const m of t.matchAll(/[-_]+/g)) {
    const rest = t.slice(m.index + m[0].length)
    take(TEXT + rest.length)
    lines.push(rest)
  }
  const all = lines.join('\n')
  take(2 * TEXT + all.length)
  return findIn(all, 'typed', CERTAIN, new SessionValues(1)).findings.length > 0
}

// ---------- the same characters in two texts ----------

// What another text must hold of this one: RUN characters in a row, or all of it when it has fewer.
function piecesOf(text: string): string[] {
  if (text.length < RUN) return [text]
  const pieces: string[] = []
  for (let i = 0; i + RUN <= text.length; i++) pieces.push(text.slice(i, i + RUN))
  return pieces
}

// A search for all the pieces at once, each SHORT to RUN characters: those that stand in a text. One
// look for each character of it, and more only where the first SHORT of a piece stand.
function searchFor(pieces: readonly string[], take: Take): (text: string) => string[] {
  take(pieces.length)
  const wanted = new Set(pieces), starts = new Set(pieces.map((p) => p.slice(0, SHORT)))
  return (text) => {
    const found: string[] = []
    if (wanted.size === 0) return found
    for (let i = 0; i + SHORT <= text.length; i++) {
      if (!starts.has(text.slice(i, i + SHORT))) continue
      take(RUN)
      for (let n = SHORT; n <= RUN && i + n <= text.length; n++) {
        const piece = text.slice(i, i + n)
        if (wanted.has(piece)) found.push(piece)
      }
    }
    return found
  }
}

// ---------- the question ----------

// For each of values, whether it holds a token, or the secret of a surer value or of a value here that
// holds a token. surer: all of them are read, or every answer is yes. held: what the session knows more
// surely, the newest first, read as far as there is room for it.
export function carriesSurer(values: readonly string[], surer: readonly string[], held: readonly string[] = []): boolean[] {
  if (values.length === 0) return []
  const take = roomOf(ROOM)
  try {
    const own = values.map((v) => decodings(v, take))
    const isToken = own.map((texts) => holdsToken(texts, take))
    const known = [...surer.flatMap((v) => decodings(v, take)), ...own.filter((_, i) => isToken[i]).flat(), ...textsHeld(held)]
    const pieces = own.map((texts, i) => (isToken[i] ? [] : texts.flatMap(piecesOf)))
    // a piece of a value in a surer text, or the whole of a short surer text in a value
    const inKnown = new Set(known.flatMap(searchFor(pieces.flat(), take)))
    const shortIn = searchFor(known.filter((t) => t.length < RUN), take)
    return own.map((texts, i) => isToken[i]! || pieces[i]!.some((p) => inKnown.has(p)) || texts.some((t) => shortIn(t).length > 0))
  } catch (e) {
    if (e !== FULL) throw e
    return values.map(() => true)
  }
}
