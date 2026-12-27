// Where a token may start and where it may end: the one home of both edges. The token catalog
// (rules-prefix.ts), the structural rules, the slot rules and the word-like known values (known.ts)
// ask here, and scan.ts asks where a finding ends beside a hyphen that is no part of it.
//
// An edge is told from the token's own alphabet (letters, digits, _ and -), never with \b, to which
// a Hebrew letter is no letter. So a letter of another script right beside a token is its edge.
//
// A hyphen is in that alphabet. Between the token and an English letter or a digit it is no edge:
// my-<token> is a file name, a slug or an ID. It is one in two cases:
// - It stands alone: a blank, a line or the text starts or ends on its other side. A list item, a
//   removed line of a diff, a dash: -<token>, the token is -<token>, <token>- and.
// - Nothing but signs and blanks stands between the token and a letter outside English. In Hebrew a
//   hyphen is how the one-letter words for to, in, the, from and and are written before a foreign
//   word (ל-<token>), and how a word is put behind one (<token>-שלי). An underscore counts here too.
//
// An underscore is in it as well: my_<token> and <token>_prod are parts of a longer name. It is an edge where Markdown
// writes italics or bold with it: up to three, and no character of the alphabet on their other side (_<token>_).
//
// An escape ends in a letter or a digit that is no character of the text, so each kind is named here. A
// sign written as one (escapes.ts) is an edge of a token as the sign itself is, and none of a lead.

import { ESCAPE_LENGTH, SIGN_ESCAPE, signAt } from './escapes'
import type { Candidate } from './types'

// One character of a script other than English, as the scan copy holds it, for a regex without the
// flag u: a letter, a mark on one (a Hebrew vowel point), a digit or a sign of that script. Up to
// U+1FFF these are Latin with accents, Greek, Cyrillic, Hebrew, Arabic and more, from U+2C00 on the
// scripts of East Asia. Between the two lie dashes, curly quotes, arrows, signs and emoji, which
// are left out, as are the rare scripts over U+FFFF. Beside a token a Hebrew letter also counts when it
// is written as a JSON escape, the way Python and .NET print it.
const LETTER = String.raw`[\u00C0-\u00D6\u00D8-\u00F6\u00F8-\u1FFF\u2C00-\uD7FF\uF900-\uFFDC]`
const HEBREW_ESCAPE = String.raw`\\u05[0-9A-Fa-f]{2}`
const OTHER = `(?:${LETTER}|${HEBREW_ESCAPE})`
// The code a terminal reads for a color and the like (an ANSI CSI sequence).
const COLOR = String.raw`\x1b\[[0-9;]*[A-Za-z]`
// What is on the other side of a hyphen that stands alone: a blank, the start or the end of a line or of
// the text, a line break or a tab written in a string, a color code.
const GAP_BEFORE = String.raw`(?:(?<!\S)|\\[nrt]|${COLOR})`
const GAP_BEHIND = String.raw`(?:(?!\S)|\\[nrt]|\x1b\[)`
// The start of a line or of the text alone, but not of a line that a \, a backtick or a ^ at the end of the
// one before joins to it.
const LINE_START = String.raw`(?:(?<![^\r\n])(?<![\\\x60^]\r?\n)|(?<!(?:\\\\|[\x60^])(?:\\r)?)\\[nr]|${COLOR})`
// A sign or a blank on the same line. At most four stand between that character and a token: the
// quote, colon, blank and hyphen of ל"ייצור": -<token>.
const SIGN = String.raw`[^A-Za-z0-9\r\n]`
const SIGN_BUT_BLANK = String.raw`[^A-Za-z0-9\s]`

// The underscores of italics and bold, also at the start of a line that a string writes as an escape.
const ITALIC_BEFORE = String.raw`(?:(?<![A-Za-z0-9_\-])|(?<=\\[nrt]))_{1,3}`
const ITALIC_BEHIND = String.raw`_{1,3}(?![A-Za-z0-9_\-])`
// Before a lead they count where a phrase can begin: behind a blank, a line's end, an opening bracket or quote, a star,
// a | and a >. Behind the end of something else an underscore glues two things together, and the value of a lead takes in
// what is glued behind it, a second header or an address with an ID.
const ITALIC_LEAD = String.raw`(?:(?<!\S)|(?<=\\[nrt])|(?<=[(\[{*|>])|(?<=(?:(?<!\S)|[:,=(\[{])\\?["'\x60]))_{1,3}`

// Before a token or a lead: no character of a token's alphabet, or one of the cases.
//
// The lookbehind before the cases is there for speed alone. Each case ends in a color code, or at most
// five letters and digits behind a \, a %, a - or a _, so inside an English word the search ends at once.
const startBehind = (cases: readonly string[]): string => String.raw`(?:(?<![A-Za-z0-9_\-])|(?<=[\\%\-_][A-Za-z0-9]{0,5}|${COLOR})(?<=${cases.join('|')}))`
// A line break or a tab written in a string, a percent escape, a color code.
const ESCAPES = [String.raw`\\[nrt]`, '%[0-9A-Fa-f]{2}', COLOR]
// Before a token also a Hebrew letter or a sign written as a JSON escape, a hyphen that stands alone, italics, and
// a hyphen or an underscore with a letter outside English before it, maybe with signs between.
export const TOKEN_START = startBehind([...ESCAPES, HEBREW_ESCAPE, SIGN_ESCAPE, GAP_BEFORE + '-', ITALIC_BEFORE, OTHER + SIGN + '{0,3}[-_]'])
// Before a lead of a slot rule, which is a word. After a blank a hyphen and a word are a flag: -net user -m 512.
// So the hyphen before a lead stands alone at the start of a line only (a removed line of a diff), and no
// blank stands between it and the word outside English that it joins: ל-curl. An underscore makes the word a
// part of a longer name, but where italics begin with it. And a letter or a sign written as a JSON escape is no
// edge: the slot rules know nothing of such escapes, so what one opens they would not close.
export const LEAD_START = startBehind([...ESCAPES, LINE_START + '-', ITALIC_LEAD, LETTER + SIGN_BUT_BLANK + '{0,3}-'])
// Behind a token: no character of its alphabet, or a hyphen that stands alone, or italics, or a hyphen or an
// underscore, and behind it a letter outside English.
export const TOKEN_END = String.raw`(?:(?![A-Za-z0-9_\-])|(?=-${GAP_BEHIND})|(?=${ITALIC_BEHIND})|(?=[-_]${SIGN}{0,3}${OTHER}))`

// Whether a zero-width pattern holds at the place i.
const holdsAt = (source: string): ((text: string, i: number) => boolean) => {
  const re = new RegExp(source, 'y')
  return (text, i) => {
    re.lastIndex = i
    return re.test(text)
  }
}
// The two edges for the rules that walk a text by hand.
export const isTokenStart = holdsAt(TOKEN_START)
export const isTokenEnd = holdsAt(TOKEN_END)
// The edges that every reader knows: no character of a token's alphabet beside the place, or one of ESCAPES before it.
const isPlainStart = holdsAt(startBehind(ESCAPES))
const isPlainEnd = holdsAt(String.raw`(?![A-Za-z0-9_\-])`)
// Whether a token may start at i, or end there, only because a sign of the text is the edge: a hyphen, an
// underscore, an escape of a sign or of a letter.
export const isStartBySign = (text: string, i: number): boolean => !isPlainStart(text, i) && isTokenStart(text, i)
export const isEndBySign = (text: string, i: number): boolean => !isPlainEnd(text, i) && isTokenEnd(text, i)
// Whether only signs and blanks stand between the place i and a letter outside English before it.
export const isAfterOther = holdsAt(`(?<=${OTHER}${SIGN}{0,4})`)
// Whether a hyphen that stands alone is right before i, or a plus sign in such a place (an added line).
export const isAfterAlone = holdsAt(`(?<=${GAP_BEFORE}[-+])`)
// Whether a hyphen that ends at i has nothing on its other side.
const isGapBehind = holdsAt(`(?=${GAP_BEHIND})`)
// Whether hyphens that end at i stand alone, and join no word outside English to what stands before them.
export const endsInGap = (text: string, i: number): boolean => text[i - 1] === '-' && !isJoinedWord(text, i) && isGapBehind(text, i)
const isAfterSignEscape = holdsAt(`(?<=${SIGN_ESCAPE})`)
// How many underscores of italics or bold end right before i.
const italicsBefore = (text: string, i: number): number => new RegExp(ITALIC_BEFORE + '$').exec(text.slice(Math.max(0, i - 6), i))?.[0].length ?? 0

// A word outside English glued to the hyphen before it: nothing stands between the two.
const isGluedWord = holdsAt(`(?=${OTHER})`)
// A word that a hyphen joins to the value before the hyphen: right behind it or after a blank or
// two, maybe in quotes or brackets. A word after a comma, a full stop or a closing bracket is not
// joined.
const isJoinedWord = holdsAt(String.raw`(?=[ \t]{0,2}["'\x60(\[]?${OTHER})`)

// Where the value at [start, end) really ends. A rule whose alphabet holds a hyphen also takes the
// one that joins a word outside English to the value: <token>-שלי gives <token>-. That hyphen is cut
// off, and it alone. Nothing tells whose any other hyphen at the end is, so it stays in the value:
// a password or a token may end in one, and without it the session keeps a value that is one
// character short, while a dash of the text inside a mask costs nothing.
//
// never: a value of a kind that never ends in a hyphen (a tunnel token, whose base64 holds JSON). There
// every hyphen that joins a word, or that stands alone behind the value, is cut off, and the underscores of italics.
export function ownEnd(text: string, start: number, end: number, never = false): number {
  if (never && text[end - 1] === '_') {
    let e = end
    while (e > start && text[e - 1] === '_') e--
    return e > start && end - e <= 3 && isTokenEnd(text, e) ? e : end
  }
  if (text[end - 1] !== '-') return end
  if (!never) return end - 1 > start && isGluedWord(text, end) ? end - 1 : end
  if (!isJoinedWord(text, end) && !isGapBehind(text, end)) return end
  let e = end - 1
  while (e > start && text[e - 1] === '-') e--
  return e > start ? e : end
}

// A finding without the signs beside it that are no part of it: the hyphens that join it to a word
// outside English, a hyphen or a plus sign that stands alone, and beside a token a sign written as an
// escape. Its span ends where ownEnd says, unless isWhole says that its end is certain. Its cover takes the
// signs in on both sides, so a keyword rule that reads the same value with one does not make the finding
// grow. An = behind it is left out of the cover: it may be padding.
//
// Between underscores of italics a token whose alphabet holds one would take those behind it in. As many as stand
// before it are cut off, and the cover holds both.
//
// Beside a value the session knows such an escape is no sign of the text for certain. The reader of a plain text
// leaves a quote or a > at either end of a password out, so it may be the password's own, and the rule that reads
// on through it is right. To a slot rule (tier likely) an escape is no sign and no word. A hyphen before one stays
// in its value.
export function unjoined(text: string, c: Candidate, isWhole: boolean): Candidate {
  const isExact = c.tier === 'certain', isToken = isExact && c.known === undefined
  const [from, to] = c.cover ?? [c.start, c.end]
  let s = from, e = to, end = isWhole || (!isExact && text[c.end] === '\\') ? c.end : ownEnd(text, c.start, c.end)
  const sign = text[s - 1], italics = isExact && sign === '_' ? italicsBefore(text, s) : 0
  if (italics > 0) {
    s -= italics
    for (let k = 0; k < italics && end > c.start && !isWhole && text[end - 1] === '_'; k++) end--
    for (let k = e - end; k < italics && text[e] === '_'; k++) e++
  }
  if (sign === '-' && isAfterOther(text, s)) while (text[s - 1] === '-') s--
  else if ((sign === '-' || sign === '+') && isAfterAlone(text, s)) s--
  else if (isToken && text[s - ESCAPE_LENGTH] === '\\' && isAfterSignEscape(text, s)) s -= ESCAPE_LENGTH
  while (text[e] === '-') e++
  if (e > to && !isJoinedWord(text, e) && !isGapBehind(text, e)) e = to
  if (isToken && signAt(text, e) !== '' && signAt(text, e) !== '=') e += ESCAPE_LENGTH
  return s === from && e === to && end === c.end ? c : { ...c, end, cover: [s, e] }
}
