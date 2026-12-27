// Keyword rules, the sentence half: where a password, a token or a key named in a sentence
// gives its value. "the password for the lab is X", "the token is X", "הסיסמה הנוכחית היא X",
// "שיניתי את הסיסמה ל-X", "ה-API key הוא X". Ported from the nl-password and nl-secret rules
// of spike/measure/rules.js, then widened after review. Version 5 adds two forms: the space
// form, a password word and white space alone before the value ("password X", rule
// bare-password), and a misspelled word for password read as the word itself ("the passowrd is
// X", "passworn X", rule typo-password).
//
// This module finds only where a value starts. rules-keyword.ts reads the value and judges
// it, through the Judge callback, and says where the search goes on. Every lead is matched
// within one line, and the walk after a Hebrew lead reads at most a few words, so a crafted
// megabyte stays linear.

import { NO_STEPS, type Steps } from './limits'
import { CLOSE_MARK_SRC, isNearPassword, isPublicKeyWord, PREFIX } from './names'

export { PREFIX }

// bare-password: a value right after a password word and white space alone (the space form).
// typo-password: a value given to a misspelled word for password, in any English form.
export type SayRule = 'say-password' | 'say-secret' | 'bare-password' | 'typo-password'

// A place where a sentence gives a value. operator: a : or = stands before it. hebrew: the
// sentence is Hebrew (a token without an operator then needs 16 characters). bare: the space
// form, whose value has tests of its own. mark: the mark of the search loop the lead belongs to.
// always: read wide also inside a run the loop read wide before (the walk's word put aside).
export type Lead = { rule: SayRule; at: number; operator: boolean; hebrew: boolean; bare?: boolean; mark?: Mark; always?: boolean }

// The end of the furthest wide read of one search loop that differed from version 7's read
// (rules-keyword.ts), so a later read of that loop inside the run reads as version 7 does. It
// keeps each loop linear: a long run is read wide once.
export type Mark = { far: number }

// A word of the text: its start and its end.
export type Span = readonly [start: number, end: number]

// found: the value passed and was recorded. next: where the search goes on after the value, the
// place version 7's search goes on from. quoted: the value had quotes, so a rejected one may be
// searched again from inside. start: where the found value starts, or -1.
export type Verdict = { found: boolean; next: number; quoted: boolean; start: number }
export type Judge = (lead: Lead) => Verdict

// steps, from a scan with limits, counts one step per lead a search finds. near: the misspelled
// words for password in the text (nearPasswordWords), in order. The space form and the
// misspelled words are searched last, so a value an older rule finds is judged there first.
export function sentenceFindings(text: string, judge: Judge, steps: Steps = NO_STEPS, near: readonly Span[] = []): void {
  if (!ANY_LEAD_WORD.test(text) && near.length === 0) return
  const passwordWords = PASSWORD_WORDS_EN.test(text)
  if (passwordWords) {
    englishFindings(text, SAY_PASSWORD_EN, 'say-password', judge, steps)
    englishFindings(text, WITH_PASSWORD_EN, 'say-password', judge, steps)
  }
  if (SECRET_WORDS_EN.test(text)) englishFindings(text, SAY_SECRET_EN, 'say-secret', judge, steps)
  if (HEBREW_LETTER.test(text)) hebrewFindings(text, judge, steps)
  if (passwordWords) bareFindings(text, judge, steps)
  if (near.length > 0) typoFindings(text, near, judge, steps)
}

// ---------- shared ----------

// Every lead of this module holds one of these words or a Hebrew letter.
const ANY_LEAD_WORD = /pass|pw|pin|secret|token|key|[א-ת]/i
const HEBREW_LETTER = /[א-ת]/
const isHebrew = (c: string | undefined): boolean => c !== undefined && c >= 'א' && c <= 'ת'
const isBlank = (c: string | undefined): boolean => c === ' ' || c === '\t'

function skipBlank(text: string, p: number): number {
  while (isBlank(text[p])) p++
  return p
}

// Markup that closes a label: **Password:** X, **הסיסמה**: X, <b>Password:</b> X.
const CLOSE_MARK = new RegExp(CLOSE_MARK_SRC, 'y')

function skipCloseMark(text: string, p: number): number {
  const c = text[p]
  if (c !== '*' && c !== '_' && c !== '`' && c !== '<') return p
  CLOSE_MARK.lastIndex = p
  const m = CLOSE_MARK.exec(text)
  return m === null ? p : p + m[0].length
}

// After an operator: white space, then closing markup only when white space follows it, so a
// backtick that opens a code span around the value stays.
function afterOperator(text: string, p: number): number {
  p = skipBlank(text, p)
  const q = skipCloseMark(text, p)
  return q > p && isBlank(text[q]) ? skipBlank(text, q) : p
}

// Words that change a password: "changed the password to X", "שיניתי את הסיסמה ל-X". Without
// one, "the password to X" and "הסיסמה ל-X" name where the password goes, not what it is.
const CHANGE_WORDS = new Set(
  'changed change set reset updated rotated שיניתי שינינו שונתה החלפתי הוחלפה עודכנה תשנה תחליף'.split(' '),
)
const WORD = /[A-Za-zא-ת]+/g

// The shortest and the longest change word: a word of another length is not looked up.
const CHANGE_MIN = Math.min(...[...CHANGE_WORDS].map((w) => w.length))
const CHANGE_MAX = Math.max(...[...CHANGE_WORDS].map((w) => w.length))
// A letter of WORD, by its code.
const isWordCode = (c: number): boolean => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x5d0 && c <= 0x5ea)

// A change word among the five words before `at` on its line, or among the words of `between`.
// The words before are read back in place, at most 160 characters, and a word cut at that bound
// is read as cut.
function changeNear(text: string, at: number, between: string): boolean {
  const lo = Math.max(0, at - 160)
  let i = at
  for (let words = 0; words < 5; words++) {
    for (; i > lo && !isWordCode(text.charCodeAt(i - 1)); i--) {
      const c = text.charCodeAt(i - 1)
      if (c === 0x0a || c === 0x0d) return betweenChange(between)
    }
    if (i <= lo) break
    let s = i - 1
    while (s > lo && isWordCode(text.charCodeAt(s - 1))) s--
    if (i - s >= CHANGE_MIN && i - s <= CHANGE_MAX && CHANGE_WORDS.has(text.slice(s, i).toLowerCase())) return true
    i = s
  }
  return betweenChange(between)
}

const betweenChange = (between: string): boolean => between !== '' && (between.match(WORD) ?? []).some((w) => CHANGE_WORDS.has(w.toLowerCase()))

// ---------- English ----------

// Up to two qualifiers between the word and the verb: "for the lab", "to the VPN", "on the server".
const QUALIFIER = String.raw`(?:[ \t]+(?:for|to|on|of|at|in)(?:[ \t]+the)?[ \t]+[^\s]{1,30})`
const ADVERB = String.raw`(?:[ \t]+(?:now|still|just|currently|actually))?`
// After the lead: an operator (: or =), captured, or white space with an optional dash.
const SEPARATOR = String.raw`(?:[ \t]*([:=])[ \t]*|[ \t]+(?:-[ \t]+)?)`
const VERB = String.raw`(?:was[ \t]+changed[ \t]+to|has[ \t]+been[ \t]+set[ \t]+to|is[ \t]+set[ \t]+to|is|was|will[ \t]+be|should[ \t]+be)`

// "the password is X", "the password for the lab is now X", "changed the password to X". A
// bare "to" (group 1) needs a change word near. The short words (pass, pw, pwd, pin) take only
// is and was: "pass to node22" and "pin to v1.2" are prose. Group 2 is the operator.
const SAY_PASSWORD_EN = new RegExp(
  String.raw`(?<![A-Za-z0-9_\-])(?:(?:password|passphrase|passcode|passwd)${QUALIFIER}{0,2}[ \t]+(?:${VERB}|(to))|(?:pwd|pass|pw|pin)[ \t]+(?:is|was))` +
    ADVERB +
    SEPARATOR,
  'gi',
)
// "log in with password X", "using the password X". No group 1, group 2 is the operator.
const WITH_PASSWORD_EN = new RegExp(String.raw`(?<![A-Za-z0-9_\-])(?:with|using)[ \t]+(?:the[ \t]+)?(?:password|passphrase|passcode)()` + SEPARATOR, 'gi')
const PASSWORD_WORDS_EN = /pass|pw|pin/i

// "the token is X", "the client secret is X", "the API key is X". Group 1 is the word, so a
// bare "key" after a public word ("the public key is X") gives nothing. Group 2 is the operator.
// No lookbehind in front, so the search skips fast: the character before is tested in code.
const SAY_SECRET_EN = new RegExp(
  String.raw`(secret|token|api[ \t]?key|key)${QUALIFIER}{0,2}[ \t]+(?:is|was|will[ \t]+be|should[ \t]+be)` + ADVERB + SEPARATOR,
  'gi',
)
const SECRET_WORDS_EN = /secret|token|key/i
const WORD_CHAR = /[A-Za-z0-9_\-]/

const WORD_BEFORE = /([A-Za-z0-9]{1,30})[ \t]+$/

export function wordBefore(text: string, at: number): string {
  const m = WORD_BEFORE.exec(text.slice(Math.max(0, at - 40), at))
  return m === null ? '' : m[1]!.toLowerCase()
}

function englishFindings(text: string, re: RegExp, rule: SayRule, judge: Judge, steps: Steps): void {
  const mark: Mark = { far: -1 }
  re.lastIndex = 0
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    steps.step()
    const end = re.lastIndex
    if (re === SAY_SECRET_EN && m.index > 0 && WORD_CHAR.test(text[m.index - 1]!)) {
      re.lastIndex = m.index + 1 // inside a word: search again from the next character
      continue
    }
    if (rule === 'say-secret' && m[1]!.toLowerCase() === 'key' && isPublicKeyWord(wordBefore(text, m.index))) continue
    if (rule === 'say-password' && m[1] !== undefined && m[1] !== '' && !changeNear(text, m.index, m[0])) continue
    const v = judge({ rule, at: end, operator: m[2] !== undefined && m[2] !== '', hebrew: false, mark })
    if (v.found || !v.quoted) re.lastIndex = Math.max(end, v.next)
  }
  re.lastIndex = 0
}

// ---------- the space form ----------

// A password word, then white space alone: "password X", "the new pwd X works now". Not pass
// and not pin, which are ordinary words. The word ends at a blank, so passwords is not one. No
// lookbehind in front, so the search skips fast: the character before is tested in code.
const BARE = /(?:password|passwd|passphrase|passcode|pwd|pw)[ \t]+/gi

function bareFindings(text: string, judge: Judge, steps: Steps): void {
  const mark: Mark = { far: -1 }
  BARE.lastIndex = 0
  for (let m = BARE.exec(text); m !== null; m = BARE.exec(text)) {
    steps.step()
    const end = BARE.lastIndex
    if (!bareLead(text, m.index, end)) continue
    const v = judge({ rule: 'bare-password', at: end, operator: false, hebrew: false, bare: true, mark })
    if (v.found || !v.quoted) BARE.lastIndex = Math.max(end, v.next)
  }
  BARE.lastIndex = 0
}

// A word from start, then blanks up to at, starts the space form: no letter (ASCII or Hebrew),
// digit, _ or - right before the word, and no operator after the blanks, which the assignment
// rules read.
function bareLead(text: string, start: number, at: number): boolean {
  if (gluedBefore(text, start)) return false
  const c = text[at]
  return c !== undefined && c !== ':' && c !== '='
}

// A letter (ASCII or Hebrew), a digit, _ or - right before start: the word is part of another.
function gluedBefore(text: string, start: number): boolean {
  return start > 0 && (WORD_CHAR.test(text[start - 1]!) || isHebrew(text[start - 1]))
}

// ---------- a misspelled word for password ----------

// A misspelled word for password is one edit from it, so it holds pas or ord: an edit near the
// end of the word leaves pas whole, one near the start leaves ord whole. The search finds those
// three letters, so it skips fast over text that holds neither.
const NEAR_ANCHOR = /pas|ord/gi
// The longest word one edit from password.
const NEAR_MAX = 9

const isLetter = (c: string | undefined): boolean => c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
const isLower = (c: string | undefined): boolean => c !== undefined && c >= 'a' && c <= 'z'
const isUpper = (c: string | undefined): boolean => c !== undefined && c >= 'A' && c <= 'Z'
// A camelCase step between i - 1 and i, where segments() of values.ts splits a name: wifi|Pasword.
const camelStep = (text: string, i: number): boolean => isUpper(text[i]) && isLower(text[i - 1])

// The misspelled words for password in the text, in order: each a run of letters cut at a
// camelCase step, alone or as one word of a name (db_pasword, wifiPasswrod). Each anchor walks
// at most NEAR_MAX letters to each side, and the search goes on after the word, so the scan
// stays linear.
export function nearPasswordWords(text: string, steps: Steps = NO_STEPS): Span[] {
  const out: Span[] = []
  NEAR_ANCHOR.lastIndex = 0
  for (let m = NEAR_ANCHOR.exec(text); m !== null; m = NEAR_ANCHOR.exec(text)) {
    steps.step()
    let s = m.index
    while (s > 0 && m.index - s < NEAR_MAX && isLetter(text[s - 1]) && !camelStep(text, s)) s--
    let e = m.index
    while (e - s <= NEAR_MAX && isLetter(text[e]) && !(e > s && camelStep(text, e))) e++
    if (isNearPassword(text.slice(s, e))) out.push([s, e])
    NEAR_ANCHOR.lastIndex = Math.max(NEAR_ANCHOR.lastIndex, e)
  }
  NEAR_ANCHOR.lastIndex = 0
  return out
}

// After a misspelled word, the sentence form of SAY_PASSWORD_EN: "the passowrd is X". Group 1 is
// a bare "to", group 2 the operator.
const TYPO_SAY = new RegExp(String.raw`${QUALIFIER}{0,2}[ \t]+(?:${VERB}|(to))` + ADVERB + SEPARATOR, 'iy')
// Before a misspelled word, the lead of WITH_PASSWORD_EN: "log in with pasword X". Read on the
// few characters before the word.
const TYPO_WITH = /(?<![A-Za-z0-9_\-])(?:with|using)[ \t]+(?:the[ \t]+)?$/i
// The characters looked back for with or using: with and more than about 30 blanks before the
// word is not read.
const WITH_REACH = 40
const AFTER_WORD = new RegExp(SEPARATOR, 'y')

// Each misspelled word that stands alone is read as password: in a sentence with a verb, after
// with or using, or in the space form. A name with an operator (pasword: X, db_pasword=X) is
// read by the assignment rules.
function typoFindings(text: string, near: readonly Span[], judge: Judge, steps: Steps): void {
  const mark: Mark = { far: -1 }
  let from = 0
  for (const [s, e] of near) {
    steps.step()
    if (s < from || gluedBefore(text, s) || WORD_CHAR.test(text[e] ?? ' ')) continue
    const v = typoLead(text, s, e, judge, mark)
    if (v !== null && (v.found || !v.quoted)) from = v.next
  }
}

// The value of the misspelled word from s to e, judged, or null when no form reads it.
function typoLead(text: string, s: number, e: number, judge: Judge, mark: Mark): Verdict | null {
  TYPO_SAY.lastIndex = e
  const say = TYPO_SAY.exec(text)
  if (say !== null) {
    const at = TYPO_SAY.lastIndex
    if (say[1] !== undefined && say[1] !== '' && !changeNear(text, s, text.slice(s, at))) return null
    return judge({ rule: 'typo-password', at, operator: say[2] !== undefined && say[2] !== '', hebrew: false, mark })
  }
  if (TYPO_WITH.test(text.slice(Math.max(0, s - WITH_REACH), s))) {
    AFTER_WORD.lastIndex = e
    const w = AFTER_WORD.exec(text)
    if (w !== null) return judge({ rule: 'typo-password', at: AFTER_WORD.lastIndex, operator: w[1] !== undefined && w[1] !== '', hebrew: false, mark })
  }
  if (!isBlank(text[e])) return null
  const at = skipBlank(text, e)
  return bareLead(text, s, at) ? judge({ rule: 'typo-password', at, operator: false, hebrew: false, bare: true, mark }) : null
}

// ---------- Hebrew ----------

// A Hebrew word for a password (group 1), the construct "סיסמת" (group 2, the password of), a
// word for a token, a key or a secret (group 3), with up to two prefix letters. Or an English
// word for a password (group 1) or a secret (group 2) after a Hebrew prefix ("ה-password",
// "הtoken"), or alone, which then
// needs a Hebrew word right after it: "password שלי הוא X", "token של הלקוח: X". The patterns
// find the word itself, so the search skips fast over text that holds none. Its prefix letters
// and the letter before them are read in code.
const HE_PASSWORD = 'סיסמ[הא]|ססמה|פסוורד|פאסוורד|פין'
export const HE_LEAD = new RegExp(String.raw`(?:(${HE_PASSWORD})|(סיסמת)|(טוקן|מפתח|סוד|אסימון))(?![\u0590-\u05FF])`, 'g')
const HE_LEAD_EN = /(?:(password|passwd)|(token|secret|api[ \t]?key))(?![A-Za-z0-9_\-])/gi
const HEBREW_BLOCK = /[\u0590-\u05FF]/
const EN_BEFORE = /[A-Za-z0-9_\-\u0590-\u05FF]/

// The whole of v is a Hebrew word for a password (the first group of HE_LEAD), alone or after one
// or two prefix letters: "סיסמה", "הסיסמה". Under a password name it is a filler, as the word
// password is in English, not a value.
const PASSWORD_WORD = new RegExp(`^[${PREFIX}]{0,2}(?:${HE_PASSWORD})$`)
export const isHebrewPasswordWord = (v: string): boolean => PASSWORD_WORD.test(v)

// Words that say whose or which password it is, its verb, or when: skipped on the way to the value.
const HE_WORDS = new Set(
  (
    'היא הוא זה זו היה יהיה הייתה היתה תהיה שלו שלי שלה שלנו שלהם שלכם עכשיו כרגע שם ' +
    'חדשה החדשה חדש החדש זמנית הזמנית זמני הזמני נוכחית הנוכחית נוכחי הנוכחי ישנה הישנה ישן הישן קודמת הקודמת קודם הקודם'
  ).split(' '),
)

// The word at p: up to 60 characters that are not white space, : or =.
function tokenAt(text: string, p: number): string {
  let e = p
  const stop = Math.min(text.length, p + 60)
  while (e < stop) {
    const c = text.charCodeAt(e)
    if (c <= 0x20 || c === 0x3a || c === 0x3d || c === 0xa0 || (c >= 0x2000 && c <= 0x200a) || c === 0x2028 || c === 0x2029 || c === 0x3000 || c === 0xfeff || c === 0x85 || c === 0x1680 || c === 0x202f || c === 0x205f) break
    e++
  }
  return text.slice(p, e)
}

// A word that is followed by an operator or by one of HE_WORDS: "admin היא", "admin:".
function beforeVerb(text: string, p: number): boolean {
  const q = skipBlank(text, p)
  if (text[q] === ':' || text[q] === '=') return true
  return HE_WORDS.has(tokenAt(text, q))
}

// The word after a Hebrew owner word is skipped too when a verb or an operator follows it:
// "של המשתמש admin היא X", "למשתמש admin היא X". Otherwise it may be the value.
function afterSecondWord(text: string, p: number): number {
  const q = skipBlank(text, p)
  const t = tokenAt(text, q)
  return t !== '' && beforeVerb(text, q + t.length) ? q + t.length : p
}

// The owner after של: one word, and a second one when the first is Hebrew.
function afterOwner(text: string, p: number): number {
  const q = skipBlank(text, p)
  const t = tokenAt(text, q)
  if (t === '') return q
  return isHebrew(t[0]) ? afterSecondWord(text, q + t.length) : q + t.length
}

// The steps of the walk after a lead. Each reads one word, so the walk is bounded.
const HE_STEPS = 8

function hebrewFindings(text: string, judge: Judge, steps: Steps): void {
  // A text that holds no change word anywhere needs no look back for one: asked once per text.
  const changes = CHANGE_ANY.test(text)
  leadsOf(text, HE_LEAD, false, judge, steps, changes)
  if (SECRET_WORDS_EN.test(text) || /passw/i.test(text)) leadsOf(text, HE_LEAD_EN, true, judge, steps, changes)
}

// Every change word as a part of any word, in any letter case: a text it does not match holds no
// change word, so changeNear would say no at every place of it.
const CHANGE_ANY = new RegExp([...CHANGE_WORDS].join('|'), 'i')

// Every lead of re that starts a word, walked. Up to two prefix letters stand before it, in an
// English word also a hyphen (ה-password), and before them no letter of the word.
function leadsOf(text: string, re: RegExp, english: boolean, judge: Judge, steps: Steps, changes: boolean): void {
  const mark: Mark = { far: -1 }
  re.lastIndex = 0
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    steps.step()
    let s = m.index
    const hyphen = english && text[s - 1] === '-' && PREFIX.includes(text[s - 2] ?? ' ')
    if (hyphen) s--
    let k = 0
    while (k < 2 && s > 0 && PREFIX.includes(text[s - 1]!)) {
      s--
      k++
    }
    if (s > 0 && (english ? EN_BEFORE : HEBREW_BLOCK).test(text[s - 1]!)) continue
    const rule: SayRule = (english ? m[1] : m[3] === undefined) ? 'say-password' : 'say-secret'
    re.lastIndex = Math.max(re.lastIndex, walk(text, rule, english && k === 0, !english && m[2] !== undefined, s, re.lastIndex, judge, changes, mark))
  }
  re.lastIndex = 0
}

const DIGIT = /\p{Nd}/u

// One or two prefix letters (PREFIX) at the start of tok, and what follows them starts with a
// hyphen or holds no Hebrew letter: ב2025, וב3, לVPN2, ל-3, ל-\"X. The old path reads those.
function prefixBeforeOther(tok: string): boolean {
  for (let k = 1; k <= 2 && k < tok.length && PREFIX.includes(tok[k - 1]!); k++) {
    if (tok[k] === '-' || !HEBREW_LETTER.test(tok.slice(k))) return true
  }
  return false
}

// A judge call of the walk, under the mark of its search loop.
function ask(judge: Judge, rule: SayRule, at: number, operator: boolean, mark: Mark): Verdict {
  return judge({ rule, at, operator, hebrew: true, mark })
}

// Where the search goes on after the value at `at` was judged.
const saidNext = (v: Verdict, at: number): number => (v.found || !v.quoted ? Math.max(at, v.next) : at)

// The word put aside of a walk: where its value starts (at, or -1 for none) and its token.
type Aside = { at: number; from: number; to: number }
const NO_ASIDE: Aside = { at: -1, from: -1, to: -1 }

// The end of a walk that returns ret, after its last judge call last (or null). The word put
// aside is judged, wide, and the further of ret and its next is returned when it is found. It is
// not judged when the walk found a value that starts inside its token: that value is the word's.
function closeWalk(judge: Judge, rule: SayRule, aside: Aside, last: Verdict | null, ret: number, mark: Mark): number {
  if (aside.at < 0 || (last !== null && last.found && last.start >= aside.from && last.start < aside.to)) return ret
  const v = judge({ rule, at: aside.at, operator: false, hebrew: true, mark, always: true })
  return v.found ? Math.max(ret, v.next) : ret
}

// The ל and ב branch of the walk takes tok: ל-VPN, ל VPN, לVPN, לשרת, ב-prod.
const lamedOrBet = (tok: string): boolean =>
  (tok[0] === 'ל' || tok[0] === 'ב') && (tok.length === 1 || tok[1] === '-' || !isHebrew(tok[1]) || tok.length > 2)

// The walk after a Hebrew lead, word by word, to its value. Returns where the search goes on.
// rule: a password or a secret word. english: an English word with no Hebrew prefix, which needs a
// Hebrew word after it. construct: the word is סיסמת. start: where the word and its prefix begin.
function walk(text: string, rule: SayRule, english: boolean, construct: boolean, start: number, from: number, judge: Judge, changes: boolean, mark: Mark): number {
  // A change word before the lead is looked for only when a ל value needs it.
  // changes: the text holds a change word somewhere (hebrewFindings).
  let change: boolean | undefined = rule === 'say-password' && changes ? undefined : false
  // mark: the mark of the lead's search loop. Every judge call of the walk reads under it, so a
  // long run of another script is read wide once, and what stands inside it is read as version 7
  // reads it. No closure is built per walk: a walk runs once per lead.
  // aside: a word with a digit that the ל and ב branch walks past as a qualifier, put aside. It is
  // judged, wide, when the walk ends (closeWalk), after version 7's walk has run, so the value
  // version 7 finds after a qualifier is never lost, and a value that starts with ל or ב is found
  // also when the walk finds another value after it.
  let aside = NO_ASIDE
  let p = from
  // first: no word walked yet. afterChange: the word before is a change word this walk walked over.
  let first = true, afterChange = false
  for (let step = 0; step < HE_STEPS; step++) {
    const lastChange = afterChange
    afterChange = false
    p = skipBlank(text, p)
    // Markup that closes the label before its operator: **הסיסמה**: X.
    const q = skipCloseMark(text, p)
    if (q > p && (text[q] === ':' || text[q] === '=')) p = q
    const c = text[p]
    if (c === ':' || c === '=' || (c === '-' && isBlank(text[p + 1]))) {
      if (english && first) return closeWalk(judge, rule, aside, null, p, mark)
      const at = c === '-' ? skipBlank(text, p + 1) : afterOperator(text, p + 1)
      const v = ask(judge, rule, at, c !== '-', mark)
      return closeWalk(judge, rule, aside, v, saidNext(v, at), mark)
    }
    const tok = tokenAt(text, p)
    if (tok === '') return closeWalk(judge, rule, aside, null, p, mark)
    const end = p + tok.length
    if (HE_WORDS.has(tok) || (rule === 'say-password' && CHANGE_WORDS.has(tok))) {
      if (CHANGE_WORDS.has(tok)) change = afterChange = true
      p = end
      first = false
      continue
    }
    if (tok === 'של') {
      p = afterOwner(text, end)
      first = false
      continue
    }
    // A Hebrew word that holds a digit may be the value, unless it is a prefix before a hyphen or
    // before no Hebrew letter (ב2025, ל-3, לVPN2), or a qualifier that a verb or an operator
    // follows (לחדר5 היא, למשתמש2:), read below as before. Not right after an English word, and
    // only for a password. One that the ל and ב branch takes (לשרת5, בגרסה2) is put aside and the
    // walk goes on as version 7: after "I changed the password to" the ל is the word "to", so its
    // value starts after it, when it stands right after the lead or right after a change word of
    // this walk. Any other is judged at once, and the walk ends where version 7's walk ends, at
    // the token's end.
    if (rule === 'say-password' && !(english && first) && isHebrew(tok[0]) && DIGIT.test(tok) && !prefixBeforeOther(tok) && !beforeVerb(text, end)) {
      if (!lamedOrBet(tok)) return closeWalk(judge, rule, aside, ask(judge, rule, p, false, mark), end, mark)
      if (aside.at < 0) aside = { at: tok[0] === 'ל' && (first || lastChange) && (change ??= changeNear(text, start, '')) ? p + 1 : p, from: p, to: end }
    }
    if (lamedOrBet(tok)) {
      // ל-VPN, ל VPN, לVPN, לשרת, למשתמש admin, ב-prod. After a change word, ל and an ASCII word
      // is the new value: "שיניתי את הסיסמה ל-X". ל: X is an operator, read on the next step.
      let at = p + (tok[1] === '-' ? 2 : 1)
      if (tok.length === 1 || (tok.length === 2 && tok[1] === '-')) {
        const q = skipBlank(text, end)
        if (text[q] === ':' || text[q] === '=') {
          p = q
          first = false
          continue
        }
        at = q
      }
      const target = tokenAt(text, at)
      if (target === '') return closeWalk(judge, rule, aside, null, at, mark)
      first = false
      if (!isHebrew(target[0])) {
        if (tok[0] === 'ל' && (change ??= changeNear(text, start, ''))) {
          const v = ask(judge, rule, at, false, mark)
          if (v.found) return closeWalk(judge, rule, aside, v, Math.max(at, v.next), mark)
        }
        p = at + target.length
        continue
      }
      // After a change word, ל and a hyphen (or ל alone) and a Hebrew word with a digit is the new
      // value, "שיניתי את הסיסמה ל-X", when no verb follows it: put aside, the walk goes on.
      const targetEnd = at + target.length
      if (rule === 'say-password' && aside.at < 0 && (tok[1] === '-' || tok === 'ל') && tok[0] === 'ל' && DIGIT.test(target) && !beforeVerb(text, targetEnd) && (change ??= changeNear(text, start, ''))) aside = { at, from: p, to: targetEnd }
      p = afterSecondWord(text, targetEnd)
      continue
    }
    // סיסמת admin: X, סיסמת המנהל היא X: the word after the construct is its owner when an
    // operator or a verb follows it. Otherwise it may be the value.
    if (construct && first && beforeVerb(text, end)) {
      p = end
      first = false
      continue
    }
    if (isHebrew(tok[0]) || (english && first)) return closeWalk(judge, rule, aside, null, end, mark)
    const v = ask(judge, rule, p, false, mark)
    return closeWalk(judge, rule, aside, v, saidNext(v, p), mark)
  }
  return closeWalk(judge, rule, aside, null, p, mark)
}
