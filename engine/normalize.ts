// Scan copy: the text detection runs on. Invisible characters are dropped and
// lookalike characters are folded with NFKC, so a token with a zero-width space
// inside it, or typed in fullwidth letters, is still found. Every scan character
// keeps the UTF-16 index in the original where its source code point starts, so
// a span found in the copy maps back to the original text.
//
// The backslash that a converter to Markdown writes before a sign is dropped too: ghp\_x, client\_secret, sk\-ant\-x.
// All of them write it before an underscore, and some before a hyphen, a ~, a +, a = or a dot, so in a page that went
// through one no token has the form that its rule knows, and no name stands before its =. Where a server returns the
// page in JSON it stands twice (ghp\\_x), and four times in JSON that stands in JSON: all of them go. None is dropped in
// a word that has backslashes of its own (OWN). Before a dot it is that of an expression more often than not
// (www\.example), so there a long run of a token has to stand behind the dot. Before a slash some programs write one in
// JSON (https:\/\/h), and no address has its form then.

import { NO_STEPS, TooLarge, type Steps } from './limits'

export type ScanCopy = { text: string; map: Uint32Array } // map[i] = index in the original of scan char i, plus one extra entry = original length

// ASCII and the Hebrew block hold no ignorable code point and never change under NFKC.
const PASS_ONLY = /^[\x00-\x7F\u0590-\u05FF]*$/
const IGNORABLE = /^\p{Default_Ignorable_Code_Point}$/u

function isPass(c: number): boolean {
  return c < 0x80 || (c >= 0x590 && c <= 0x5ff)
}

function identity(raw: string): ScanCopy {
  const map = new Uint32Array(raw.length + 1)
  for (let i = 0; i <= raw.length; i++) map[i] = i
  return { text: raw, map }
}

// ---------- what Markdown writes ----------

// A backslash and the sign that it stands for.
const SIGN = /\\(?:[_~=+/-]|\.(?=(?:[\w-]|\\+[_.~=+/-]){16}))/g
// A line's end, a tab, a quote or a color as JSON and programs write them. A token often stands right beside one.
const CODE = String.raw`(?:[nrt]|u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|0[0-7]{2})`
// A word with backslashes of its own, and not of such codes alone: a path of Windows (C:\dir\_x, .\_x, \\srv\_x, %TMP%\_x),
// an expression (\w+\_x) or LaTeX (\texttt{a\_b}), each also as JSON writes it.
const OWN = new RegExp(String.raw`^(?:\.{1,2}|~)\\|[%})]\\+[_.~=+-]|(?<![A-Za-z0-9])[A-Za-z]:\\|\\(?:[A-Za-z]+\{|(?!${CODE})[A-Za-z0-9])`)
// How many of its own stand together in such a word, the fewest. In the page of a converter these are two, for it writes
// them twice, and one before a sign is Markdown's all the same: C:\\keys\\ghp\_x.
function ownIn(word: string): number {
  let fewest = 0
  for (const [run] of word.matchAll(/(?<!\\)\\+(?![\\_.~=+/-])/g)) if (fewest === 0 || run.length < fewest) fewest = run.length
  return fewest
}
// Such a word ends at a blank, a quote, a sign that stands between two values, and a colon but for that of a drive.
function endsWord(text: string, i: number): boolean {
  const c = text.charCodeAt(i)
  return c < 0x80 ? c <= 0x20 || '"\'`,;|&<>='.includes(text[i]!) || (text[i] === ':' && text[i + 1] !== '\\') : /\s/.test(text[i]!)
}

// The places of these backslashes. Most texts hold no backslash, and looking for one is all that it costs them.
function signsIn(text: string, steps: Steps = NO_STEPS): number[] {
  const at: number[] = []
  if (!text.includes('\\')) return at
  // where the word ends that was looked at last, whether it has backslashes of its own, and how many together
  let end = 0, isOwn = false, own = 0
  SIGN.lastIndex = 0
  for (let m = SIGN.exec(text); m !== null; m = SIGN.exec(text)) {
    const i = m.index
    if (i >= end) {
      let start = i
      while (start > end && !endsWord(text, start - 1)) start--
      for (end = i; end < text.length && !endsWord(text, end); ) end++
      steps.step(1 + end - start)
      const word = text.slice(start, end)
      isOwn = OWN.test(word)
      own = isOwn ? ownIn(word) : 0
    }
    let first = i
    while (text[first - 1] === '\\') first--
    steps.step(i - first)
    if (isOwn && 2 * (i - first + 1) > own) continue
    for (let k = first; k <= i; k++) at.push(k)
  }
  return at
}

// A text without them. A sign and the backslashes before it are one character, which starts at the first of these.
function withoutSigns(raw: string, at: readonly number[]): ScanCopy {
  const map = new Uint32Array(raw.length - at.length + 1), parts: string[] = []
  let j = 0, from = 0, next = 0
  for (const i of [...at, raw.length]) {
    parts.push(raw.slice(from, i))
    from = i + 1
    while (next <= i) map[j++] = next++
    next = i + 2
  }
  return { text: parts.join(''), map }
}

// The text that was meant, with the place of each character in the text as it is written. Undefined where both are one.
export function meantCopy(raw: string, steps: Steps = NO_STEPS): ScanCopy | undefined {
  const at = signsIn(raw, steps)
  return at.length === 0 ? undefined : withoutSigns(raw, at)
}

// The value that a piece of a text stands for: a token without these backslashes.
export function asMeant(piece: string): string {
  const at = signsIn(piece)
  return at.length === 0 ? piece : withoutSigns(piece, at).text
}

// ---------- the copy ----------

const PARTS_JOIN = 8192

// The width of the code point at i: 2 for a surrogate pair, 1 otherwise.
function widthAt(raw: string, i: number, c: number): number {
  if (c >= 0xd800 && c <= 0xdbff && i + 1 < raw.length) {
    const d = raw.charCodeAt(i + 1)
    if (d >= 0xdc00 && d <= 0xdfff) return 2
  }
  return 1
}

// What one code point outside the fast range becomes in the scan copy: itself for a lone
// surrogate, nothing for an ignorable one, else its NFKC form. Kept per code point for one copy.
function folder(): (cp: string, lone: boolean) => string {
  const seen = new Map<string, string>()
  return (cp, lone) => {
    if (lone) return cp
    let out = seen.get(cp)
    if (out === undefined) {
      out = IGNORABLE.test(cp) ? '' : cp.normalize('NFKC')
      seen.set(cp, out)
    }
    return out
  }
}

// steps, from a scan with limits, counts every original character up to each one outside the
// fast range, where the slow path (an NFKC fold) runs, in both passes. max: the longest copy the
// caller takes. One raw character can fold to 18, so the copy is measured first, and TooLarge is
// thrown with the length reached once it passes max. The map is then made at its exact length.
export function scanCopy(raw: string, steps: Steps = NO_STEPS, max = Infinity): ScanCopy {
  const own = meantCopy(raw, steps)
  if (own !== undefined) {
    if (PASS_ONLY.test(own.text)) return own
    const { text, map } = scanCopy(own.text, steps, max)
    return { text, map: map.map((i) => own.map[i]!) }
  }
  if (PASS_ONLY.test(raw)) return identity(raw)

  const n = raw.length
  const fold = folder()

  // Pass 1: the length of the copy.
  let length = 0
  let runStart = 0
  for (let i = 0; i < n; ) {
    const c = raw.charCodeAt(i)
    if (isPass(c)) {
      length++
      i++
      continue
    }
    steps.step(1 + i - runStart)
    const width = widthAt(raw, i, c)
    length += fold(raw.slice(i, i + width), width === 1 && c >= 0xd800 && c <= 0xdfff).length
    if (length > max) throw new TooLarge(length)
    i += width
    runStart = i
  }

  // Pass 2: the copy and its map. The parts are joined every PARTS_JOIN of them, one clock
  // check each, so the last join is short: a text of lone surrogates makes one part per unit.
  const parts: string[] = [], joined: string[] = []
  const push = (part: string): void => {
    parts.push(part)
    if (parts.length < PARTS_JOIN) return
    steps.check()
    joined.push(parts.join(''))
    parts.length = 0
  }
  const map = new Uint32Array(length + 1)
  let j = 0 // next scan index
  runStart = 0 // start of the pending pass-through run in raw
  let i = 0
  while (i < n) {
    const c = raw.charCodeAt(i)
    if (isPass(c)) {
      map[j++] = i
      i++
      continue
    }
    steps.step(1 + i - runStart)
    const width = widthAt(raw, i, c)
    if (runStart < i) push(raw.slice(runStart, i))
    const out = fold(raw.slice(i, i + width), width === 1 && c >= 0xd800 && c <= 0xdfff)
    // All scan chars of one expansion map to the same index. A span that ends inside an
    // expansion (the ligature U+FB01 gives "fi", U+00BD gives 1, a fraction slash and 2) is
    // rounded up by toOriginal to the end of that original character, so it never maps to an
    // empty range.
    for (let k = 0; k < out.length; k++) map[j++] = i
    if (out.length > 0) push(out)
    i += width
    runStart = i
  }
  if (runStart < n) parts.push(raw.slice(runStart, n))
  map[j] = n
  joined.push(parts.join(''))
  steps.check()
  return { text: joined.length === 1 ? joined[0]! : joined.join(''), map }
}

// True when the scan copy of raw would be longer than limit. Counts the copy's length without
// building it, and stops as soon as the count passes limit. NFKC folds one code point to at
// most 18 characters, so a short text needs no count.
export function copyLengthOver(raw: string, limit: number): boolean {
  if (raw.length * 18 <= limit) return false
  const own = meantCopy(raw)
  if (own !== undefined) return copyLengthOver(own.text, limit)
  if (PASS_ONLY.test(raw)) return raw.length > limit
  const fold = folder()
  let length = 0
  for (let i = 0; i < raw.length; ) {
    const c = raw.charCodeAt(i)
    if (isPass(c)) {
      length++
      i++
      continue
    }
    const width = widthAt(raw, i, c)
    length += fold(raw.slice(i, i + width), width === 1 && c >= 0xd800 && c <= 0xdfff).length
    if (length > limit) return true
    i += width
  }
  return length > limit
}

// Contract: throws RangeError when the span is outside the scan text or start is
// after end. A caller passes only spans it got from a match on `copy.text`. A bad
// span is a bug that must fail loudly, so the mod's fail-closed handler holds the text.
// A start inside the expansion of one original character maps to the start of that
// character, and an end inside one is rounded up to its end, so a span that is not
// empty in the copy is never empty in the original. Invisible characters dropped
// right after the span stay inside it.
export function toOriginal(copy: ScanCopy, start: number, end: number): [number, number] {
  const map = copy.map
  const s = map[start], e = map[end]
  if (s === undefined || e === undefined || start > end) throw new RangeError('span outside the scan copy')
  if (start === end || map[end - 1] !== e) return [s, e]
  // The scan characters at end - 1 and end come from one original character. The map
  // grows and ends with the original length, so the walk stops inside it.
  let k = end
  while (map[k] === e) k++
  return [s, map[k]!]
}
