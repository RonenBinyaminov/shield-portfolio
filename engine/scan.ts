// scan(raw, ctx): every secret value in a text, each with its span in the ORIGINAL text.
//
// Detection runs on the scan copy (invisible characters dropped, lookalikes folded) and
// every span is mapped back with toOriginal. Sources run in a fixed order, and that
// order is their precedence when two findings overlap: known values first, then the
// self-identifying prefix tokens, then the structural shapes (PEM blocks, JWTs, tunnel
// tokens), then the slot rules (the place a secret goes: a header, a flag, a cookie, a URL
// parameter), and last the keyword rules (a value given to a name that marks a secret, a
// password named in a sentence).
//
// The door (ctx.door) changes one thing: how far the run of a keyword rule reaches around a token that
// stands beside a sign of the text (apartFromRuns).
//
// scan is total on every string. It does not catch its own errors: an engine bug must
// reach the caller, which holds the text, instead of passing it through unmasked.

import { endsInGap, isEndBySign, isStartBySign, isTokenStart, TOKEN_END, TOKEN_START, unjoined } from './edges'
import { SIGN_ESCAPE, signAt } from './escapes'
import { inPublicContext, isIdShape, isPublicByDesign } from './exclusions'
import { asksForEdges, type KnownValues } from './known'
import { copyLengthOver, scanCopy, toOriginal, type ScanCopy } from './normalize'
import { DEFAULT_OUTPUT_RULES, outputAnswer } from './output'
import { keywordFindings } from './rules-keyword'
import { ownsHyphen, PREFIX_RULES } from './rules-prefix'
import { cookieAndQueryFindings, SLOT_RULES } from './rules-slot'
import { structuralFindings } from './rules-structural'
import { placeholdersIn } from './placeholder'
import { aside, checkTime, HARD_LIMIT, Steps, TooLarge, type ScanLimits } from './limits'
import { byStart, firstAfter, isCovered, overlaps, type Span } from './spans'
import type { Candidate, Door, Finding, PatternRule } from './types'
import { isIdName, isPlaceholder, isStrong } from './values'

export type ScanContext = { door: Door; known: KnownValues; ignore?: (value: string) => boolean; limits?: ScanLimits }

// Pattern rules see the part of the scan copy that comes from the first PATTERN_LIMIT
// characters of the original text, and at most VIEW_LIMIT characters of the copy: one raw
// character can fold to 18. Known values see it all.
export const PATTERN_LIMIT = 1_000_000
export const VIEW_LIMIT = 2 * PATTERN_LIMIT

// The longest scan copy a scan takes. A longer one throws TooLarge before any source runs.
export const COPY_LIMIT = 2 * HARD_LIMIT

// True when the pattern rules see only part of the text: over PATTERN_LIMIT raw characters, or a
// copy over VIEW_LIMIT. With the scan copy at hand the answer is read from it. With the raw text
// alone the copy's length is counted, without building it.
export function isPartlyScanned(raw: string, copy?: ScanCopy): boolean {
  if (raw.length > PATTERN_LIMIT) return true
  return copy === undefined ? copyLengthOver(raw, VIEW_LIMIT) : copy.text.length > VIEW_LIMIT
}

// A source is a list of pattern rules run by one generic runner, or a function from the
// scan text to candidates. `whole` gives a function source the whole scan copy instead of
// the part under the pattern limit. `id` names the source in a ScanOverrun message: lowercase
// letters and hyphens, never text. A source without one is named 'source'.
export type Source =
  | { rules: PatternRule[]; id?: string }
  | { run: (text: string, ctx: ScanContext) => Candidate[]; whole?: boolean; id?: string }

// Precedence is the position in this list.
export const SOURCES: Source[] = [
  { run: knownFindings, whole: true, id: 'known' },
  { rules: PREFIX_RULES, id: 'prefix' },
  { run: structuralFindings, id: 'structural' },
  { rules: SLOT_RULES, id: 'slot' },
  { run: cookieAndQueryFindings, id: 'cookie-query' },
  { run: keywordFindings, id: 'keyword' },
]

export const KNOWN_ONLY: Source[] = [SOURCES[0]!]

export function scan(raw: string, ctx: ScanContext): Finding[] {
  return scanWith(raw, ctx, SOURCES)
}

// ---------- known values ----------

export const KNOWN_REASON = 'matches a value on your secrets list'

// The rule id of every known-value candidate. scanWith tells the known-values source by it,
// so a test's own source list is treated the same way.
export const KNOWN_RULE = 'known-value'

const SLUG_MAX = 40
const TYPE_MAX = 60

// The slug of a list name: its ASCII letters and digits in lowercase, every other run one
// hyphen, no hyphen at either end, at most SLUG_MAX characters. 'known-value' when nothing is
// left (a Hebrew name, a name of symbols).
export function slugOf(name: string): string {
  const s = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+/, '').slice(0, SLUG_MAX).replace(/-+$/, '')
  return s.length > 0 ? s : 'known-value'
}

// The type shown for a list name: 'your <name>' without control, format or line separator
// characters, at most TYPE_MAX code points.
export function knownType(name: string): string {
  return Array.from(`your ${name}`.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, ''))
    .slice(0, TYPE_MAX)
    .join('')
}

// One step per hit. The slug and the type of a name are made once per scan.
function knownFindings(text: string, ctx: ScanContext): Candidate[] {
  const steps = new Steps(ctx.limits, 'known')
  const labels = new Map<string, { slug: string; type: string }>()
  const labelOf = (name: string): { slug: string; type: string } => {
    let l = labels.get(name)
    if (l === undefined) {
      l = { slug: slugOf(name), type: knownType(name) }
      labels.set(name, l)
    }
    return l
  }
  return ctx.known.find(text, ctx.limits).map((h) => (steps.step(), {
    rule: KNOWN_RULE,
    known: h.name,
    slug: labelOf(h.name).slug,
    type: labelOf(h.name).type,
    tier: 'certain',
    start: h.start,
    end: h.end,
    reason: KNOWN_REASON,
    notify: true,
  }))
}

// ---------- pattern rules ----------

type Indices = [number, number]

// What the pattern rules see: the scan text under the limit, and its ASCII-lowercased twin
// for the keyword prefilter. A pattern rule matches this text as it stands: no line is
// joined to another, so a pattern finding never crosses a line break.
type View = { text: string; lower: string }

// Rules checked once: the regex has the flags g and d, and at least `group` capture groups.
const CHECKED = new WeakSet<PatternRule>()

function checkRule(rule: PatternRule): void {
  if (CHECKED.has(rule)) return
  const re = rule.re
  if (!re.global || !re.hasIndices) throw new Error(`rule ${rule.id}: its regex needs the flags g and d`)
  const groups = new RegExp(re.source + '|', re.flags.replace(/[gyd]/g, '')).exec('')!.length - 1
  if (!Number.isInteger(rule.group) || rule.group < 0 || rule.group > groups) {
    throw new Error(`rule ${rule.id}: group ${rule.group} is beyond the ${groups} capture groups of its regex`)
  }
  CHECKED.add(rule)
}

type Match = { m: RegExpExecArray; whole: Indices; group: Indices | undefined; value: string | undefined }

// Every match of a checked rule in text. Sets lastIndex itself, and throws when a match
// comes without offsets, so a broken rule fails loudly instead of finding nothing.
function* matches(rule: PatternRule, text: string, steps: Steps): Generator<Match> {
  const re = rule.re
  re.lastIndex = 0
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    steps.step()
    const ind = m.indices
    if (!ind) throw new Error(`rule ${rule.id}: a match came without indices`)
    if (m[0].length === 0) re.lastIndex++
    const whole = ind[0]!, group = ind[rule.group]
    yield { m, whole: [whole[0], whole[1]], group: group ? [group[0], group[1]] : undefined, value: m[rule.group] }
  }
  re.lastIndex = 0
}

function keywordOccurs(rule: PatternRule, lower: string): boolean {
  return rule.keywords.length === 0 || rule.keywords.some((k) => lower.includes(k))
}

// The value tests every pattern match goes through, on the value as the rule saw it.
function passes(rule: PatternRule, value: string, m: RegExpMatchArray, text: string): boolean {
  if (rule.accept && !rule.accept(value, m, text)) return false
  return !isPlaceholder(value) && !isPublicByDesign(value)
}

// The clock is read before each rule, and every CHECK_EVERY matches of one rule.
function runPatterns(rules: PatternRule[], view: View, steps: Steps): Candidate[] {
  const out: Candidate[] = []
  for (const rule of rules) {
    steps.check()
    if (!keywordOccurs(rule, view.lower)) continue
    for (const x of matches(rule, view.text, steps)) {
      if (!x.group || x.value === undefined || !passes(rule, x.value, x.m, view.text)) continue
      out.push({ rule: rule.id, slug: rule.slug, type: rule.type, tier: rule.tier, start: x.group[0], end: x.group[1], reason: rule.reason, notify: rule.notify })
    }
  }
  return out
}

// ---------- scan ----------

// ASCII-only lowercase with the same length and offsets as its input.
// A text outside ASCII is lowered in pieces of LOWER_PIECE characters, each piece one clock
// check: a replace collects all its matches before its first callback. Lowering is per character,
// so a cut between two pieces changes nothing.
const LOWER_PIECE = 65_536

function asciiLower(s: string, steps: Steps): string {
  if (!/[^\x00-\x7f]/.test(s)) return s.toLowerCase()
  const pieces: string[] = []
  for (let i = 0; i < s.length; i += LOWER_PIECE) {
    steps.check()
    const p = s.slice(i, i + LOWER_PIECE)
    pieces.push(/[^\x00-\x7f]/.test(p) ? p.replace(/[A-Z]+/g, (x) => x.toLowerCase()) : p.toLowerCase())
  }
  return pieces.join('')
}

// The length of the scan copy that comes from the first PATTERN_LIMIT original characters, at
// most VIEW_LIMIT.
export function patternEnd(copy: ScanCopy, rawLength: number): number {
  return Math.min(VIEW_LIMIT, rawEnd(copy, rawLength))
}

function rawEnd(copy: ScanCopy, rawLength: number): number {
  if (rawLength <= PATTERN_LIMIT) return copy.text.length
  let lo = 0, hi = copy.text.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (copy.map[mid]! < PATTERN_LIMIT) lo = mid + 1
    else hi = mid
  }
  return lo
}

// ---------- Shield's own placeholders ----------

const B64URL_CHAR = /[A-Za-z0-9_-]/
const JWT_HEAD_REACH = 8192

// The start of the masked form of a JWT whose signature placeholder starts at `at`: the
// head.payload. right before it, two runs of base64url characters each followed by a dot,
// the first starting with eyJ, at most JWT_HEAD_REACH characters back. What stands before the eyJ
// in that run, a hyphen or the end of an escape, is left out where a token may start (edges.ts).
// `at` when there is none. The walk stops at the first character outside the runs, so each walk covers
// only text after the previous placeholder's closing >, and all walks together are linear.
function jwtHeadStart(text: string, at: number): number {
  const limit = Math.max(0, at - JWT_HEAD_REACH)
  let i = at, end = at
  for (let run = 0; run < 2; run++) {
    if (i - 1 < limit || text[i - 1] !== '.') return at
    end = i - 1
    let j = end
    while (j - 1 >= limit && B64URL_CHAR.test(text[j - 1]!)) j--
    if (j === end) return at
    i = j
  }
  const head = i + text.slice(i, end).indexOf('eyJ')
  if (head === i) return i === 0 || !B64URL_CHAR.test(text[i - 1]!) ? i : at
  return head > i && isTokenStart(text, head) ? head : at
}

// The opaque ranges of the scan text, sorted and apart: every well-formed placeholder, and a
// jwt-signature placeholder grown back over the head.payload. of its JWT.
function opaqueRanges(text: string, steps: Steps): Span[] {
  return placeholdersIn(text, steps).map((p) => ({ start: p.slug === 'jwt-signature' ? jwtHeadStart(text, p.start) : p.start, end: p.end }))
}

// The pieces of a candidate's span outside the ranges, which are sorted and apart, each trimmed of white space, and none
// that is blank. A piece carries the candidate's labels and has no cover. A span that misses every range leaves the
// candidate as it stands.
function cutAround(c: Candidate, ranges: readonly Span[], text: string): Candidate[] {
  let k = firstAfter(ranges, c.start)
  if (k >= ranges.length || ranges[k]!.start >= c.end) return [c]
  const { cover: _cover, ...labels } = c
  const out: Candidate[] = []
  const keep = (s: number, e: number): void => {
    while (s < e && /\s/.test(text[s]!)) s++
    while (e > s && /\s/.test(text[e - 1]!)) e--
    if (e > s) out.push({ ...labels, start: s, end: e })
  }
  let pos = c.start
  for (; k < ranges.length && ranges[k]!.start < c.end; k++) {
    keep(pos, ranges[k]!.start)
    pos = Math.max(pos, ranges[k]!.end)
  }
  keep(pos, c.end)
  return out
}

// A candidate around the opaque ranges: of its pieces the strong ones, which have 8 characters or more.
function aroundOpaque(c: Candidate, ranges: readonly Span[], text: string): Candidate[] {
  const pieces = cutAround(c, ranges, text)
  return pieces[0] === c ? pieces : pieces.filter((p) => isStrong(text.slice(p.start, p.end)))
}

// A candidate in original offsets, with its precedence. cs and ce are its cover. bySign: see hasSign.
type Item = { rank: number; order: number; c: Candidate; start: number; end: number; cs: number; ce: number; bySign: boolean }

// scan with a given list of sources. scan uses SOURCES. Tests pass their own.
//
// With ctx.limits the scan reads the clock before each source and inside every walk, and throws
// ScanOverrun once the deadline has passed. A text over HARD_LIMIT characters throws TooLarge
// before any work, with or without limits.
export function scanWith(raw: string, ctx: ScanContext, sources: Source[]): Finding[] {
  if (raw.length > HARD_LIMIT) throw new TooLarge(raw.length)
  for (const source of sources) if ('rules' in source) source.rules.forEach(checkRule)
  const limits = ctx.limits
  const copying = new Steps(limits, 'scan-copy')
  const copy = scanCopy(raw, copying, COPY_LIMIT)
  copying.check()
  const limited = copy.text.slice(0, patternEnd(copy, raw.length))
  copying.check()
  const view: View = { text: limited, lower: asciiLower(limited, copying) }
  copying.check()

  // Shield's own placeholders are opaque to every source but the known values: a candidate
  // over one is cut around it, before the public-context check and the resolver.
  const opaque = opaqueRanges(copy.text, new Steps(limits, 'placeholders'))
  const items: Item[] = []
  // Each candidate a source gives is one step of the walk that places it.
  const placing = new Steps(limits, 'placing')
  sources.forEach((source, rank) => {
    const where = source.id ?? 'source'
    checkTime(limits, where)
    let found = 'rules' in source ? runPatterns(source.rules, view, new Steps(limits, where)) : source.run(source.whole ? copy.text : limited, ctx)
    if (opaque.length > 0) found = found.flatMap((c) => (placing.step(), c.rule === KNOWN_RULE ? [c] : aroundOpaque(c, opaque, copy.text)))
    for (const x of found) {
      placing.step()
      // The hyphen that glues a word outside English to a value is no part of the value (edges.ts). A known
      // value and a token that owns its last hyphen end where they were found, a keyword value has a
      // grammar of its own.
      const isWhole = x.rule === KNOWN_RULE || (copy.text[x.end - 1] === '-' && ownsHyphen(x.rule, copy.text.slice(x.start, x.end)))
      const c = x.tier === 'suspected' ? x : unjoined(copy.text, x, isWhole)
      if ((c.tier === 'likely' || c.tier === 'suspected') && inPublicContext(copy.text, c.start)) continue
      const [start, end] = toOriginal(copy, c.start, c.end)
      if (start >= end) throw new Error(`rule ${c.rule}: a finding with an empty span`)
      const [cs, ce] = c.cover ? toOriginal(copy, c.cover[0], c.cover[1]) : [start, end]
      if (ctx.ignore?.(raw.slice(start, end))) continue
      items.push({ rank, order: items.length, c, start, end, cs: Math.min(cs, start), ce: Math.max(ce, end), bySign: hasSign(x, copy.text) })
    }
  })
  const resolving = new Steps(limits, 'resolve')
  openHyphens(items, raw)
  const isTyped = ctx.door === 'typed' || ctx.door === 'command'
  const found = withSurer(resolve(isTyped ? items : apartFromRuns(items, raw, resolving), raw, resolving), items, raw, resolving)
  // A scan either returns within its deadline or throws: one that ends late cannot pass as in time.
  checkTime(limits, 'resolve')
  if (found.every((f) => f.surer === undefined)) return found
  return aside(limits, (own) => withHidden(found, items, raw, new Steps(own, 'resolve')), () => found)
}

// ---------- a token beside a sign, in the run of a keyword rule ----------

// A hyphen that stands alone behind a value the session knows is a sign of the text only behind a token, which its own
// rule finds in the same place. A new password can be the known one and a hyphen, and then the rule that reads it so is
// right: the known value leaves the hyphen open (Candidate.cover), so the finding grows over it.
function openHyphens(items: readonly Item[], raw: string): void {
  const known = items.filter((x) => x.c.rule === KNOWN_RULE && x.ce > x.end && endsInGap(raw, x.ce))
  if (known.length === 0) return
  const tokens = new Set(items.filter(({ c }) => c.tier === 'certain' && c.rule !== KNOWN_RULE).map(({ start, end }) => `${start}-${end}`))
  for (const x of known) if (!tokens.has(`${x.start}-${x.end}`)) x.ce = x.end
}

// Whether an exact finding is one only because a sign of the text beside it is an edge (isStartBySign of edges.ts):
// an escape, a hyphen that stands alone or joins a word.
// - A key block, a webhook URL, and a known value that is no plain word are found at any place and need no edge.
// - The structural rules ask for an edge before a token alone. To a key in base64 a character of base64 before it is one
//   of its run, but for a written line break. So there a + and a / are such a sign, and so is the end of a percent escape.
//   To a tunnel token the hyphens behind it are base64: they are a sign of the text where it does not decode with them.
// - Behind any other token the edge counts where its rule finds nothing without it (endsAlone).
const ANYWHERE: ReadonlySet<string> = new Set(['private-key-block', 'slack-webhook'])
const NO_END: ReadonlySet<string> = new Set(['jwt', 'private-key-wrapped'])
const isInKeyRun = (before: string): boolean => /[A-Za-z0-9+/]$/.test(before) && !/\\[nrt]$/.test(before)
function hasSign(x: Candidate, text: string): boolean {
  if (x.tier !== 'certain' || ANYWHERE.has(x.rule) || (x.rule === KNOWN_RULE && !asksForEdges(text.slice(x.start, x.end)))) return false
  const [from, to] = x.cover ?? [x.start, x.end]
  if (isStartBySign(text, from) || (x.rule === 'private-key-wrapped' && isInKeyRun(text.slice(Math.max(0, from - 2), from)))) return true
  if (x.rule === 'cloudflare-tunnel-token') return text[to] === '-' && !decodesWithHyphens(text, from, to)
  return !NO_END.has(x.rule) && isEndBySign(text, to) && !endsAlone(x.rule, text.slice(from, to), text[to]!)
}

// Whether the rule of a tunnel token finds it with the hyphens behind it. A full stop behind them is no edge, so the rule
// does not cut them off.
function decodesWithHyphens(text: string, from: number, to: number): boolean {
  let end = to
  while (text[end] === '-') end++
  return structuralFindings(text.slice(from, end) + '.').length > 0
}

// Whether the rule of a token finds it, or a shorter part of it, where the hyphen or the underscore behind it goes on with
// a letter and is no edge. A token with a sign of its own (+ / = . ~) may end before that sign, as a webhook secret in
// base64 does. One of a fixed shape may not.
function endsAlone(id: string, value: string, behind: string): boolean {
  const rule = PREFIX_RULES.find((r) => r.id === id)
  if (rule === undefined) return false
  rule.re.lastIndex = 0
  const isFound = rule.re.test(value + behind + 'x')
  rule.re.lastIndex = 0
  return isFound
}

// The items of a text that no person typed. A keyword rule knows nothing of such an edge and reads on through the
// sign and the token, maybe over an ID behind it. So does the rule of a URL parameter through a hyphen. Alone such a
// run is only watched there (output.ts), so it must not make the token's mask grow: it is cut around the token and
// its signs. So such a token adds itself to the masks and nothing more. Every piece that is not blank stays a finding of
// the run's rule, a short one too, for the door decides what is masked. Two things mask more of the run:
// - The other rules by themselves mask the place it stands in. It stays whole.
// - The session knows the token. A known value is found at any place and takes the run in, every other secret of it
//   too, but the first text that held the token left an ID in such a run readable. So the run is masked but for its
//   IDs, under the labels of the known value. Runs that overlap are taken in and cut as one.
//
// A piece of such a run that says no more than what its tokens and IDs are called stays as it is. Any other piece may
// hold a secret, one with a word that the session knows too, for the sign beside that word may be its own (unjoined of
// edges.ts). It is masked, and learned only where it holds the known value: a piece beside that one may as well be plain
// words, and learned they would be masked in the next output of the same tool (Finding.isBeside). A piece ends where an
// ID begins or begins where one ends, and so it does in that next output: a known value that touches an ID leaves the
// IDs of its run out too.
function apartFromRuns(items: Item[], raw: string, steps: Steps): Item[] {
  const watched = items.filter((x) => outputAnswer(x.c, DEFAULT_OUTPUT_RULES) === 'watch')
  const signed = items.filter((x) => x.bySign), known = items.filter((x) => x.c.rule === KNOWN_RULE && !x.bySign)
  if (watched.length === 0 || signed.length + known.length === 0) return items
  const placesOf = (list: Item[]): Span[] => joined(list.map((x) => ({ start: x.cs, end: x.ce })))
  const places = placesOf(signed), tokens = placesOf(signed.filter((x) => x.c.rule !== KNOWN_RULE))
  const runs = joined(watched), runOf = (x: Item): Span => runs[firstAfter(runs, x.start)]!
  const ids = known.length === 0 ? [] : runs.flatMap((run) => idsIn(raw, run, steps))
  const taught = known.filter((x) => overlaps(places, x.start, x.end) || touches(ids, x, raw)).sort(byStart)
  const takenBy = (run: Span): Item | undefined => (overlaps(taught, run.start, run.end) ? taught[firstAfter(taught, run.start)] : undefined)
  const cut = new Set(watched.filter((x) => overlaps(places, x.start, x.end) || takenBy(runOf(x)) !== undefined))
  if (cut.size === 0) return items
  const isTaught = new Set(taught)
  const others = resolve(items.filter((x) => !x.bySign && !isTaught.has(x)), raw, steps)
  const masked = others.filter((f) => outputAnswer(f, DEFAULT_OUTPUT_RULES) === 'mask')
  return items.flatMap((x) => {
    if (!cut.has(x) || overlaps(masked, x.start, x.end)) return [x]
    const own = { ...x.c, start: x.start, end: x.end }, run = runOf(x), by = takenBy(run)
    const item = (c: Candidate, rank = x.rank): Item => ({ ...x, rank, c, start: c.start, end: c.end, cs: c.start, ce: c.end })
    if (by === undefined) return cutAround(own, places, raw).map((c) => item(c))
    if (!overlaps(ids, run.start, run.end)) return [x]
    const parts = cutAround(own, ids, raw)
    return [...cutAround(own, parts, raw).map((id) => item(id)), ...parts.flatMap((part) => {
      const rest = cutAround(part, tokens, raw)
      return rest.every((c) => isOnlyNames(raw.slice(c.start, c.end))) ? rest.map((c) => item(c)) : [item({ ...by.c, start: part.start, end: part.end, ...(overlaps(taught, part.start, part.end) ? {} : { isBeside: true as const }) }, by.rank)]
    })]
  })
}

// The IDs and hashes of 16 characters or more in a run: words of letters, digits and hyphens between signs or escapes, a
// hash with its algorithm in front. An escape ends in a letter or a digit, so the run is read twice: in %2F and an ID
// the word begins behind the F, and a % right before an ID is only a sign. The hex of a token is none, also where
// something is glued to the token and its rule finds no edge.
const SIGNS = new RegExp(SIGN_ESCAPE, 'g')
const ESCAPES = /\\u[0-9A-Fa-f]{4}|\\[nrt]|%[0-9A-Fa-f]{2}/g
const ID_WORD = /(?:sha(?:1|256|384|512):|md5:)?[a-z0-9][a-z0-9-]{14,}[a-z0-9]/gi
const TOKENS = new RegExp(PREFIX_RULES.map((r) => r.re.source.replace(TOKEN_START, '').replace(TOKEN_END, '')).join('|'), 'g')
function idsIn(raw: string, run: Span, steps: Steps): Span[] {
  steps.step(run.end - run.start)
  const text = raw.slice(run.start, run.end), at = (m: RegExpMatchArray): Span => ({ start: run.start + m.index!, end: run.start + m.index! + m[0].length })
  const wordsOf = (escapes: RegExp): Span[] => [...text.replace(escapes, (e) => ' '.repeat(e.length)).matchAll(ID_WORD)].filter((m) => isIdShape(m[0])).map(at)
  const words = joined([...wordsOf(SIGNS), ...wordsOf(ESCAPES)])
  if (words.length === 0) return words
  const tokens = [...text.matchAll(TOKENS)].map(at)
  return words.filter((w) => !isCovered(tokens, w))
}

// Whether nothing but blanks stands between a span and an ID beside it.
function touches(ids: readonly Span[], { start, end }: Span, raw: string): boolean {
  const k = firstAfter(ids, start), next = ids[k], last = ids[k - 1]
  return (next !== undefined && next.start >= end && raw.slice(end, next.start).trim() === '') || (last !== undefined && raw.slice(last.end, start).trim() === '')
}

// Whether a piece of a run says no more than what the values beside it are called: the signs a text is built of, the keys
// of a JSON text in their quotes, and before a : or an = the name of what is no secret (isIdName). Any other sign may be
// the first or the last one of a password.
const KEY = /(["'])(?<=[{,]\s*.)[\w.-]+\1\s*:/g
const NAME = /(?<![\w.-])([A-Za-z][\w.-]*)["'\x60]?\s*[:=]/g
const STRUCTURE = /^[\s"'\x60,;:=&?{}()[\]<>|/\\.-]*$/
function isOnlyNames(piece: string): boolean {
  return STRUCTURE.test(piece.replace(SIGNS, (e) => signAt(e, 0)).replace(KEY, '').replace(NAME, (all, name: string) => (isIdName(name) ? '' : all)))
}

// Spans by their place, the ones that overlap as one.
function joined(spans: readonly Span[]): Span[] {
  const out: Span[] = []
  for (const { start, end } of [...spans].sort(byStart)) {
    const last = out[out.length - 1]
    if (last !== undefined && start < last.end) last.end = Math.max(last.end, end)
    else out.push({ start, end })
  }
  return out
}

// ---------- overlaps ----------

type Group = { id: number; parent: number; c: Candidate; s: number; e: number; cs: number; ce: number }

// Candidates in order: lower rank, then the earlier start, then the longer span, then the
// order found. The first to claim a place is kept, and claims its cover. A later candidate
// whose every character lies inside the union of the kept covers is dropped. One that
// reaches outside all covers merges every kept finding it touches into one, whose span and
// cover grow to the union, transitively. A merged finding carries the labels of its
// best-ranked member, the earliest when ranks are equal: the one kept first.
// A candidate is one step, and so is each position it walks over, counted after its walk.
function resolve(items: Item[], raw: string, steps: Steps): Finding[] {
  if (items.length === 0) return []
  items.sort((a, b) => a.rank - b.rank || a.start - b.start || b.end - b.start - (a.end - a.start) || a.order - b.order)

  const owner = new Int32Array(raw.length).fill(-1) // group id of each claimed position
  const groups: Group[] = []
  const find = (g: number): number => {
    let r = g
    while (groups[r]!.parent !== r) r = groups[r]!.parent
    while (groups[g]!.parent !== r) {
      const next = groups[g]!.parent
      groups[g]!.parent = r
      g = next
    }
    return r
  }

  for (const x of items) {
    steps.step(1 + (x.end - x.start))
    const roots = new Set<number>()
    let free = false
    for (let i = x.start; i < x.end; i++) {
      const o = owner[i]!
      if (o < 0) free = true
      else roots.add(find(o))
    }
    if (roots.size === 0) {
      const id = groups.length
      groups.push({ id, parent: id, c: x.c, s: x.start, e: x.end, cs: x.cs, ce: x.ce })
      for (let i = x.cs; i < x.ce; i++) if (owner[i]! < 0) owner[i] = id
      steps.step(x.ce - x.cs)
      continue
    }
    if (!free) continue // inside the union of the kept covers
    // A loop, not Math.min(...roots): a text can make roots long, and a spread passes each root
    // as an argument on the stack.
    let winner = Infinity
    for (const r of roots) if (r < winner) winner = r
    const w = groups[winner]!
    w.s = Math.min(w.s, x.start)
    w.e = Math.max(w.e, x.end)
    w.cs = Math.min(w.cs, x.start)
    w.ce = Math.max(w.ce, x.end)
    steps.step(roots.size)
    for (const r of roots) {
      if (r === winner) continue
      const g = groups[r]!
      g.parent = winner
      w.s = Math.min(w.s, g.s)
      w.e = Math.max(w.e, g.e)
      w.cs = Math.min(w.cs, g.cs)
      w.ce = Math.max(w.ce, g.ce)
    }
    for (let i = x.start; i < x.end; i++) if (owner[i]! < 0) owner[i] = winner
  }

  // Sorted by start. Spans that still touch (a grown span reaching into a cover it did not
  // claim) are joined, and the joined finding keeps the labels of the one kept first.
  const kept = groups.filter((g) => g.parent === g.id).sort((a, b) => a.s - b.s)
  const out: Array<{ id: number; f: Finding }> = []
  for (const g of kept) {
    steps.step()
    const last = out[out.length - 1]
    if (last && g.s < last.f.end) {
      const end = Math.max(last.f.end, g.e)
      if (g.id < last.id) {
        const { cover: _cover, ...c } = g.c
        last.id = g.id
        last.f = { ...c, start: last.f.start, end, value: '' }
      } else last.f.end = end
      last.f.value = raw.slice(last.f.start, last.f.end)
      continue
    }
    const { cover: _cover, ...c } = g.c
    out.push({ id: g.id, f: { ...c, start: g.s, end: g.e, value: raw.slice(g.s, g.e) } })
  }
  return out.map((o) => o.f)
}

// ---------- what a finding hides ----------

// The resolver gives one finding to a place in which several rules found something, and two sorts of it
// hide what a surer rule found there: one with the labels of a known value, which rank first, and one
// that grew over more than that rule took. It must not be forgotten (Vault.surer), so such a finding says
// it (Finding.surer): the text of every candidate of such a rule in its place. That is asked of the final
// findings, so it holds whichever way the resolver came to them. A candidate is one step, and so is each
// finding it meets.
function withSurer(found: Finding[], items: readonly Item[], raw: string, steps: Steps): Finding[] {
  const told = new Map<Finding, Set<string>>()
  for (const { c, start, end } of items) {
    if (c.rule === KNOWN_RULE || c.tier === 'suspected') continue
    steps.step()
    for (let k = firstAfter(found, start); k < found.length && found[k]!.start < end; k++) {
      steps.step()
      const f = found[k]!
      // The finding of a surer rule says its own value. A candidate that reaches out of it lies in its
      // cover: a whole JWT, of which the signature alone is the secret. One that runs past both ends of a known
      // value is said by the findings at its own ends: a text over many known values would be kept for each of them.
      if (f.rule === KNOWN_RULE ? start < f.start && end > f.end : start < f.start || end > f.end || end - start === f.end - f.start) continue
      const texts = told.get(f)
      if (texts === undefined) told.set(f, new Set([raw.slice(start, end)]))
      else texts.add(raw.slice(start, end))
    }
  }
  return told.size === 0 ? found : found.map((f) => (told.has(f) ? { ...f, surer: [...told.get(f)!] } : f))
}

// Beside those texts stand the findings that such rules make of the text by themselves, for the session to learn
// (Finding.hidden): the longer one of two that meet, and never a whole JWT for its signature. One that lies inside
// a longer one is a find of its own rule and stands beside it: the password of an address behind --token=. A
// candidate is one step, and so is each finding it meets.
function withHidden(found: Finding[], items: readonly Item[], raw: string, steps: Steps): Finding[] {
  const hidden = found.map((f): Finding[] | undefined => (f.surer === undefined ? undefined : []))
  const tell = (h: Finding): void => {
    for (let k = firstAfter(found, h.start); k < found.length && found[k]!.start < h.end; k++) {
      steps.step()
      hidden[k]?.push(h)
    }
  }
  const surer = items.filter(({ c }) => c.rule !== KNOWN_RULE && c.tier !== 'suspected')
  const alone = resolve(surer, raw, steps)
  alone.forEach(tell)
  for (const { c, start, end } of surer) {
    steps.step()
    const { cover: _cover, ...labels } = c, a = alone[firstAfter(alone, start)]
    if (a !== undefined && a.start <= start && end <= a.end && end - start < a.end - a.start) tell({ ...labels, start, end, value: raw.slice(start, end) })
  }
  return found.map((f, k) => (hidden[k] === undefined ? f : { ...f, hidden: hidden[k] }))
}

// For the marks of the local model (hooks/model-marks.ts), which leave the masked form of a JWT whole too.
export { jwtHeadStart }
