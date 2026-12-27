// One pipeline per text: the two calls a door makes.
//
// THE DOOR'S CONTRACT. A door calls findIn(raw, door, policy, s, limits), awaits its ignore check
// (the fingerprints of "Not a secret", asynchronous, outside the engine, which also takes what was marked
// out of Finding.hidden, for the session learns the rest, and in a machine's text what the door only
// watches), and then ALWAYS calls
// applyMask(found, s, keep), also when found.findings is empty. That call is what masks a value
// another call fed in the gap, and what reserves the number of a pasted placeholder. keep[i]
// false drops found.findings[i]. Left out, every finding is kept.
//
// applyMask is one transaction: it numbers the kept findings, feeds the values that pass the feed
// rule to the session's known list under the name '#<n>', reads the text once more for known
// values when the known list changed since findIn, and masks it all in one pass. On any throw the
// values and names this call added leave the session again. So a value a rule found once is masked
// in every other place of the same text and of every later text, in plain, escaped, URL and base64
// form, under its first number. So is what a surer rule found inside a longer value that is masked as one: the
// password of a known user name and password. A value only the local model found is masked elsewhere only
// when it looks like a password by itself, and not like a name with a number in it (teachable.ts).
//
// THE RULES GO FIRST. What the rules find, teach and mask is worked out as if there were no model, and
// then the findings of the model fill the places that are left: a mark (rule MODEL_RULE), or a value
// that only marks taught the session. So a mark never takes, cuts or renames a mask of the rules, in
// its own text or in a later one. For this the session has two known lists: My secrets and what rules
// found, and apart from it what only marks taught.
//
// The session's values live in its Vault and its KnownValues, and in private maps here. None of
// them is reachable by enumeration or JSON. Nothing this module returns or throws holds a value, but
// for a Found (its raw text and findings) and SessionValues.listed(), which hooks/ignore.ts reads.
// No clock is read but through the limits a door gives.

import { isIdShape, isPublicByDesign } from './exclusions'
import { INDENT_MAX, KnownValues, type KnownHit } from './known'
import { aside, checkTime, ScanOverrun, Steps, type ScanLimits } from './limits'
import { checkFindings, mask, Vault, type FirstLabels } from './mask'
import { asMeant, scanCopy } from './normalize'
import { isPlaceholderNumber, placeholder, placeholdersIn } from './placeholder'
import { keyFindings, structuralFindings } from './rules-structural'
import { isPartlyScanned, KNOWN_ONLY, KNOWN_RULE, scanWith, SOURCES, type Source } from './scan'
import { byStart, firstAfter, isCovered, isWider, overlaps, type Span } from './spans'
import { FED_MIN, isNumberedName, teachable } from './teachable'
import type { Door, Finding, Tier } from './types'
import { isPlaceholder } from './values'

// They live in teachable.ts, and the join of the marks (hooks/model-marks.ts) asks this module for them.
export { isFileName, isMixed, teachable } from './teachable'

// ---------- policies ----------

export type Policy = { readonly id: 'typed' | 'strong' | 'certain' | 'exact' | 'keys' | 'output'; readonly tiers: readonly Tier[]; readonly patterns: boolean }

export const TYPED: Policy = Object.freeze({ id: 'typed', tiers: Object.freeze(['certain', 'likely', 'suspected'] as Tier[]), patterns: true })
export const STRONG: Policy = Object.freeze({ id: 'strong', tiers: Object.freeze(['certain', 'likely'] as Tier[]), patterns: true })
export const CERTAIN: Policy = Object.freeze({ id: 'certain', tiers: Object.freeze(['certain'] as Tier[]), patterns: true })
export const EXACT: Policy = Object.freeze({ id: 'exact', tiers: Object.freeze(['certain'] as Tier[]), patterns: false })
// The rows a machine wrote: the known values and a private key, plain or wrapped in base64
// (keyFindings of rules-structural.ts). A plain block counts only when it is a real key: its
// BEGIN line names a private key, a Cloudflare Tunnel cert or an OpenVPN static key, and its span
// is base64 and nothing else. No JWT and no tunnel token. The key source reads the whole text, as
// the known values do, so its outcome is never partly and no partly event is due.
export const KEYS: Policy = Object.freeze({ id: 'keys', tiers: Object.freeze(['certain'] as Tier[]), patterns: true })
// The rows a machine wrote, read by every rule: findings of all three tiers. A private key comes
// from the key source of KEYS only (the narrow rule, on the whole text), the structural source
// gives the JWT signature and the tunnel token. Which finding is masked is the door's call
// (outputAnswer of output.ts). The pattern rules see the first PATTERN_LIMIT characters, so a
// longer text is partly read, as under TYPED.
export const OUTPUT: Policy = Object.freeze({ id: 'output', tiers: Object.freeze(['certain', 'likely', 'suspected'] as Tier[]), patterns: true })

// The raw starts of a private key: a PEM line, and the base64 of the same characters.
const KEY_MARKERS = ['-----BEGIN ', 'LS0tLS1CRUdJTi']

// Whether the raw text holds a key marker. A marker broken by an invisible character is missed.
export function holdsKeyMarker(text: string): boolean {
  return KEY_MARKERS.some((m) => text.includes(m))
}

// The sources of each tier, by id: known values, prefix tokens and structural shapes give certain
// findings, the slot and the cookie and query sources likely ones, the keyword source suspected
// ones. A policy runs the sources of its tiers, and the known values always.
const CERTAIN_IDS = new Set(['known', 'prefix', 'structural'])
const STRONG_IDS = new Set([...CERTAIN_IDS, 'slot', 'cookie-query'])
const pick = (ids: Set<string>): Source[] => SOURCES.filter((x) => x.id !== undefined && ids.has(x.id))
const STRONG_SOURCES = pick(STRONG_IDS)
const CERTAIN_SOURCES = pick(CERTAIN_IDS)

// The key source: the whole scan copy, not only its first PATTERN_LIMIT characters, so a key
// after the first megabyte is found and one across it is masked whole. The row's deadline and
// HARD_LIMIT bound it.
const KEY_SOURCE: Source = { run: keyFindings, whole: true, id: 'structural' }
const KEY_SOURCES: Source[] = [...KNOWN_ONLY, KEY_SOURCE]

// The private key rules of structuralFindings. Under OUTPUT the key source gives these.
const KEY_RULES = new Set(['private-key-block', 'private-key-wrapped'])
const sourceOf = (id: string): Source => SOURCES.find((x) => x.id === id)!

// OUTPUT: the known values, the prefix tokens, the key source, the structural source without its
// private key candidates, the slot, the cookie and query and the keyword sources, in this order.
const OUTPUT_SOURCES: Source[] = [
  sourceOf('known'),
  sourceOf('prefix'),
  KEY_SOURCE,
  { run: (text, ctx) => structuralFindings(text, ctx).filter((c) => !KEY_RULES.has(c.rule)), id: 'structural' },
  sourceOf('slot'),
  sourceOf('cookie-query'),
  sourceOf('keyword'),
]

function sourcesOf(policy: Policy): Source[] {
  if (policy.id === 'keys') return KEY_SOURCES
  if (policy.id === 'output') return OUTPUT_SOURCES
  if (!policy.patterns) return KNOWN_ONLY
  if (policy.tiers.includes('suspected')) return SOURCES
  if (policy.tiers.includes('likely')) return STRONG_SOURCES
  return CERTAIN_SOURCES
}

// ---------- the session's values ----------

// Names in the known list for values masked so far: '#' and the number. A value that was learned and not
// masked yet has no number, and its key in the vault stands there, which is below zero (Vault.keyFor).
const FED_NAME = /^#(-?[1-9]\d*)$/
const fedName = (n: number): string => `#${n}`

function fedNumber(name: string | undefined): number | undefined {
  const m = name === undefined ? null : FED_NAME.exec(name)
  if (m === null) return undefined
  const n = Number(m[1])
  return isPlaceholderNumber(Math.abs(n)) && String(n) === m[1] ? n : undefined
}

// The fed '#<n>' names the two known lists keep together. Past it the oldest leaves its list (its value
// stays in the vault), so the cost of a session does not grow without end. What only marks of the
// local model taught goes first, and of that what they found in a person's text goes last, for tools bring a
// hundred times more of it. A number fed from, or found again in, a person's text (a call under
// TYPED) leaves last: the oldest number of any other text goes before it, and a person's number only
// when no other is left. So tool output, which may print hundreds of new values, cannot push a value
// the owner typed off the list, and no number of marks can push off a value that a rule found. A value learned
// from a person's text and not masked yet stays longer than any of a tool's and goes before a person's number,
// so no burst of such values pushes off one that was masked. One that a rule found by itself and that gave way to a
// longer hit (byRule) counts as a number.
export const FED_CAP = 500

// rules: the known list of the rules, My secrets under their own names and what rules found under
// '#<n>'. marks: the known list of the model, what only its marks taught, under '#<n>'. A number is on
// one of the two at most.
// mine: the My secrets set, name to value. fed: the numbers on the rules' list as '#<n>', oldest
// first, and the keys of values that were only learned. marked: the numbers on the list of marks, in the same
// order. epoch: the change counter of both lists. byMarks: how many of these changes only marks made. released: the
// newest RELEASED_KEPT releases, number to value and labels, for an Undo. Kept outside the instance, so nothing that
// walks the object reaches a value.
// isPersons: the number was a person's (typed or listedTyped) when it was released, so an Undo
// makes it a person's again. isByModel: it was the local model's alone (byModel), so an Undo asks
// teachable again.
type Released = { value: string; slug: string; type: string; first?: FirstLabels; isPersons: boolean; isByModel: boolean }
// listed: the numbers a My secrets value was masked under, and the keys of those that were only learned. Such a value
// is not fed as '#<n>' while its name holds it, so setMine feeds it when the name leaves. typed: the numbers of fed that were
// fed from, or found again in, a person's text: the trim drops them last (FED_CAP). A number that
// leaves fed leaves typed too. listedTyped: the numbers of listed that were found in a person's
// text, not fed when they were marked (a number may be fed later): when the name leaves and setMine
// feeds one, it is a person's (typed). Every setMine reads it too, for a listed number that is also
// fed, and makes that number a person's (typed). A number that leaves listed leaves listedTyped too.
// markedTyped: the numbers of marked whose value stood in a person's text.
// byModel: the numbers that only marks of the local model (MODEL_RULE) found so far. The first
// finding of a rule, or of My secrets, takes a number off it for good and gives it its own labels.
// byRule: the keys of fed whose value a rule found by itself, before a longer hit took its place (dropUnused).
type Inner = {
  rules: KnownValues; marks: KnownValues; mine: Map<string, string>; fed: Set<number>; typed: Set<number>; byRule: Set<number>; listed: Set<number>; listedTyped: Set<number>
  marked: Set<number>; markedTyped: Set<number>; byModel: Set<number>; epoch: number; byMarks: number; released: Map<number, Released>
}

// n leaves the fed numbers, and the person's numbers and the keys of byRule with them.
function unfeed(inner: Inner, n: number): void {
  for (const list of [inner.fed, inner.typed, inner.byRule]) list.delete(n)
}

// n leaves the list of marks.
function unmark(inner: Inner, n: number): void {
  if (inner.marked.delete(n)) inner.marks.remove(fedName(n))
  inner.markedTyped.delete(n)
}

// n leaves the listed numbers, and the person's listed numbers with them.
function unlist(inner: Inner, n: number): void {
  inner.listed.delete(n)
  inner.listedTyped.delete(n)
}

// How many releases are kept for an Undo, the oldest let go past it.
export const RELEASED_KEPT = 50
const INNER = new WeakMap<SessionValues, Inner>()

function innerOf(s: SessionValues): Inner {
  const inner = INNER.get(s)
  if (inner === undefined) throw new TypeError('Shield pipeline: not a SessionValues')
  return inner
}

// Both known lists of a session as one, for a door that asks whether anything is known, or whether a
// text is a known value. What is added here goes on the rules' list, and a hit of that list wins.
class SessionKnown extends KnownValues {
  readonly #rules: KnownValues
  readonly #marks: KnownValues
  constructor(rules: KnownValues, marks: KnownValues) {
    super()
    this.#rules = rules
    this.#marks = marks
  }

  override add(name: string, value: string): boolean {
    return this.#rules.add(name, value)
  }

  override remove(name: string): boolean {
    const isRules = this.#rules.remove(name)
    return this.#marks.remove(name) || isRules
  }

  override clear(): void {
    this.#rules.clear()
    this.#marks.clear()
  }

  override get size(): number {
    return this.#rules.size + this.#marks.size
  }

  override names(): string[] {
    return [...new Set([...this.#rules.names(), ...this.#marks.names()])]
  }

  override overran(): string[] {
    return [...this.#rules.overran(), ...this.#marks.overran()]
  }

  override find(text: string, limits?: ScanLimits): KnownHit[] {
    const hits = this.#rules.find(text, limits), marked = this.#marks.find(text, limits)
    return marked.length === 0 ? hits : [...hits, ...marked.filter((h) => !overlaps(hits, h.start, h.end))].sort(byStart)
  }
}

export class SessionValues {
  readonly vault: Vault
  // My secrets under their own names, and the values masked so far under '#<n>'.
  readonly known: KnownValues

  // firstNumber: the first number to hand out (the conversation's next number).
  constructor(firstNumber: number) {
    this.vault = new Vault(firstNumber)
    const rules = new KnownValues(), marks = new KnownValues()
    this.known = new SessionKnown(rules, marks)
    INNER.set(this, {
      rules, marks, mine: new Map(), fed: new Set(), typed: new Set(), byRule: new Set(), listed: new Set(), listedTyped: new Set(), marked: new Set(), markedTyped: new Set(), byModel: new Set(), epoch: 0, byMarks: 0, released: new Map(),
    })
  }

  // Goes up by one whenever the known list changes: a feed, setMine, a release.
  get epoch(): number {
    return innerOf(this).epoch
  }

  // The same, but for what only marks of the local model taught.
  get rulesEpoch(): number {
    const { epoch, byMarks } = innerOf(this)
    return epoch - byMarks
  }

  // Replaces the whole earlier My secrets set. A name no longer listed leaves the known list.
  // Never touches a '#<n>' entry. Refused: a name that is not a non-empty string, a name that
  // starts with '#', a name listed twice (the second), and a value KnownValues refuses (under 8
  // characters, a template or placeholder). Returns names only.
  //
  // The list of loaded names the pane shows is this answer, not known.names(): KnownValues keeps
  // one entry per stored value under the name it was first given, so a value already on the list
  // as '#<n>' keeps that name, and a second call with the same list can rename nothing back.
  setMine(entries: readonly { name: string; value: string }[]): { added: string[]; refused: string[] } {
    const inner = innerOf(this), { rules } = inner
    inner.epoch++ // first, so even a call that throws on its argument moves it
    for (const name of inner.mine.keys()) rules.remove(name)
    inner.mine.clear()
    // A '#<n>' given while a My secrets name held the same value was stored under that name.
    // With the name gone it is given again under its own.
    const names = new Set(rules.names())
    for (const n of inner.fed) {
      const value = this.vault.valueOf(n)
      if (value !== undefined && !names.has(fedName(n))) rules.add(fedName(n), value)
    }
    const added: string[] = [], refused: string[] = []
    for (const e of entries) {
      const name = e?.name, value = e?.value
      // What was learned of a value goes by its name here, and by its key again when the name leaves (listed), as a
      // number does. So the vault holds the key meanwhile, and a text on its way that bears it is masked as ever.
      const k = typeof value === 'string' ? this.vault.keyOf(value) ?? 0 : 0
      if (inner.fed.has(k)) inner.listed.add(k)
      if (inner.typed.has(k)) inner.listedTyped.add(k)
      rules.remove(fedName(k))
      unfeed(inner, k)
      unmark(inner, k)
      const ok = typeof name === 'string' && name.length > 0 && !name.startsWith('#') && !inner.mine.has(name) && typeof value === 'string' && rules.add(name, value)
      if (!ok) {
        refused.push(typeof name === 'string' ? name : '')
        continue
      }
      inner.mine.set(name, value)
      added.push(name)
    }
    // A value masked under a number while a name held it, whose name left the list: it goes on
    // the known list as '#<n>' by the feed rule, so a later text still matches it, and as a
    // person's when a person's text held it while it was listed. A value the new list holds stays
    // under its name.
    const listedNow = new Set(inner.mine.values())
    for (const n of inner.listed) {
      const value = this.vault.valueOf(n)
      if (value === undefined || inner.fed.has(n)) {
        if (value !== undefined && inner.listedTyped.has(n)) inner.typed.add(n)
        unlist(inner, n)
        continue
      }
      if (listedNow.has(value)) continue
      const isPersons = inner.listedTyped.has(n)
      unlist(inner, n)
      if (!feeds({ rule: KNOWN_RULE, tier: 'certain' } as Finding, value) || !rules.add(fedName(n), value)) continue
      inner.fed.add(n)
      unmark(inner, n)
      if (isPersons) inner.typed.add(n)
    }
    return { added, refused }
  }

  // Not a secret: the value of n leaves the vault and the known list, and so does every My
  // secrets name that holds it (the loader may list it again, the door's ignore list handles
  // that). The number is never handed out again. The value and its labels are kept in the private
  // store for an Undo (unrelease).
  release(n: number): void {
    const inner = innerOf(this)
    const value = this.vault.valueOf(n)
    if (value === undefined) return
    const e = this.vault.entry(n)!, isByModel = inner.byModel.has(n)
    inner.released.delete(n)
    inner.released.set(n, { value, slug: e.slug, type: e.type, first: e.first, isPersons: inner.typed.has(n) || inner.listedTyped.has(n) || (isByModel && inner.markedTyped.has(n)), isByModel })
    for (const k of inner.released.keys()) {
      if (inner.released.size <= RELEASED_KEPT) break
      inner.released.delete(k)
      this.vault.letGo(k)
    }
    // its number, and its key where it was learned too
    for (const x of [n, this.vault.keyOf(value) ?? 0]) {
      this.known.remove(fedName(x))
      unfeed(inner, x)
      unlist(inner, x)
      unmark(inner, x)
      inner.byModel.delete(x)
      this.vault.forget(x)
    }
    for (const [name, v] of inner.mine) {
      if (v !== value) continue
      this.known.remove(name)
      inner.mine.delete(name)
    }
    inner.epoch++
  }

  // Undo of release(n): the value goes back under n and onto the known list as '#<n>' by the feed
  // rule of applyMask, a person's again when it was one when released, and the epoch moves. A value
  // only the local model had found is judged as its mark again: a word stays off the known list.
  // When the value is held under another number by now it is masked already. One that a rule had found,
  // and only a mark found again, is the rules' again under that number. False when nothing is kept for
  // n, and when nothing changed. The kept copy is dropped.
  unrelease(released: number): boolean {
    const inner = innerOf(this)
    const r = inner.released.get(released)
    if (r === undefined) return false
    inner.released.delete(released)
    let n = released
    if (!this.vault.putBack(n, r.value, r.slug, r.type, r.first)) {
      if (r.isByModel) return false
      n = this.vault.numberFor(r.value, r.slug, r.type, r.first)
      if (!inner.byModel.delete(n)) return false
      this.vault.relabel(n, r.slug, r.type, r.first)
      unmark(inner, n)
    }
    if (r.isByModel) inner.byModel.add(n)
    const f = { rule: r.isByModel ? MODEL_RULE : r.slug === 'jwt-signature' ? 'jwt' : 'known', tier: r.first?.tier ?? 'certain' } as Finding
    if (feeds(f, r.value) && (r.isByModel ? inner.marks : inner.rules).add(fedName(n), r.value)) {
      if (r.isByModel) inner.marked.add(n)
      else inner.fed.add(n)
      if (r.isPersons) (r.isByModel ? inner.markedTyped : inner.typed).add(n)
    }
    inner.epoch++
    return true
  }

  isHeld(n: number): boolean {
    return this.vault.valueOf(n) !== undefined
  }

  // What surer rules found in this session (Vault.surerTexts), but for the values he marked Not a secret, as far as
  // they are kept for an Undo: his word on a password counts also where it stands in a longer value.
  surerTexts(): string[] {
    const held = new Set(this.vault.entries().map((e) => this.vault.valueOf(e.n)))
    const gone = new Set([...innerOf(this).released.values()].map((r) => r.value).filter((v) => !held.has(v)))
    return this.vault.surerTexts().filter((t) => !gone.has(t))
  }

  // The values of My secrets now. The known list cannot say: a value masked before it was listed
  // stays there under '#<n>'.
  listed(): string[] {
    return [...innerOf(this).mine.values()]
  }
}

// ---------- is this text that value ----------

// Whether text is the base64 or base64url of exactly the UTF-8 bytes of value (a line break of
// the value as LF or CRLF).
function decodesTo(text: string, value: string): boolean {
  if (text.length > 4 * value.length + 8 || !/^[A-Za-z0-9+/_-]+={0,2}$/.test(text)) return false
  let b = text.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '')
  if (b.length % 4 === 1) return false
  b += '='.repeat((4 - (b.length % 4)) % 4)
  let decoded: string
  try {
    const bin = atob(b)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i)
    decoded = new TextDecoder().decode(bytes)
    // Bytes that are not UTF-8 decode to replacement characters and do not encode back.
    const back = new TextEncoder().encode(decoded)
    if (back.length !== bytes.length || back.some((x, i) => x !== bytes[i])) return false
  } catch {
    return false
  }
  return decoded === value || decoded.replace(/\r\n/g, '\n') === value.replace(/\r\n/g, '\n')
}

// The longest text one encoding of value can take: 12 characters per character (a percent or
// unicode escape of a code point outside the BMP), and after each line break a marker and the
// indentation the matcher takes.
function longestEncoding(value: string): number {
  let breaks = 0
  for (let i = value.indexOf('\n'); i !== -1; i = value.indexOf('\n', i + 1)) breaks++
  return 12 * value.length + breaks * (2 + INDENT_MAX) + 8
}

// Tells, for one call, whether a known hit's text IS a held value in one encoding: the value
// itself, also as Markdown writes it, its base64 (decoded and compared), or its escaped or URL-encoded form (the
// known-values matcher with that value alone, one whole hit). A hit that holds more, a merge of two values, or
// a copy that differs by an invisible character is not.
class Judge {
  readonly #limits: ScanLimits | undefined
  readonly #single = new Map<string, KnownValues | null>()
  constructor(limits: ScanLimits | undefined) {
    this.#limits = limits
  }

  isValue(text: string, held: string): boolean {
    // a value with a backslash of its own before an underscore has two there in JSON
    if (text === held || asMeant(text) === held || text.replaceAll('\\\\', '\\') === held) return true
    // A hit longer than the longest encoding of the value holds more: no walk.
    if (text.length > longestEncoding(held)) return false
    if (decodesTo(text, held)) return true
    let k = this.#single.get(held)
    if (k === undefined) {
      k = new KnownValues()
      if (!k.add('v', held)) k = null
      this.#single.set(held, k)
    }
    if (k === null) return false
    const copy = scanCopy(text).text
    const hits = k.find(copy, this.#limits)
    return hits.length === 1 && hits[0]!.start === 0 && hits[0]!.end === copy.length && (hits[0]!.encoding === 'escaped' || hits[0]!.encoding === 'url')
  }
}

// What the session may learn from a finding that hides surer finds (Finding.hidden): each of them. held: the value
// whose hit f is, else its own. Where f writes that value in another form, a lesson is what the value says in its
// place: a rule may read a password percent-encoded, and a Basic header holds it behind the user name and a
// colon, the two together in base64.
function lessonsOf(f: Finding, held: string, judge: Judge, steps: Steps): Finding[] {
  return f.hidden!.map((h) => {
    steps.step()
    const part = held.slice(h.start - f.start, held.length - (f.end - h.end))
    return { ...h, value: h.value === part ? part : decodesTo(h.value, held) ? held.slice(held.indexOf(':') + 1) : judge.isValue(h.value, part) ? part : h.value }
  })
}

export const FED_REASON = 'matches a value masked earlier in this session'

// A finding with the labels of n's first finding: slug, type, tier, notify, and the reason of a value
// masked earlier. Unchanged when the vault does not hold n.
function withFirstLabels(f: Finding, n: number | undefined, s: SessionValues): Finding {
  const e = n === undefined ? undefined : s.vault.entry(n)
  if (e === undefined) return f
  return { ...f, slug: e.slug, type: e.type, tier: e.first?.tier ?? 'certain', notify: e.first?.notify ?? true, reason: FED_REASON }
}

// ---------- the model around the rules ----------

// The findings of the model around other places, which are sorted and apart: one that touches none is
// the same object, and of the others each piece that holds a letter or a digit is left.
const WORDY = /[\p{L}\p{Nd}]/u
function around(raw: string, marks: readonly Finding[], places: readonly Span[]): Finding[] {
  if (places.length === 0) return [...marks]
  const out: Finding[] = []
  for (const f of marks) {
    let k = firstAfter(places, f.start), from = f.start
    if (k === places.length || places[k]!.start >= f.end) {
      out.push(f)
      continue
    }
    const { n: _n, ...rest } = f
    const keep = (start: number, end: number): void => {
      const value = raw.slice(start, end)
      if (WORDY.test(value)) out.push({ ...rest, start, end, value })
    }
    for (; k < places.length && places[k]!.start < f.end; k++) {
      if (from < places[k]!.start) keep(from, places[k]!.start)
      from = places[k]!.end
    }
    if (from < f.end) keep(from, f.end)
  }
  return out
}

// ---------- the step budget ----------

// Reads the names whose value passed its step budget in the last find of a known list, the rules' or
// that of marks (known.ts). A My secrets name throws ScanOverrun in known-budget before anything
// changes: a listed secret is never skipped in silence. Each '#<n>' name leaves the list for good (its
// value stays in the vault) and the epoch moves. True when a name left.
function settleOverrun(inner: Inner, list: KnownValues): boolean {
  const names = list.overran()
  if (names.length === 0) return false
  if (names.some((name) => fedNumber(name) === undefined)) throw new ScanOverrun('known-budget')
  for (const name of names) {
    list.remove(name)
    if (list === inner.marks) unmark(inner, fedNumber(name)!)
    else unfeed(inner, fedNumber(name)!)
  }
  inner.epoch++
  return true
}

// ---------- findIn ----------

export type Found = {
  readonly raw: string
  readonly door: Door
  readonly policy: Policy
  readonly findings: readonly Finding[] // final, sorted, apart
  readonly limits: ScanLimits | undefined
  readonly epoch: number // the session's change counter when the scan ran
  // The numbers the list of marks had a hit for in raw. Until applyMask a rule can find such a value in
  // another text, and its hit here is the model's all the same: the rules did not find it here.
  readonly marked: ReadonlySet<number>
  // What marks of the model found in the place of values that the rules know. It masks nothing there, and the
  // session may learn it (applyMask). The door that joined the marks gives it.
  readonly lessons?: readonly Finding[]
}

// The final findings of raw for a door under a policy. Only the sources of the policy's tiers run,
// and a finding of another tier is dropped. A known hit named '#<n>' carries the labels of n's
// first finding, and n when its text is n's value in one encoding. A '#<n>' hit that overlaps a
// well-formed placeholder is dropped. Last come the values that only marks taught, in what the rules
// left (withMarked). The vault is not changed. A known list changes in one case only: a '#<n>' value
// that passed its step budget on this text leaves it (settleOverrun), and a My secrets value that did
// throws ScanOverrun. ScanOverrun and TooLarge reach the caller. What a finding hides is given as the session
// would learn it (lessonsOf), so that the ignore check asks about that. Neither the list of marks nor the
// lessons have a part in the time of the rules (aside of limits.ts).
export function findIn(raw: string, door: Door, policy: Policy, s: SessionValues, limits?: ScanLimits): Found {
  const inner = innerOf(s)
  let opaque: Span[] | undefined
  const named = (judge: Judge) => (f: Finding): Finding[] => {
    const n = fedNumber(f.known)
    if (n === undefined) return [f]
    opaque ??= placeholdersIn(raw)
    if (overlaps(opaque, f.start, f.end)) return []
    const g = withFirstLabels(f, n, s)
    const held = s.vault.valueOf(n)
    return [n > 0 && held !== undefined && judge.isValue(g.value, held) ? { ...g, n } : g]
  }
  const scanned = scanWith(raw, { door, known: inner.rules, limits }, sourcesOf(policy))
  settleOverrun(inner, inner.rules)
  const marked = new Set<number>()
  let findings = scanned.filter((f) => policy.tiers.includes(f.tier)).flatMap(named(new Judge(limits)))
  if (inner.marks.size > 0) {
    // past its share of the time no value of that list stands here, and the rules' findings go on alone
    const [hits, its] = aside(limits, (own): Finding[][] => {
      const hits = scanWith(raw, { door, known: inner.marks, limits: own }, KNOWN_ONLY)
      settleOverrun(inner, inner.marks)
      return [hits, hits.flatMap(named(new Judge(own)))]
    }, () => [[], []])
    for (const h of hits!) marked.add(fedNumber(h.known)!)
    findings = withMarked(raw, findings, its!)
  }
  // and past its share a text teaches nothing beside its masks
  const heldBy = (f: Finding): string => inner.mine.get(f.known ?? '') ?? s.vault.valueOf(fedNumber(f.known) ?? 0) ?? f.value
  if (findings.some((f) => f.hidden !== undefined)) {
    findings = aside(limits, (own) => {
      const its = new Judge(own), steps = new Steps(own, 'known')
      return findings.map((f) => (f.hidden === undefined ? f : { ...f, hidden: lessonsOf(f, heldBy(f), its, steps) }))
    }, () => findings.map((f) => (f.hidden === undefined ? f : { ...f, hidden: undefined })))
  }
  return Object.freeze({ raw, door, policy, findings: Object.freeze(findings), limits, epoch: inner.epoch, marked })
}

// The rules' findings and the hits of the values that only marks taught, as one list. Every finding of the
// rules stays in it, and of a hit what they left is a finding (around). Which of them masks is the door's
// call: where it takes one out of the list, applyMask masks the hit that stood under it. The finding says that
// one stood there, and a hit says what it is (isTaught): to a door that lets go of what is new alone it is not
// new (app-note.ts), and beside a kind that is off it is nothing surer (ignore.ts). A value that the rules know
// is none of it, whatever stands inside it.
function withMarked(raw: string, rules: readonly Finding[], hits: readonly Finding[]): Finding[] {
  if (hits.length === 0) return [...rules]
  const out = rules.map((f): Finding => (f.known === undefined && overlaps(hits, f.start, f.end) ? { ...f, isTaught: true } : f))
  return [...out, ...around(raw, hits, out).map((h): Finding => ({ ...h, isTaught: true }))].sort(byStart)
}

// The name on a known list that a finding is a hit of.
const nameOf = (f: Finding): string | undefined => (f.rule === KNOWN_RULE ? f.known : undefined)

// ---------- applyMask ----------

export type Masked = { n: number; slug: string; type: string; tier: Tier; rule: string; notify: boolean; reason: string; length: number; isNew: boolean; at: number }
// isSelfTaught: a value that the text itself taught, and that no rule masks there by itself, is masked at another place of it.
// Around that place the next scan can find more, for it knows the value (a longer password with the value inside). So a
// door that has more texts behind this one reads it again.
export type MaskOutcome = { text: string; masked: Masked[]; isPartly: boolean; isSelfTaught?: true }

export const FED_MAX = 4096
const UNIT_MAX = 64
const DISTINCT_MIN = 8

// Whether v is one unit of at most UNIT_MAX characters repeated, two times or more.
function isRepeatedUnit(v: string): boolean {
  for (let p = 1; p <= UNIT_MAX && 2 * p <= v.length; p++) {
    let i = p
    while (i < v.length && v.charCodeAt(i) === v.charCodeAt(i - p)) i++
    if (i === v.length) return true
  }
  return false
}

// The rule id of a finding the local model made alone (model-marks.ts). It lives here, because the
// feed asks for it and the engine imports nothing from outside its folder.
export const MODEL_RULE = 'model-mark'

// Whether value goes on the known list, judged by one finding of it: 8 to FED_MAX characters, not
// the signature of a JWT (rule jwt: short-lived, and the structural rule finds every JWT), not a piece
// of a run that is masked for the known value beside it alone (isBeside), not a
// suspected value of ID shape (a keyword rule that took an ID), not a mark of the local model whose
// value is not teachable or is a name with a number in it (asked of no other rule), not a short unit
// repeated, at least DISTINCT_MIN distinct characters when longer than UNIT_MAX, and no piece of
// Shield's own placeholder. A long repeating value would make every later scan walk it from every place.
export function feeds(f: Pick<Finding, 'rule' | 'tier' | 'isBeside'>, value: string): boolean {
  if (value.length < FED_MIN || value.length > FED_MAX || f.rule === 'jwt' || f.isBeside === true) return false
  if (f.tier === 'suspected' && isIdShape(value)) return false
  if (f.rule === MODEL_RULE && (!teachable(value) || isNumberedName(value))) return false
  if (value.includes('<SECRET:')) return false
  // The two pre-filters of a long value. A short doubled password is fed: its walk is short, and
  // the step budget of the known list bounds every walk anyway.
  return value.length <= UNIT_MAX || (!isRepeatedUnit(value) && new Set(value).size >= DISTINCT_MIN)
}

type Numbered = Finding & { n: number }

// One call of applyMask: its text, the session, and all that the call changed there, so that one step takes it back
// (takeBack). Of the findings it knows nothing, so what is asked of it is the same for the rules and for the model.
class Call {
  readonly s: SessionValues
  readonly inner: Inner
  readonly vault: Vault
  readonly raw: string
  readonly door: Door
  readonly limits: ScanLimits | undefined
  readonly #isTyped: boolean
  // the change counter when the text was scanned, and what the session held before the call
  readonly #scanned: number
  readonly #epoch: number
  readonly #byMarks: number
  readonly #next: number
  readonly #key: number
  // the numbers this call put on the rules' list and on the list of marks
  fed: number[] = []
  readonly marked: number[] = []
  // the numbers it made a person's, fed (typed), listed (listedTyped) or taught by marks (markedTyped): only a call
  // under TYPED makes any
  readonly #typed: number[] = []
  readonly #listedTyped: number[] = []
  readonly #markedTyped: number[] = []
  // the numbers it gave the labels of a rule, with the entry they had
  readonly #renamed = new Map<number, NonNullable<ReturnType<Vault['entry']>>>()
  // the numbers of My secrets values in this text: their names hold them, so they are not fed
  readonly #mine = new Set<number>()
  // whether a value passed its step budget in a second reading, so it left its list for good
  #isOver = false

  constructor({ raw, door, limits, policy, epoch }: Found, s: SessionValues) {
    this.s = s
    this.inner = innerOf(s)
    this.vault = s.vault
    this.raw = raw
    this.door = door
    this.limits = limits
    this.#isTyped = policy.id === 'typed'
    this.#scanned = epoch
    this.#epoch = this.inner.epoch
    this.#byMarks = this.inner.byMarks
    this.#next = s.vault.next
    this.#key = s.vault.lastKey
  }

  // Whether n was given in this call.
  isNew(n: number): boolean {
    return n >= this.#next
  }

  // Whether a known list changed since the text was scanned, by another call or by this one.
  get hasMoved(): boolean {
    return this.inner.epoch !== this.#scanned
  }

  // A number that only marks had found, or a key that only they had taught, takes the labels of the rule that finds
  // it now.
  nameBy(f: Finding, n: number): void {
    const { inner, vault } = this
    if (this.#renamed.has(n) || !(n < 0 ? inner.marked : inner.byModel).has(n)) return
    this.#renamed.set(n, vault.entry(n)!)
    vault.relabel(n, f.slug, f.type, { tier: f.tier, notify: f.notify })
  }

  // The number of a finding's text, or of the value it stands for. Its key takes the labels too: the value goes on
  // under it when the find gives way (dropUnused).
  #own(f: Finding, isRules: boolean, value = asMeant(f.value)): number {
    const n = this.vault.numberFor(value, f.slug, f.type, { tier: f.tier, notify: f.notify })
    if (isRules) for (const x of [n, this.keyOf(n)]) this.nameBy(f, x)
    return n
  }

  // isRules: a rule found f, or its list did.
  numberOf(f: Finding, isRules: boolean, judge: Judge): number {
    const { inner, vault } = this, name = nameOf(f), k = fedNumber(name)
    if (k !== undefined) {
      // Judged again, so a Found made by hand cannot give k to another text. A plain copy is
      // one comparison.
      const held = f.n === undefined || f.n === k ? vault.valueOf(k) : undefined
      return held === undefined || !judge.isValue(f.value, held) ? this.#own(f, isRules) : k > 0 ? k : this.#own(f, isRules, held)
    }
    if (f.n !== undefined) return asMeant(f.value) === vault.valueOf(f.n) ? f.n : this.#own(f, isRules)
    const mine = name === undefined ? undefined : inner.mine.get(name)
    if (mine === undefined || !judge.isValue(f.value, mine)) return this.#own(f, isRules)
    const n = this.#own(f, isRules, mine)
    this.#mine.add(n)
    inner.listed.add(n)
    return n
  }

  // What was found in the place of a finding that is masked as one is learned as if it had stood there alone: by the
  // number the vault has it under, or by a key below zero until it is masked. Not learned: what feeds does not
  // take, a value of ID shape whoever found it, a stand-in and a public value, which a rule may have read in
  // another form, one of My secrets, for its name holds it, and one marked Not a secret. One call learns at most
  // FED_CAP values, the last ones.
  learn(hidden: readonly Finding[]): Numbered[] {
    const { mine, released } = this.inner, settled = new Set([...mine.values(), ...[...released.values()].map((r) => r.value)])
    const lessons = new Map<string, Finding>()
    for (const h of hidden) {
      const value = asMeant(h.value)
      if (lessons.has(value) || settled.has(value) || isIdShape(value) || isPlaceholder(value) || isPublicByDesign(value) || !feeds(h, value)) continue
      lessons.set(value, { ...h, value })
    }
    return [...lessons.values()].slice(-FED_CAP).map((h) => ({ ...h, n: this.vault.keyFor(h.value, h.slug, h.type, h) }))
  }

  // The number a value has on a list where it was never masked yet, 0 for none.
  keyOf(n: number): number {
    return this.vault.keyOf(this.vault.valueOf(n)!) ?? 0
  }

  // The numbers of a list of findings to feed, each once, at its first finding that passes feeds, in text order, and of
  // more than FED_CAP the last. What is learned stands before the findings, so past the cap it is left out first.
  #toFeed(list: readonly Numbered[], has: (n: number) => boolean): number[] {
    const chosen = new Set<number>()
    for (const f of list) if (!chosen.has(f.n) && !has(f.n) && !this.#mine.has(f.n) && feeds(f, this.vault.valueOf(f.n)!)) chosen.add(f.n)
    return [...chosen].slice(-FED_CAP)
  }

  // Onto the rules' list. A value fed from, or found again in, a person's text is a person's.
  feedRules(list: readonly Numbered[]): void {
    const { inner, vault } = this
    for (const n of this.#toFeed(list, (n) => inner.fed.has(n))) {
      if (!inner.rules.add(fedName(n), vault.valueOf(n)!)) continue
      inner.fed.add(n)
      this.fed.push(n)
    }
    if (this.fed.length > 0) inner.epoch++
    this.markTyped(list)
  }

  // Onto the list of marks, what stands on neither. A value can stand on a list under its key by now: a call in the
  // gap of this one may have learned it.
  feedMarks(list: readonly Numbered[]): void {
    const { inner, vault } = this
    for (const n of this.#toFeed(list, (n) => [inner.fed, inner.marked].some((on) => on.has(n) || on.has(this.keyOf(n))))) {
      if (!inner.marks.add(fedName(n), vault.valueOf(n)!)) continue
      inner.marked.add(n)
      this.marked.push(n)
    }
    if (this.marked.length > 0) {
      inner.epoch++
      inner.byMarks++
    }
    this.markMarked(list)
  }

  // The same as markTyped for what stands on the list of marks, by its number or by its key.
  markMarked(list: readonly Numbered[]): void {
    if (!this.#isTyped) return
    const { marked, markedTyped } = this.inner
    for (const f of list) {
      for (const n of [f.n, this.keyOf(f.n)]) {
        if (!marked.has(n) || markedTyped.has(n)) continue
        markedTyped.add(n)
        this.#markedTyped.push(n)
      }
    }
  }

  markTyped(list: readonly Numbered[]): void {
    if (!this.#isTyped) return
    const { fed, typed, listed, listedTyped } = this.inner
    for (const { n } of list) {
      if (fed.has(n)) {
        if (typed.has(n)) continue
        typed.add(n)
        this.#typed.push(n)
      } else if (listed.has(n) && !listedTyped.has(n)) {
        listedTyped.add(n)
        this.#listedTyped.push(n)
      }
    }
  }

  // The hits of one known list in the text that overlap no span of taken (lists of findings, each apart: a
  // dropped one stays dropped) and no well-formed placeholder, with the labels of their number.
  hitsOf(list: KnownValues, taken: readonly (readonly Span[])[], limits: ScanLimits | undefined): Finding[] {
    if (list.size === 0) return []
    const hits = scanWith(this.raw, { door: this.door, known: list, limits }, KNOWN_ONLY)
    if (settleOverrun(this.inner, list)) this.#isOver = true
    if (hits.length === 0) return []
    const spans = [...taken.map((x) => [...x].sort(byStart)), placeholdersIn(this.raw)]
    return hits.filter((h) => !spans.some((x) => overlaps(x, h.start, h.end))).map((h) => withFirstLabels(h, fedNumber(h.known), this.s))
  }

  // What was fed here leaves the rules' list again: all of it, or these numbers.
  unfeed(these: ReadonlySet<number> = new Set(this.fed)): void {
    for (const n of these) {
      this.inner.rules.remove(fedName(n))
      unfeed(this.inner, n)
    }
    this.fed = this.fed.filter((n) => !these.has(n))
    if (this.fed.length === 0) this.inner.epoch = this.#epoch
  }

  // A number that was given here and stands in no mask of this text leaves the session: its value gave way to a longer
  // hit. What a rule found stays known, under a key as what is only learned does, for a later text can hold it without
  // the rest of that hit. A mark that gave way is not learned. learned: what only marks taught, which stays.
  dropUnused(all: readonly Numbered[], learned: readonly Numbered[]): void {
    const { inner, vault } = this, used = new Set(all.map((f) => f.n)), stays = new Set(learned.map((f) => f.n))
    for (const n of this.marked) if (!used.has(n) && !stays.has(n)) unmark(inner, n)
    for (let n = this.#next; n < vault.next; n++) {
      const value = vault.valueOf(n)
      if (used.has(n) || value === undefined) continue
      const { slug, type, first } = vault.entry(n)!
      vault.forget(n)
      const k = vault.keyFor(value, slug, type, first!)
      if (inner.fed.has(n)) {
        inner.byRule.add(k)
        inner.fed.delete(k) // a hit in this text, so it goes to the young end
      }
      goOn(inner, vault, n, k)
    }
  }

  // Of what was learned here the vault holds what stands on a list.
  dropKeys(): void {
    const { fed, marked, listed } = this.inner
    for (let k = this.vault.lastKey; k < this.#key; k++) if (![fed, marked, listed].some((on) => on.has(k))) this.vault.forget(k)
  }

  // The values, the lists and the labels of the session as they were before the call. The numbers stay spent. Three
  // things stay too, and none of them takes a mask away: the number that a value of My secrets was found under stays
  // among the listed ones, and a value that was held before keeps the slugs it was asked for here and what a surer
  // rule found of it.
  takeBack(): void {
    const { inner, vault } = this
    for (let n = this.#next; n < vault.next; n++) vault.forget(n)
    for (const n of this.#typed) inner.typed.delete(n)
    for (const n of this.#listedTyped) inner.listedTyped.delete(n)
    for (const n of this.#markedTyped) inner.markedTyped.delete(n)
    for (const [n, e] of this.#renamed) vault.relabel(n, e.slug, e.type, e.first)
    this.unfeed()
    for (const n of this.marked) unmark(inner, n)
    this.dropKeys()
    // A '#<n>' that passed its budget in the second pass stays off the list: the epoch moves.
    inner.epoch = this.#isOver ? this.#epoch + 1 : this.#epoch
    inner.byMarks = this.#byMarks
  }
}

// What the rules mask in a text. first: their findings. second: every other place of a value they know. gaveWay: the
// findings whose place one of second took. learned: what they found in the place of first. isSelfTaught: one of second
// is such a value (MaskOutcome).
type ByRules = { first: Numbered[]; second: Numbered[]; gaveWay: Numbered[]; learned: Numbered[]; isSelfTaught: boolean }

// Steps 3 to 5, for the rules alone. No finding of the model and no value that marks taught is among the arguments:
// what the rules mask and teach is worked out as if there were no model. kept: their findings to mask, in text
// order. here: all of theirs in this text, kept or dropped.
function maskRules(call: Call, kept: readonly Finding[], here: readonly Finding[]): ByRules {
  const { inner, limits } = call, judge = new Judge(limits)
  const numbered = (f: Finding): Numbered => ({ ...f, n: call.numberOf(f, true, judge) })
  const all = kept.map(numbered), learned = call.learn(all.flatMap((f) => f.hidden ?? []))
  for (const h of learned) call.nameBy(h, h.n)
  call.feedRules([...learned, ...all])

  // what the rules found here gives way to a longer known value that holds it whole, as it will when the text is
  // scanned again, and to nothing else
  const stood = [...here].sort(byStart)
  const readAgain = (own: ScanLimits | undefined): Finding[] | undefined => (call.hasMoved ? call.hitsOf(inner.rules, [], own).filter((h) => isWider(h, stood)) : [])
  // What was only learned is no mask of the rules: with it on the list the reading has a clock of its own, and
  // past that it is taken back and the text is read without it.
  const isMasked = new Set(all.map((f) => f.n)), onlyLearned = new Set(call.fed.filter((n) => !isMasked.has(n)))
  let hits = onlyLearned.size === 0 ? readAgain(limits) : aside(limits, readAgain, () => undefined)
  if (hits === undefined) {
    call.unfeed(onlyLearned)
    hits = readAgain(limits)!
  }
  const second = hits.map(numbered)
  call.markTyped(second)
  const isTaken = (f: Finding): boolean => overlaps(second, f.start, f.end)
  return { first: all.filter((f) => !isTaken(f)), second, gaveWay: all.filter(isTaken), learned, isSelfTaught: hits.some((h) => onlyLearned.has(fedNumber(h.known) ?? 0)) }
}

// Step 6: what the model masks of what the rules left. kept: its findings to mask, marks and hits of the list of
// marks. lessons: what it found in the place of values that the rules know. taken: every place that is not its own,
// the rules' findings and the hits that were dropped. hasHits: that list had a hit in this text. Nothing here reads
// the clock of the door: the masks of the rules are made, and nothing of the model holds them.
function maskMarks(call: Call, { first, second }: ByRules, kept: readonly Finding[], lessons: readonly Finding[], taken: readonly Finding[], hasHits: boolean): { marks: Numbered[]; learned: Numbered[] } {
  const { raw, inner, limits, s } = call, judge = new Judge(undefined), ofRules = new Set([...first, ...second].map((f) => f.n))
  const numbered = (f: Finding): Numbered => {
    const n = call.numberOf(f, false, judge)
    return ofRules.has(n) || (!call.isNew(n) && !inner.byModel.has(n)) ? { ...withFirstLabels(f, n, s), n } : { ...f, n }
  }
  const marks = around(raw, kept, second).map(numbered), learned = call.learn(lessons)
  call.feedMarks([...learned, ...marks.map((f) => ({ ...f, rule: MODEL_RULE }))])

  // a hit on the list of marks is held off by what the rules found and by a hit that was dropped
  const again = inner.marks.size > 0 && (call.hasMoved || hasHits) ? aside(limits, (own) => call.hitsOf(inner.marks, [taken, second], own), () => []) : []
  const more = again.filter((h) => !isCovered(marks, h)).map(numbered)
  call.markMarked(more)
  return { marks: more.length === 0 ? marks : [...around(raw, marks, more).map((f) => (f.n === undefined ? numbered(f) : (f as Numbered))), ...more], learned }
}

// What a text's masks are, for the door: each with its place in the masked text.
function maskedOf(call: Call, all: readonly Numbered[]): Masked[] {
  const seen = new Set<number>()
  let shift = 0
  return all.map((f) => {
    const at = f.start + shift, isNew = call.isNew(f.n) && !seen.has(f.n)
    shift += placeholder(f.slug, f.n).length - (f.end - f.start)
    seen.add(f.n)
    return { n: f.n, slug: f.slug, type: f.type, tier: f.tier, rule: f.rule, notify: f.notify, reason: f.reason, length: f.end - f.start, isNew, at }
  })
}

// Once the text is masked: whose each number is from now on, which name each value goes on under, and what leaves the
// known lists (FED_CAP). Nothing here throws.
// taught: what only marks taught here.
function settle(call: Call, all: readonly Numbered[], { first, second, gaveWay, learned }: ByRules, taught: readonly Numbered[]): void {
  const { inner, vault } = call, ofRules = new Set([...first, ...second].map((f) => f.n))
  // A number new in this call that only marks of the model found is the model's (byModel), until a
  // rule finds its value. What marks had taught is the rules' once they teach it, or find it and it gives way.
  for (const f of all) {
    if (ofRules.has(f.n)) inner.byModel.delete(f.n)
    else if (call.isNew(f.n)) inner.byModel.add(f.n)
    if (f.surer !== undefined) vault.setSurer(f.n, f.surer)
  }
  // what gave way hands on what a surer rule found in its place, and its own value when that is such a find (Finding.surer)
  for (const f of gaveWay) {
    const surer = f.rule === KNOWN_RULE || f.tier === 'suspected' ? f.surer : [f.value, ...(f.surer ?? [])]
    if (surer !== undefined) vault.setSurer(second[firstAfter(second, f.start)]!.n, surer)
  }
  for (const n of call.fed) for (const x of [n, call.keyOf(n)]) unmark(inner, x)
  for (const f of [...learned, ...gaveWay]) inner.byModel.delete(f.n)
  call.dropUnused(all, taught)

  // A value that was only learned has its number now, whatever found it. A fed value hit in this text moves to the
  // young end, also one that gave way, so the cap drops the least recently seen.
  for (const f of [...all, ...gaveWay]) {
    goOn(inner, vault, call.keyOf(f.n), f.n)
    if (fedNumber(nameOf(f)) !== f.n) continue
    for (const list of [inner.fed, inner.marked]) if (list.delete(f.n)) list.add(f.n)
  }
  // the trim: what marks taught first, and of that what stood in a person's text last, then the oldest that is no
  // person's, then what a person's text only taught (not what a rule found by itself there), and a person's number only
  // when none of them is left
  for (const leaves of [(n: number) => !inner.markedTyped.has(n), () => true]) {
    for (const n of inner.marked) if (inner.fed.size + inner.marked.size > FED_CAP && leaves(n)) unmark(inner, n)
  }
  let over = inner.fed.size - FED_CAP
  for (const leaves of [(n: number) => !inner.typed.has(n), (n: number) => n < 0 && !inner.byRule.has(n), () => true]) {
    for (const n of inner.fed) {
      if (over <= 0) break
      if (!leaves(n)) continue
      inner.rules.remove(fedName(n))
      unfeed(inner, n)
      over--
    }
  }
  call.dropKeys()
}

// A value goes on under another number on the list where it stands, and as a person's when it was one: from its key to
// the number it has now, and back to its key from one that stands in no mask.
function goOn(inner: Inner, vault: Vault, from: number, to: number): void {
  const value = vault.valueOf(to)!
  if (inner.fed.has(from)) {
    inner.rules.remove(fedName(from))
    inner.rules.add(fedName(to), value)
    inner.fed.add(to)
    if (inner.typed.has(from)) inner.typed.add(to)
    unfeed(inner, from)
  }
  if (inner.marked.has(from)) {
    const isPersons = inner.markedTyped.has(from)
    unmark(inner, from)
    if (!inner.fed.has(to) && inner.marks.add(fedName(to), value)) {
      inner.marked.add(to)
      if (isPersons) inner.markedTyped.add(to)
    }
  }
  if (inner.listed.has(from)) {
    inner.listed.add(to)
    if (inner.listedTyped.has(from)) inner.listedTyped.add(to)
    unlist(inner, from)
  }
}

// found.raw with the kept findings masked, and every other place of a held value masked in the
// same pass. 3 to 5 are maskRules, which is handed the findings of the rules alone, so all of it is
// worked out as if there were no model. 6 is maskMarks, which gives the model what they left.
//
// 1. checkTime before anything changes. A keep list of the wrong length, or a finding that does
//    not fit the text, throws a RangeError with no value, and nothing changes.
// 2. A kept finding whose n the vault no longer holds (released in the gap) is dropped.
// 3. Numbers, in text order. A known hit takes its value's number only when its text IS that value
//    in one encoding (Judge). Every other finding takes the number of its own text. A number that
//    only marks had found takes the labels of the rule that finds it now. What a surer rule found in
//    the place of a known hit (Finding.surer) goes to the vault under the number of that hit, when
//    nothing can throw any more: the session does not forget what such a rule found.
// 4. Feed: a number not on the known list yet goes on it when any of its findings passes feeds. So does what
//    a surer rule found in the place of a kept finding (learned), which the mask leaves as it is: it gets a
//    number of its own where it is masked for the first time, by step 5 or in a later text, and goes on
//    under that one.
//    One call feeds at most FED_CAP numbers: when more pass, only the LAST FED_CAP of them in text
//    order are fed, in text order. The trim after the call then drops a tool's numbers before a
//    person's, so it may drop some of these new numbers and keep older ones of a person. Every
//    kept finding is still numbered and masked at its place. So a call with many new values never
//    puts more than FED_CAP on the list, and the second pass reads a list of bounded size.
// 5. When the known list changed since findIn (another call, setMine, release, or step 4), the raw
//    text is read once more with KNOWN_ONLY. A hit that overlaps any finding of the rules in
//    found.findings, kept or dropped, or a well-formed placeholder, is skipped. Every other hit is
//    masked. A finding gives way in one case only: a longer hit holds it whole. A value that is new here can be an old
//    one and a sign more, or one that a rule reads only up to a sign, and the next scan of the text gives such a place to
//    the known value too. What gave way stays known by itself: under the number it had, and one that is new here
//    under a key (Call.dropUnused).
// 6. The findings of the model go around those hits. Then they are numbered and fed to the list of
//    marks, with what marks found in the place of values that the rules know (Found.lessons), and the text is
//    read once more for that list, when the list changed or had a hit here. A hit
//    there that a finding of the model covers is skipped, and any other finding of the model goes around
//    the hit: so one more mark never uncovers a character, and a value that marks taught is masked whole
//    also where a door took a rule's finding on a part of it out of the list (a kind that is off). Past its
//    share of the time that reading gives nothing. A value whose number a rule found keeps the labels it was
//    given there.
// 7. One mask over the raw text with all of them. Then settle says whose each number is from now on.
// 8. On any throw in 3 to 7 the values this call put in the vault and the names it fed leave the
//    session, the numbers it made a person's are no person's again, the labels it changed and the
//    epoch go back (Call.takeBack), and the error goes on. The numbers stay spent.
// Under TYPED, every fed number of a kept finding or a second-pass hit of the rules becomes a person's (after
// step 4 and after step 5), and every listed number not fed is marked a person's for the day its
// name leaves (listedTyped). The fed names over FED_CAP leave the known list when the call
// succeeds, oldest first, a person's last (FED_CAP). Past the cap of step 4, an earlier new value that stands a
// second time where no rule finds it is not masked there: it was not fed, so the second pass does not know it. Such a value, numbered and not
// fed, is not on the known list after the call either: a bare copy of it at a place no rule finds
// stays as it came in the same text AND in later texts, until a rule finds the value again.
export function applyMask(found: Found, s: SessionValues, keep?: readonly boolean[]): MaskOutcome {
  const { raw, findings, limits, policy } = found, { vault } = s, inner = innerOf(s)
  if (keep !== undefined) {
    if (keep.length !== findings.length) throw new RangeError('applyMask: the keep list does not match the findings')
    for (let i = 0; i < keep.length; i++) if (typeof keep[i] !== 'boolean') throw new TypeError('applyMask: a keep entry is not true or false')
  }
  checkTime(limits, 'apply')
  // Dropped: by the door, or because its number, its '#<k>' or its My secrets name left the
  // session in the gap (a release, setMine): a released value passes and is not fed again. A find of a rule
  // around such a value has its '#<k>' too, and is not the value that was let go.
  const judge = new Judge(limits), isReleased = (f: Finding): boolean => [...inner.released.values()].some((r) => judge.isValue(f.value, r.value))
  const listed = (f: Finding): boolean => {
    if (f.n !== undefined && vault.valueOf(f.n) === undefined) return false
    const name = nameOf(f), k = fedNumber(name)
    if (k !== undefined) return vault.valueOf(k) !== undefined || !isReleased(f)
    return name === undefined || inner.mine.has(name)
  }
  const kept = checkFindings(raw, findings.filter((f, i) => (keep === undefined || keep[i]) && listed(f)), vault)
  if (kept.length > Number.MAX_SAFE_INTEGER - vault.next + 1) throw new RangeError('applyMask: the vault has fewer numbers left than there are findings')
  for (const p of placeholdersIn(raw)) if (vault.valueOf(p.n) === undefined) vault.reserve(p.n)

  // the model's: a mark, and a hit of the list of marks
  const isMarks = (f: Finding): boolean => f.rule === MODEL_RULE || found.marked.has(fedNumber(nameOf(f)) ?? 0)
  const marks = new Set(kept.filter(isMarks)), taken = findings.filter((f) => f.rule !== MODEL_RULE && !marks.has(f))
  const call = new Call(found, s)
  try {
    const rules = maskRules(call, kept.filter((f) => !isMarks(f)), findings.filter((f) => !isMarks(f)))
    const model = maskMarks(call, rules, [...marks], found.lessons ?? [], taken, found.marked.size > 0)
    const all = [...rules.first, ...rules.second, ...model.marks].sort(byStart)
    const text = all.length === 0 ? raw : mask(raw, all, vault), masked = maskedOf(call, all)
    settle(call, all, rules, model.learned)
    return { text, masked, isPartly: policy.patterns && policy.id !== 'keys' && isPartlyScanned(raw), ...(rules.isSelfTaught && { isSelfTaught: true }) }
  } catch (e) {
    call.takeBack()
    throw e
  }
}
