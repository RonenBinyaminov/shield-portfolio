// The bounds of one scan: a deadline and a hard size.
//
// The hooks call the engine synchronously, and a hook stuck in a synchronous loop past its budget
// is not stopped: after a while its text simply passes. So the engine stops itself. scanWith
// refuses a text over HARD_LIMIT characters with TooLarge before any work, and a scan copy over
// 2 x HARD_LIMIT before any source (one character can fold to 18). Every source and
// the steps around them read the clock and throw ScanOverrun once the deadline has passed. The
// door that called the scan then refuses the text.
//
// The engine reads no clock of its own: only limits.now, which the caller supplies. A scan
// without limits reads no clock and behaves as it did before limits existed. Neither error holds
// any text: one names the place the scan stopped (a fixed id), the other the length alone.
//
// A ScanOverrun names a source id (known, prefix, structural, slot, cookie-query, keyword, or
// source for a source with none) or one of the steps around them: scan-copy, placeholders,
// placing, resolve, apply.
// After a throw a stateful pattern (a regex with the flag g or y) keeps its lastIndex. Every loop
// that uses one resets it before its first search, so no state of one scan reaches the next.

// deadline is absolute, in the units of now(). giveBack, from a door: moves the deadline by a time that was not
// the rules' (aside), as far as the budget of its hook reaches.
export type ScanLimits = { now: () => number; deadline: number; giveBack?: (ms: number) => void }

// What a function source receives besides its text: the scan context, of which it reads only
// the limits. Optional, so a direct call with the text alone scans without limits.
export type Limited = { limits?: ScanLimits }

// Loop steps between two clock reads. Reading the clock on every step would cost more than the scan.
export const CHECK_EVERY = 1024

// The largest text a scan takes, in characters.
export const HARD_LIMIT = 4_000_000

// A place id: lowercase letters and hyphens. Anything else is replaced, so no text can reach a message.
const WHERE = /^[a-z][a-z-]{0,39}$/

export class ScanOverrun extends Error {
  constructor(where: string) {
    super(`Shield scan passed its deadline in ${WHERE.test(where) ? where : 'engine'}`)
    this.name = 'ScanOverrun'
  }
}

export class TooLarge extends Error {
  constructor(length: number) {
    super(`Shield scan refused ${Math.max(0, Math.floor(length))} characters`)
    this.name = 'TooLarge'
  }
}

// Throws ScanOverrun when the clock has passed the deadline. Nothing at all without limits. A
// clock or a deadline that is not a number counts as passed: the scan fails closed.
export function checkTime(limits: ScanLimits | undefined, where: string): void {
  if (limits !== undefined && !(limits.now() <= limits.deadline)) throw new ScanOverrun(where)
}

// Work that no mask of the rules hangs on: what a text teaches beside its masks. It has a clock of its own, which
// stops when half of the time that is left has passed. Then the answer is what without gives, and nothing is
// thrown. The time it took is given back, so the rules end where they would have ended without it: by the door's
// giveBack, and where a caller gave none the deadline moves by all of it.
export function aside<T>(limits: ScanLimits | undefined, work: (own: ScanLimits | undefined) => T, without: () => T): T {
  if (limits === undefined) return work(undefined)
  const from = limits.now()
  try {
    return work({ now: () => limits.now(), deadline: from + (limits.deadline - from) / 2 })
  } catch (e) {
    if (!(e instanceof ScanOverrun)) throw e
    return without()
  } finally {
    const ms = limits.now() - from
    if (limits.giveBack !== undefined) limits.giveBack(ms)
    else if (ms > 0) limits.deadline += ms
  }
}

// A step counter for one walk: step(n) counts n steps and reads the clock once every CHECK_EVERY
// steps. Without limits it never reads the clock, and a step costs one subtraction.
export class Steps {
  private left: number
  private readonly limits: ScanLimits | undefined
  private readonly where: string
  constructor(limits: ScanLimits | undefined, where: string) {
    this.limits = limits
    this.where = where
    this.left = limits === undefined ? Infinity : CHECK_EVERY
  }

  step(n = 1): void {
    this.left -= n
    if (this.left > 0) return
    this.left = CHECK_EVERY
    checkTime(this.limits, this.where)
  }

  // A clock read now, for the places that check once per unit of work (a source, a rule, a value).
  check(): void {
    checkTime(this.limits, this.where)
  }
}

// The counter of a walk that runs without limits: it never reads a clock.
export const NO_STEPS = new Steps(undefined, 'none')
