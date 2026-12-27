// Places in a text, and the questions that the engine, the doors and the join of the marks ask of them. A list that is
// asked is sorted and its spans are apart, so each question about one place is one binary search.

export type Span = { start: number; end: number }
export const byStart = (a: Span, b: Span): number => a.start - b.start
export const inOrder = <T extends Span>(list: readonly T[]): T[] => [...list].sort(byStart)

// The place in a list of the first of sorted, apart spans that ends after start.
export function firstAfter(spans: readonly Span[], start: number): number {
  let lo = 0, hi = spans.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (spans[mid]!.end <= start) lo = mid + 1
    else hi = mid
  }
  return lo
}

// Whether [start, end) overlaps a span of sorted, apart spans.
export function overlaps(spans: readonly Span[], start: number, end: number): boolean {
  const k = firstAfter(spans, start)
  return k < spans.length && spans[k]!.start < end
}

// Whether one of sorted, apart spans covers a place whole.
export function isCovered(spans: readonly Span[], { start, end }: Span): boolean {
  const span = spans[firstAfter(spans, start)]
  return span !== undefined && span.start <= start && end <= span.end
}

// Whether a place holds each of sorted, apart spans that it touches whole, and is longer.
export function isWider({ start, end }: Span, spans: readonly Span[]): boolean {
  for (let k = firstAfter(spans, start); k < spans.length && spans[k]!.start < end; k++) {
    const span = spans[k]!
    if (span.start < start || span.end > end || span.end - span.start === end - start) return false
  }
  return true
}

// ---------- one list beside another ----------

// The spans that hold a part of others, whole. Both lists are in order and apart.
export function touching<T extends Span>(spans: readonly T[], others: readonly Span[]): T[] {
  let k = 0
  return spans.filter((s) => {
    while (k < others.length && others[k]!.end <= s.start) k++
    return k < others.length && others[k]!.start < s.end
  })
}

// What of some places lies outside some runs, in order. The places may overlap, the runs are in order and
// apart. A place that touches none is the same object, and each piece of another carries what the place did.
export function outsideOf<T extends Span>(places: readonly T[], runs: readonly Span[]): T[] {
  const out: T[] = []
  let k = 0
  for (const p of inOrder(places)) {
    while (k < runs.length && runs[k]!.end <= p.start) k++
    if (k === runs.length || runs[k]!.start >= p.end) {
      out.push(p)
      continue
    }
    let from = p.start
    for (let i = k; i < runs.length && runs[i]!.start < p.end; i++) {
      if (from < runs[i]!.start) out.push({ ...p, start: from, end: runs[i]!.start })
      from = runs[i]!.end
    }
    if (from < p.end) out.push({ ...p, start: from })
  }
  // a piece of a long place can lie behind the place after it
  return inOrder(out)
}
