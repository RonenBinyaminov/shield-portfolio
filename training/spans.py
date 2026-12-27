"""Span arithmetic for scoring. Offsets are Unicode code points, start included and end excluded."""

from __future__ import annotations

from typing import Iterable, Sequence

from shield_decider.io import Span


def union(spans: Iterable[Span]) -> list[Span]:
    """Sorted spans with touching and overlapping ones merged. A merged span keeps the highest score."""
    out: list[Span] = []
    for s in sorted(spans, key=lambda x: (x.start, x.end)):
        if out and s.start <= out[-1].end:
            last = out[-1]
            out[-1] = Span(last.start, max(last.end, s.end), last.kind, max(last.score, s.score))
        else:
            out.append(s)
    return out


def covered(gold: Span, pred: Sequence[Span]) -> bool:
    """True when every character of gold lies inside the union of pred."""
    if gold.end <= gold.start:
        return True
    return any(p.start <= gold.start and p.end >= gold.end for p in union(pred))


def touched(gold: Span, pred: Sequence[Span]) -> bool:
    """True when at least one character of gold lies inside a span of pred."""
    return any(p.start < gold.end and p.end > gold.start and p.end > p.start for p in pred)


def from_token_scores(offsets: Sequence[tuple[int, int]], scores: Sequence[float], floor: float) -> list[Span]:
    """One piece a token whose score is at or above floor, in order and not joined. Tokens of zero width are skipped."""
    if len(offsets) != len(scores):
        raise ValueError(f"{len(offsets)} offsets against {len(scores)} scores")
    out: list[Span] = []
    for (start, end), score in zip(offsets, scores):
        if end <= start:
            continue
        if score >= floor:
            out.append(Span(int(start), int(end), score=float(score)))
    return out


def at_threshold(text: str, pieces: Sequence[Span], threshold: float) -> list[Span]:
    """The pieces at or above threshold, two joined when they touch, overlap or have only white space between them."""
    kept = sorted((p for p in pieces if p.score >= threshold), key=lambda x: (x.start, x.end))
    out: list[Span] = []
    for p in kept:
        if out:
            last = out[-1]
            gap = text[last.end:p.start]
            if p.start <= last.end or gap.isspace():
                out[-1] = Span(last.start, max(last.end, p.end), last.kind, max(last.score, p.score))
                continue
        out.append(p)
    return out
