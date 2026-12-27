"""The two file formats of the trial, the offline switch and the wait for the graphics card.

Offsets are Unicode code points (Python string indices), start included and end excluded.
No function here prints, logs or quotes a text, a value or a span's characters.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Protocol

ROW_KEYS = ("id", "set", "text", "spans", "lang", "family", "template_id", "door", "pair_id", "steer")

OFFLINE_VARS = {
    "HF_HUB_OFFLINE": "1",
    "TRANSFORMERS_OFFLINE": "1",
    "HF_HUB_DISABLE_TELEMETRY": "1",
    "DO_NOT_TRACK": "1",
    "WANDB_DISABLED": "true",
    # transformers 5 fetches compiled kernels from the Hub ("kernels-community/...") when a model
    # trains. That is code downloaded at run time, so it stays off. Found in step zero.
    "USE_HUB_KERNELS": "NO",
}


@dataclass(frozen=True)
class Span:
    start: int
    end: int
    kind: str = ""
    score: float = 1.0


@dataclass(frozen=True)
class Row:
    id: str
    set: str
    text: str
    spans: tuple[Span, ...]
    lang: str
    family: dict[str, str]
    template_id: str
    door: str
    pair_id: str | None
    steer: bool


class Detector(Protocol):
    name: str

    def spans(self, text: str) -> list[Span]: ...


def _span_from(obj: object, where: str) -> Span:
    if not isinstance(obj, dict) or "start" not in obj or "end" not in obj:
        raise ValueError(f"{where}: a span needs 'start' and 'end' in key 'spans'")
    start, end = obj["start"], obj["end"]
    # type() and not isinstance(): a boolean is an int to isinstance.
    if type(start) is not int or type(end) is not int or start < 0 or end < start:
        raise ValueError(f"{where}: a span in key 'spans' has a bad 'start' or 'end'")
    score = obj.get("score", 1.0)
    if type(score) not in (int, float):
        raise ValueError(f"{where}: a span in key 'spans' has a 'score' that is not a number")
    kind = obj.get("kind", "")
    if not isinstance(kind, str):
        raise ValueError(f"{where}: a span in key 'spans' has a 'kind' that is not a string")
    return Span(start, end, kind, float(score))


def read_rows(path: Path) -> Iterator[Row]:
    """Yield the dataset rows of a JSONL file. A bad line raises ValueError naming its number and key, never its text."""
    with open(path, encoding="utf-8", newline="\n") as f:
        for n, line in enumerate(f, start=1):
            if not line.strip():
                continue
            where = f"{Path(path).name} line {n}"
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                raise ValueError(f"{where}: not valid JSON") from None
            if not isinstance(obj, dict):
                raise ValueError(f"{where}: not a JSON object")
            for key in ROW_KEYS:
                if key not in obj:
                    raise ValueError(f"{where}: missing key '{key}'")
            if not isinstance(obj["text"], str):
                raise ValueError(f"{where}: key 'text' is not a string")
            if not isinstance(obj["spans"], list):
                raise ValueError(f"{where}: key 'spans' is not a list")
            spans = tuple(_span_from(s, where) for s in obj["spans"])
            for s in spans:
                if s.end > len(obj["text"]):
                    raise ValueError(f"{where}: a span in key 'spans' ends past the text")
            if not isinstance(obj["family"], dict):
                raise ValueError(f"{where}: key 'family' is not an object")
            if not isinstance(obj["steer"], bool):
                raise ValueError(f"{where}: key 'steer' is not a JSON boolean")
            if obj["pair_id"] is not None and not isinstance(obj["pair_id"], str):
                raise ValueError(f"{where}: key 'pair_id' is not a string or null")
            yield Row(
                id=str(obj["id"]),
                set=str(obj["set"]),
                text=obj["text"],
                spans=spans,
                lang=str(obj["lang"]),
                family={str(k): str(v) for k, v in obj["family"].items()},
                template_id=str(obj["template_id"]),
                door=str(obj["door"]),
                pair_id=obj["pair_id"],
                steer=obj["steer"],
            )


def write_results(path: Path, model: str, items: Iterable[tuple[str, list[Span], float]]) -> int:
    """Write one result row a line: id, model, spans (start, end, score) and milliseconds. Returns the rows written."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        for rid, spans, ms in items:
            obj = {
                "id": rid,
                "model": model,
                "spans": [{"start": s.start, "end": s.end, "score": round(float(s.score), 6)} for s in spans],
                "ms": round(float(ms), 3),
            }
            # ensure_ascii=True: a lone surrogate (possible in the owner's real history) has no
            # UTF-8 form, so it must leave as a \u escape or the strict write raises.
            f.write(json.dumps(obj, ensure_ascii=True) + "\n")
            count += 1
    return count


def read_results(path: Path) -> dict[str, list[Span]]:
    """Read a result file into a map from row id to its pieces."""
    out: dict[str, list[Span]] = {}
    with open(path, encoding="utf-8", newline="\n") as f:
        for n, line in enumerate(f, start=1):
            if not line.strip():
                continue
            where = f"{Path(path).name} line {n}"
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                raise ValueError(f"{where}: not valid JSON") from None
            if not isinstance(obj, dict):
                raise ValueError(f"{where}: not a JSON object")
            if not isinstance(obj.get("spans"), list) and "spans" in obj:
                raise ValueError(f"{where}: key 'spans' is not a list")
            for key in ("id", "spans"):
                if key not in obj:
                    raise ValueError(f"{where}: missing key '{key}'")
            out[str(obj["id"])] = [_span_from(s, where) for s in obj["spans"]]
    return out


def under_private(path: Path | str) -> bool:
    """True when a folder above path is named private (any letter case): underPrivate of tools/decider/history.ts."""
    return any(part.lower() == "private" for part in Path(path).resolve().parent.parts)


def offline_env() -> None:
    """Close the model libraries' way to the network. Call before any import of a model library."""
    for name, value in OFFLINE_VARS.items():
        os.environ[name] = value


def _free_mib() -> int:
    out = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    return int(out.strip().splitlines()[0].strip())


def wait_for_card(min_free_mib: int = 3000, poll_s: int = 30, max_wait_s: int = 3600) -> int:
    """Wait until the card has min_free_mib free. Returns the free MiB seen. Raises TimeoutError after max_wait_s."""
    began = time.monotonic()
    while True:
        free = _free_mib()
        if free >= min_free_mib:
            return free
        if time.monotonic() - began >= max_wait_s:
            raise TimeoutError(f"the card had {free} MiB free, under {min_free_mib}, for {max_wait_s} s")
        time.sleep(poll_s)
