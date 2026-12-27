"""The marker: a token classifier on mmBERT that marks the characters of a secret, as a highlighter would.

    run.py marker train --base <model folder> --train <jsonl> --dev <jsonl> --out <run folder>
                        [--limit <n>] [--epochs 3] [--seed 1] [--device cuda|cpu] [--batch 16] [--accum 1]
    run.py marker predict --model <run folder> --data <jsonl> --out <results.jsonl> [--device cuda|cpu]

Two labels: 0 for a plain token, 1 for a token that has any character inside a gold span.
A text longer than one window is cut into windows of WINDOW model positions (the two special
tokens included) that overlap by OVERLAP tokens. A token's score is the highest of the windows
that hold it. Prediction writes pieces, one a token at or above FLOOR, never joined: joining
happens at scoring with `at_threshold`.

Offsets are Unicode code points (Python string indices). The tokenizer of mmBERT gives code points
already (checked on Hebrew, an emoji, U+200F, U+2028 and U+0085 by the tests). A lone surrogate is
replaced by U+FFFD, same length, before the tokenizer sees a text.

Nothing here prints, logs or stores a text, a value or a span's characters: only ids, counts,
scores and shapes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

from shield_decider.io import Row, Span, offline_env, read_rows, wait_for_card, write_results

offline_env()

import torch  # noqa: E402
import torch.nn.functional as F  # noqa: E402

WINDOW = 256  # model positions a window, the two special tokens included
OVERLAP = 64  # tokens shared by two neighbouring windows, at least
FLOOR = 0.05  # the lowest score a piece is written with
LABELS = {0: "O", 1: "SECRET"}
DEV_THRESHOLD = 0.5  # the threshold of the development F1 recorded by epoch (the real one is chosen at scoring)

# Card memory a training run raised nvidia-smi used memory by at batch 16 x 256, bf16 autocast (step zero).
CARD_MIB_AT_16 = {384: 4412, 768: 7166}

_SURROGATE = re.compile("[\ud800-\udfff]")


# ---------- text and tokens ----------

def clean(text: str) -> str:
    """The text with every lone surrogate replaced by U+FFFD. The length does not change, so offsets hold."""
    return _SURROGATE.sub("\ufffd", text)


def load_tokenizer(folder: Path):
    from transformers import AutoTokenizer

    tok = AutoTokenizer.from_pretrained(str(folder))
    if not tok.is_fast:
        raise RuntimeError("the marker needs a fast tokenizer for its offsets")
    return tok


def tokenize(tok, text: str) -> tuple[list[int], list[tuple[int, int]]]:
    """Token ids and code point offsets of the whole text, with no special token."""
    enc = tok(clean(text), add_special_tokens=False, return_offsets_mapping=True, verbose=False)
    return list(enc["input_ids"]), [(int(s), int(e)) for s, e in enc["offset_mapping"]]


def window_ranges(n: int) -> list[tuple[int, int]]:
    """Content token ranges [a, b) of the windows over n tokens. The last window ends at n."""
    content = WINDOW - 2
    if n <= 0:
        return []
    if n <= content:
        return [(0, n)]
    step = content - OVERLAP
    starts = list(range(0, n - content, step)) + [n - content]
    return [(a, a + content) for a in starts]


def token_labels(offsets: Sequence[tuple[int, int]], gold: Sequence[Span]) -> list[int]:
    """1 for a token that has any character inside a gold span, else 0."""
    out = []
    for s, e in offsets:
        hit = e > s and any(g.start < e and g.end > s for g in gold if g.end > g.start)
        out.append(1 if hit else 0)
    return out


@dataclass
class Window:
    ids: list[int]  # with the special tokens
    offsets: list[tuple[int, int]]  # (0, 0) at a special token
    labels: list[int]  # -100 at a special token
    first: int  # the index, in the whole text, of the window's first content token


def encode_windows(tok, text: str, gold: Sequence[Span] = ()) -> list[Window]:
    ids, offsets = tokenize(tok, text)
    labels = token_labels(offsets, gold)
    cls, sep = tok.cls_token_id, tok.sep_token_id
    out = []
    for a, b in window_ranges(len(ids)):
        out.append(Window(
            ids=[cls] + ids[a:b] + [sep],
            offsets=[(0, 0)] + offsets[a:b] + [(0, 0)],
            labels=[-100] + labels[a:b] + [-100],
            first=a,
        ))
    return out


def _trim(text: str, s: int, e: int) -> tuple[int, int]:
    """A token's offsets without its leading and trailing white space (the tokenizer glues a space to a word)."""
    while s < e and text[s].isspace():
        s += 1
    while e > s and text[e - 1].isspace():
        e -= 1
    return s, e


def decode(text: str, scored: Sequence[tuple[Window, Sequence[float]]]) -> list[Span]:
    """Pieces of one text from its windows' token scores: a token's score is the highest of its windows."""
    from shield_decider.spans import from_token_scores

    best: dict[int, tuple[tuple[int, int], float]] = {}
    for win, scores in scored:
        for pos in range(1, len(win.ids) - 1):
            i = win.first + pos - 1
            sc = float(scores[pos])
            if i not in best or sc > best[i][1]:
                best[i] = (win.offsets[pos], sc)
    order = sorted(best)
    offsets = [_trim(text, *best[i][0]) for i in order]
    return from_token_scores(offsets, [best[i][1] for i in order], floor=FLOOR)


# ---------- the model ----------

def _load_classifier(folder: Path, device: str):
    from transformers import AutoModelForTokenClassification
    from transformers.utils import logging as hf_logging

    hf_logging.set_verbosity_error()
    hf_logging.disable_progress_bar()
    model = AutoModelForTokenClassification.from_pretrained(
        str(folder),
        num_labels=2,
        id2label=dict(LABELS),
        label2id={v: k for k, v in LABELS.items()},
        use_safetensors=(Path(folder) / "model.safetensors").is_file(),
        weights_only=True,
    )
    return model.to(device)


def save_untrained(base: Path, out: Path) -> None:
    """A run folder with the base encoder and a new, untrained head. For tests of the plumbing."""
    out.mkdir(parents=True, exist_ok=True)
    _load_classifier(base, "cpu").save_pretrained(str(out))
    load_tokenizer(base).save_pretrained(str(out))


class _Scorer:
    """Scores windows in batches. The score of a token is the probability of label 1."""

    def __init__(self, tok, model, device: str, batch: int = 32):
        self.tok, self.model, self.device, self.batch = tok, model, device, batch

    def window_scores(self, wins: Sequence[Window]) -> list[list[float]]:
        out: list[list[float] | None] = [None] * len(wins)
        order = sorted(range(len(wins)), key=lambda i: len(wins[i].ids))
        pad = self.tok.pad_token_id
        was_training = self.model.training
        self.model.eval()
        with torch.no_grad():
            for k in range(0, len(order), self.batch):
                idx = order[k:k + self.batch]
                width = max(len(wins[i].ids) for i in idx)
                ids = torch.full((len(idx), width), pad, dtype=torch.long)
                mask = torch.zeros((len(idx), width), dtype=torch.long)
                for r, i in enumerate(idx):
                    n = len(wins[i].ids)
                    ids[r, :n] = torch.tensor(wins[i].ids)
                    mask[r, :n] = 1
                with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=self.device == "cuda"):
                    logits = self.model(input_ids=ids.to(self.device), attention_mask=mask.to(self.device)).logits
                probs = torch.softmax(logits.float(), dim=-1)[..., 1].cpu().tolist()
                for r, i in enumerate(idx):
                    out[i] = probs[r][: len(wins[i].ids)]
        if was_training:
            self.model.train()
        return out  # type: ignore[return-value]

    def pieces_many(self, texts: Sequence[str]) -> list[tuple[list[Span], float]]:
        """Pieces and milliseconds of each text. The windows of all the texts are scored together."""
        began = time.perf_counter()
        per_text = [encode_windows(self.tok, t) for t in texts]
        flat = [w for ws in per_text for w in ws]
        scores = self.window_scores(flat)
        out_pieces = []
        k = 0
        for t, ws in zip(texts, per_text):
            out_pieces.append(decode(t, list(zip(ws, scores[k:k + len(ws)]))))
            k += len(ws)
        total_ms = (time.perf_counter() - began) * 1000.0
        weights = [max(1, sum(len(w.ids) for w in ws)) for ws in per_text]
        whole = sum(weights)
        return [(p, total_ms * wgt / whole) for p, wgt in zip(out_pieces, weights)]


class MarkerDetector:
    """The marker as a Detector: spans(text) gives the pieces of a text of any length."""

    def __init__(self, name: str, scorer: _Scorer):
        self.name = name
        self._scorer = scorer

    def spans(self, text: str) -> list[Span]:
        return self._scorer.pieces_many([text])[0][0]

    def spans_many(self, texts: Sequence[str]) -> list[tuple[list[Span], float]]:
        return self._scorer.pieces_many(texts)


def load(model_dir: Path, device: str, batch: int = 32) -> MarkerDetector:
    model_dir = Path(model_dir)
    if not (model_dir / "model.safetensors").is_file():
        raise FileNotFoundError(f"{model_dir.name}: no model.safetensors")
    tok = load_tokenizer(model_dir)
    model = _load_classifier(model_dir, device).eval()
    return MarkerDetector(model_dir.name, _Scorer(tok, model, device, batch))


# ---------- scoring on the development set ----------

def dev_metrics(rows: Sequence[Row], pieces: Sequence[list[Span]], threshold: float = DEV_THRESHOLD) -> dict:
    """Span recall (gold covered whole), span precision (joined spans that touch gold), F1, and the share of
    rows with no gold where anything was marked."""
    from shield_decider.spans import at_threshold, covered, touched

    gold_n = gold_hit = pred_n = pred_hit = clean_rows = alarms = 0
    for row, ps in zip(rows, pieces):
        joined = at_threshold(row.text, ps, threshold)
        gold = [g for g in row.spans if g.end > g.start]
        gold_n += len(gold)
        gold_hit += sum(covered(g, joined) for g in gold)
        pred_n += len(joined)
        pred_hit += sum(any(touched(g, [p]) for g in gold) for p in joined)
        if not gold:
            clean_rows += 1
            alarms += bool(joined)
    recall = gold_hit / gold_n if gold_n else 0.0
    precision = pred_hit / pred_n if pred_n else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": threshold,
        "span_f1": round(f1, 4),
        "span_precision": round(precision, 4),
        "span_recall": round(recall, 4),
        "gold_spans": gold_n,
        "lookalike_alarm_share": round(alarms / clean_rows, 4) if clean_rows else None,
    }


# ---------- train ----------

def _ids_digest(rows: Iterable[Row]) -> str:
    h = hashlib.sha256()
    for r in rows:
        h.update(r.id.encode("utf-8") + b"\n")
    return h.hexdigest()


def _card_need_mib(base: Path, batch: int) -> int:
    cfg = json.loads((base / "config.json").read_text(encoding="utf-8"))
    at16 = CARD_MIB_AT_16.get(int(cfg.get("hidden_size", 768)), max(CARD_MIB_AT_16.values()))
    # Assumed split: about half of the step-zero rise is weights and optimizer state, half grows with the batch.
    need = at16 * (0.5 + 0.5 * batch / 16)
    return max(3000, int(math.ceil(need)))


def _log(msg: str) -> None:
    sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def train(args: argparse.Namespace) -> int:
    from shield_decider.smoke import peak_rss_mib
    from transformers import get_linear_schedule_with_warmup

    began = time.monotonic()
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    base, out = Path(args.base), Path(args.out)
    train_rows = list(read_rows(Path(args.train)))
    if args.limit is not None:
        train_rows = train_rows[: args.limit]
    dev_rows = list(read_rows(Path(args.dev)))
    if not train_rows:
        raise ValueError("no training rows")

    random.seed(args.seed)
    torch.manual_seed(args.seed)
    device = args.device
    memory: dict = {}
    if device == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError("torch sees no CUDA device")
        need = args.need_mib or _card_need_mib(base, args.batch)
        memory["card_need_mib"] = need
        memory["card_free_mib_before"] = wait_for_card(need)
        torch.cuda.reset_peak_memory_stats()

    tok = load_tokenizer(base)
    model = _load_classifier(base, device)
    if args.checkpointing:
        model.gradient_checkpointing_enable()

    examples = [(w.ids, w.labels) for r in train_rows for w in encode_windows(tok, r.text, r.spans)]
    secret_tokens = sum(sum(1 for x in lab if x == 1) for _, lab in examples)
    all_tokens = sum(sum(1 for x in lab if x != -100) for _, lab in examples)
    batches_per_epoch = math.ceil(len(examples) / args.batch)
    steps_per_epoch = math.ceil(batches_per_epoch / args.accum)
    total_steps = steps_per_epoch * args.epochs
    warmup = int(round(args.warmup * total_steps))

    no_decay = ("bias", "norm")
    groups = [
        {"params": [p for n, p in model.named_parameters() if not any(k in n.lower() for k in no_decay)], "weight_decay": args.weight_decay},
        {"params": [p for n, p in model.named_parameters() if any(k in n.lower() for k in no_decay)], "weight_decay": 0.0},
    ]
    opt = torch.optim.AdamW(groups, lr=args.lr)
    sched = get_linear_schedule_with_warmup(opt, warmup, total_steps)
    class_weight = torch.tensor([1.0, args.secret_weight], device=device)
    pad = tok.pad_token_id
    use_amp = device == "cuda"
    scorer = _Scorer(tok, model, device, batch=max(args.batch, 32))
    rng = random.Random(args.seed)

    _log(f"marker train: {len(train_rows)} rows, {len(examples)} windows, {all_tokens} tokens, "
         f"{secret_tokens} secret tokens, {total_steps} optimizer steps, device {device}")

    loss_by_epoch, dev_by_epoch, seconds_by_epoch = [], [], []
    best_f1, best_epoch, best_state = -1.0, 0, None
    for epoch in range(1, args.epochs + 1):
        t0 = time.monotonic()
        model.train()
        order = list(range(len(examples)))
        rng.shuffle(order)
        sum_loss, n_batches = 0.0, 0
        opt.zero_grad(set_to_none=True)
        for b in range(batches_per_epoch):
            idx = order[b * args.batch:(b + 1) * args.batch]
            width = max(len(examples[i][0]) for i in idx)
            ids = torch.full((len(idx), width), pad, dtype=torch.long)
            mask = torch.zeros((len(idx), width), dtype=torch.long)
            labels = torch.full((len(idx), width), -100, dtype=torch.long)
            for r, i in enumerate(idx):
                n = len(examples[i][0])
                ids[r, :n] = torch.tensor(examples[i][0])
                mask[r, :n] = 1
                labels[r, :n] = torch.tensor(examples[i][1])
            ids, mask, labels = ids.to(device), mask.to(device), labels.to(device)
            with torch.autocast(device_type="cuda", dtype=torch.bfloat16, enabled=use_amp):
                logits = model(input_ids=ids, attention_mask=mask).logits
            loss = F.cross_entropy(logits.float().reshape(-1, 2), labels.reshape(-1), weight=class_weight, ignore_index=-100)
            (loss / args.accum).backward()
            sum_loss += float(loss.detach())
            n_batches += 1
            if (b + 1) % args.accum == 0 or b + 1 == batches_per_epoch:
                torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
                opt.step()
                sched.step()
                opt.zero_grad(set_to_none=True)
        epoch_loss = sum_loss / max(1, n_batches)
        dev_pieces = [p for p, _ in scorer.pieces_many([r.text for r in dev_rows])] if dev_rows else []
        m = dev_metrics(dev_rows, dev_pieces)
        m["epoch"] = epoch
        loss_by_epoch.append(round(epoch_loss, 6))
        dev_by_epoch.append(m)
        seconds_by_epoch.append(round(time.monotonic() - t0, 1))
        _log(f"marker train: epoch {epoch} loss {epoch_loss:.4f} dev span F1 {m['span_f1']:.4f} "
             f"recall {m['span_recall']:.4f} precision {m['span_precision']:.4f} {seconds_by_epoch[-1]} s")
        if m["span_f1"] > best_f1:
            best_f1, best_epoch = m["span_f1"], epoch
            best_state = {k: v.detach().to("cpu", copy=True) for k, v in model.state_dict().items()}

    if best_state is not None and best_epoch != args.epochs:
        model.load_state_dict(best_state)
    if device == "cuda":
        memory["torch_peak_mib"] = round(torch.cuda.max_memory_allocated() / 2**20, 1)
    memory["rss_peak_mib"] = peak_rss_mib()

    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(out))
    tok.save_pretrained(str(out))
    if not (out / "model.safetensors").is_file() or list(out.glob("*.bin")):
        raise RuntimeError("the model was not saved as safetensors")

    import transformers

    info = {
        "kind": "marker",
        "base": str(base),
        "base_name": base.name,
        "seed": args.seed,
        "settings": {
            "epochs": args.epochs,
            "batch": args.batch,
            "accum": args.accum,
            "lr": args.lr,
            "warmup_share": args.warmup,
            "warmup_steps": warmup,
            "weight_decay": args.weight_decay,
            "secret_weight": args.secret_weight,
            "max_grad_norm": 1.0,
            "window": WINDOW,
            "overlap": OVERLAP,
            "limit": args.limit,
            "device": device,
            "precision": "bf16 autocast" if use_amp else "float32",
            "checkpointing": bool(args.checkpointing),
            "kept": "the epoch with the best development span F1",
        },
        "rows": {
            "train": len(train_rows),
            "dev": len(dev_rows),
            "train_windows": len(examples),
            "train_tokens": all_tokens,
            "train_secret_tokens": secret_tokens,
            "train_ids_sha256": _ids_digest(train_rows),
            "dev_ids_sha256": _ids_digest(dev_rows),
        },
        "optimizer_steps": total_steps,
        "started": started,
        "seconds": round(time.monotonic() - began, 1),
        "seconds_by_epoch": seconds_by_epoch,
        "loss_by_epoch": loss_by_epoch,
        "dev_f1_by_epoch": [m["span_f1"] for m in dev_by_epoch],
        "dev_by_epoch": dev_by_epoch,
        "best_epoch": best_epoch,
        "memory": memory,
        "versions": {"torch": torch.__version__, "transformers": transformers.__version__},
    }
    with open(out / "train.json", "w", encoding="utf-8", newline="\n") as f:
        json.dump(info, f, indent=2)
        f.write("\n")
    _log(f"marker train: kept epoch {best_epoch}, {info['seconds']} s")
    return 0


# ---------- predict ----------

def predict(args: argparse.Namespace) -> int:
    device = args.device
    if device == "cuda":
        if not torch.cuda.is_available():
            raise RuntimeError("torch sees no CUDA device")
        wait_for_card(3000)
    det = load(Path(args.model), device, batch=args.batch)
    name = args.name or det.name
    rows = read_rows(Path(args.data))
    counts = {"rows": 0, "pieces": 0}

    def items():
        chunk: list[Row] = []

        def flush():
            try:
                got = list(det.spans_many([r.text for r in chunk]))
            except Exception as e:  # the message may quote a text, so only its type is kept (as shipped.predict)
                raise RuntimeError(f"rows {chunk[0].id} to {chunk[-1].id}: the marker failed with {type(e).__name__}") from None
            for r, (pieces, ms) in zip(chunk, got):
                counts["rows"] += 1
                counts["pieces"] += len(pieces)
                yield r.id, pieces, ms
            chunk.clear()

        for r in rows:
            chunk.append(r)
            if len(chunk) >= args.chunk:
                yield from flush()
        if chunk:
            yield from flush()

    began = time.monotonic()
    write_results(Path(args.out), name, items())
    _log(f"marker predict: {counts['rows']} rows, {counts['pieces']} pieces, {time.monotonic() - began:.1f} s")
    return 0


# ---------- the command line ----------

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="run.py marker")
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("train")
    t.add_argument("--base", required=True)
    t.add_argument("--train", required=True)
    t.add_argument("--dev", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--limit", type=int, default=None)
    t.add_argument("--epochs", type=int, default=3)
    t.add_argument("--seed", type=int, default=1)
    t.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    t.add_argument("--batch", type=int, default=16)
    t.add_argument("--accum", type=int, default=1)
    t.add_argument("--lr", type=float, default=5e-5)
    t.add_argument("--warmup", type=float, default=0.1, help="share of the optimizer steps spent warming up")
    t.add_argument("--weight-decay", type=float, default=0.01)
    t.add_argument("--secret-weight", type=float, default=1.0, help="loss weight of the secret label")
    t.add_argument("--checkpointing", action="store_true", help="gradient checkpointing, less card memory")
    t.add_argument("--need-mib", type=int, default=None, help="card memory to wait for, instead of the estimate")
    q = sub.add_parser("predict")
    q.add_argument("--model", required=True)
    q.add_argument("--data", required=True)
    q.add_argument("--out", required=True)
    q.add_argument("--device", choices=["cuda", "cpu"], default="cuda")
    q.add_argument("--name", default=None, help="the model name in the result rows, default the run folder's name")
    q.add_argument("--batch", type=int, default=32, help="windows a forward pass")
    q.add_argument("--chunk", type=int, default=64, help="rows whose windows are scored together")
    args = p.parse_args(argv)
    if args.cmd == "train":
        return train(args)
    return predict(args)


if __name__ == "__main__":
    raise SystemExit(main())
