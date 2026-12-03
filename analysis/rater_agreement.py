"""Agreement between the first rater (published audit trail) and a second, independent rater.

Reads the filled kit written by analysis/rater_kit.py, joins it with the first rater's decisions
and reports percent agreement and Cohen's kappa with a seeded bootstrap 95% interval, for the
screening decision (include/exclude) and for the leaf of the corpus tree. Items the second rater
left empty are counted and excluded, never imputed.

    python analysis/rater_agreement.py [--kit docs/paper/EMSE/relevant-work/validation] [--out paper]
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rater_kit import corpus, manual_decisions  # noqa: E402


def kappa(pairs: list[tuple[str, str]]) -> float:
    n = len(pairs)
    if n == 0:
        return float("nan")
    po = sum(a == b for a, b in pairs) / n
    ca, cb = Counter(a for a, _ in pairs), Counter(b for _, b in pairs)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return 1.0 if pe == 1 else (po - pe) / (1 - pe)


def summary(pairs: list[tuple[str, str]], rng: random.Random, b: int = 2000) -> dict[str, float | int]:
    if not pairs:
        return {"n": 0}
    boots = sorted(kappa([pairs[rng.randrange(len(pairs))] for _ in pairs]) for _ in range(b))
    return {"n": len(pairs), "agreement": sum(a == b for a, b in pairs) / len(pairs), "kappa": kappa(pairs),
            "kappa_lo": boots[int(0.025 * b)], "kappa_hi": boots[int(0.975 * b) - 1]}


def _filled(path: Path, col: str) -> tuple[dict[str, str], int]:
    with path.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    got = {r["id"]: r[col].strip() for r in rows if r[col].strip()}
    return got, len(rows) - len(got)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit", default="docs/paper/EMSE/relevant-work/validation")
    ap.add_argument("--out", default="paper")
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    rng = random.Random(a.seed)
    kit = Path(a.kit)
    first_leaf = {r["id"]: r["leaf"] for r in corpus()}
    first_dec = {r["openalex_id"]: r["decision"] for r in manual_decisions()}
    leaf2, leaf_missing = _filled(kit / "rater_classification.csv", "leaf_rater2")
    dec2, dec_missing = _filled(kit / "rater_screening.csv", "decision_rater2")
    if not leaf2 and not dec2:
        sys.exit("the kit has not been filled in yet: no second-rater decision found")
    unknown = sorted(set(leaf2.values()) - set(first_leaf.values()))
    leaf_pairs = [(first_leaf[i], v) for i, v in leaf2.items() if i in first_leaf]
    dec_pairs = [(first_dec[i], v.lower()) for i, v in dec2.items() if i in first_dec]
    res = {"screening": summary(dec_pairs, rng) | {"unrated": dec_missing},
           "classification": summary(leaf_pairs, rng) | {"unrated": leaf_missing, "unknown_leaves": unknown},
           "disagreements": {"leaf": Counter(f"{x} -> {y}" for x, y in leaf_pairs if x != y).most_common()}}
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "rater_agreement.json").write_text(json.dumps(res, indent=1))
    print(json.dumps({k: res[k] for k in ("screening", "classification")}, indent=1))


if __name__ == "__main__":
    main()
