"""Build the two-author reliability kit for the systematic mapping study.

Both authors rate the same items independently and blind to the published decisions. The kit has
five tasks:

  T1 screening       100 screening decisions (50 included, 50 excluded), same sample as rater_kit.py
  T2 classification  111 corpus studies stratified by leaf, same sample as rater_kit.py
  T3 channel coding  60 corpus studies from threat, evaluation and taxonomy leaves: primary
                     injection channel and attack form of each
  T4 attack forms    the 14 attack forms: channel and control class of each, from definitions only
  T5 framework review the 7 channels and 14 attack forms: clarity, distinctness, evidence (1-5)

All samples are drawn with explicit seeded generators. Nothing in the rating sheets reveals a
published decision. analysis/reliability_agreement.py computes the agreement once both authors
have filled in their sheets.

    python analysis/reliability_kit.py [--seed 2026] [--out docs/paper/EMSE/relevant-work/reliability]
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
import urllib.parse
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rater_kit import AUDIT, FRACTION, MIN_PER_LEAF, N_SCREEN_EXCLUDE, N_SCREEN_INCLUDE, corpus, screened  # noqa: E402

RATERS = ("rater-A", "rater-B")
CHANNEL_LEAVES = (
    "Content and interpretation", "Peer influence and composition", "State and discovery",
    "Execution and disclosure", "Topology and propagation", "Roles and trust boundaries",
    "Shared and deployed workflows", "Multi-agent evaluation", "Agent tasks and competitions",
    "Injection and protocol taxonomies",
)
N_CHANNEL_PER_LEAF = 6
CHANNELS = [f"C{i}" for i in range(1, 8)]


def _link(r: dict[str, str]) -> str:
    if r.get("link"):
        return r["link"]
    return "https://scholar.google.com/scholar?q=" + urllib.parse.quote(r["title"])


def _write(path: Path, header: list[str], rows: list[list[object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(header)
        w.writerows(rows)


def attack_forms() -> list[dict[str, str]]:
    with (AUDIT / "06_channel_tree.csv").open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    return [{"id": f"AF{i:02d}", **r} for i, r in enumerate(rows, 1)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default="docs/paper/EMSE/relevant-work/reliability")
    a = ap.parse_args()
    out = Path(a.out)

    # T1 and T2: the same draws as rater_kit.py (same generator, same order of calls)
    rng = random.Random(a.seed)
    by_leaf: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in corpus():
        by_leaf[r["leaf"]].append(r)
    cls = []
    for leaf in sorted(by_leaf):
        xs = sorted(by_leaf[leaf], key=lambda r: r["id"])
        cls += rng.sample(xs, min(len(xs), max(MIN_PER_LEAF, round(FRACTION * len(xs)))))
    rng.shuffle(cls)
    scr = sorted(screened(), key=lambda r: r["id"])
    inc = [r for r in scr if r["decision"] == "include"]
    exc = [r for r in scr if r["decision"] == "exclude"]
    t1 = rng.sample(inc, min(N_SCREEN_INCLUDE, len(inc))) + rng.sample(exc, min(N_SCREEN_EXCLUDE, len(exc)))
    rng.shuffle(t1)

    # T3: a separate generator, so T1 and T2 stay identical to the earlier kit
    rng3 = random.Random(a.seed + 3)
    t3 = []
    for leaf in CHANNEL_LEAVES:
        xs = sorted(by_leaf[leaf], key=lambda r: r["id"])
        t3 += rng3.sample(xs, min(len(xs), N_CHANNEL_PER_LEAF))
    rng3.shuffle(t3)

    forms = attack_forms()
    rng4 = random.Random(a.seed + 4)
    t4 = forms[:]
    rng4.shuffle(t4)

    for rater in RATERS:
        d = out / rater
        _write(d / "T1_screening.csv",
               ["item", "id", "title", "year", "link", "decision", "criterion", "confidence", "notes"],
               [[i, r["id"], r["title"], r["year"], _link(r), "", "", "", ""] for i, r in enumerate(t1, 1)])
        _write(d / "T2_classification.csv",
               ["item", "id", "title", "year", "link", "leaf", "confidence", "notes"],
               [[i, r["id"], r["title"], r["year"], _link(r), "", "", ""] for i, r in enumerate(cls, 1)])
        _write(d / "T3_channel_coding.csv",
               ["item", "id", "title", "year", "link", "primary_channel", "attack_form",
                "other_channels", "confidence", "notes"],
               [[i, r["id"], r["title"], r["year"], _link(r), "", "", "", "", ""] for i, r in enumerate(t3, 1)])
        _write(d / "T4_attack_forms.csv",
               ["item", "id", "attack_form", "channel", "control_class", "reported_in_literature",
                "confidence", "notes"],
               [[i, f["id"], f["attack_form"], "", "", "", "", ""] for i, f in enumerate(t4, 1)])
        review = [["channel", c, "", "", "", "", ""] for c in CHANNELS]
        review += [["attack_form", f["id"], "", "", "", "", ""] for f in forms]
        _write(d / "T5_framework_review.csv",
               ["element_type", "element_id", "clarity", "distinctness", "evidence", "suggested_change", "notes"],
               review)

    # reference copies for the raters: leaf codebook without counts, attack forms without answers
    with (AUDIT / "04_leaf_codebook.csv").open(encoding="utf-8") as fh:
        leaves = list(csv.DictReader(fh))
    _write(out / "codebook" / "leaf_codebook.csv", ["category", "subcategory", "leaf", "definition"],
           [[r["category"], r["subcategory"], r["leaf"], r["definition"]] for r in leaves])
    _write(out / "codebook" / "attack_forms.csv", ["id", "attack_form"],
           [[f["id"], f["attack_form"]] for f in forms])

    # answer key for T4, read only by the agreement script; raters must not open it
    _write(out / "_answer_key" / "T4_published.csv", ["id", "attack_form", "channel", "control_class"],
           [[f["id"], f["attack_form"], f["channel"].split(" ")[0] if f["channel"].startswith("C") else "any",
             f["control_class"]] for f in forms])
    _write(out / "reconciliation" / "reconciliation_log.csv",
           ["task", "item", "id", "rater_A", "rater_B", "agreed_value", "resolution_rationale", "date"], [])
    print(f"T1 {len(t1)} records, T2 {len(cls)} studies, T3 {len(t3)} studies, T4 {len(t4)} attack forms, "
          f"T5 {len(CHANNELS) + len(forms)} elements -> {out}")


if __name__ == "__main__":
    main()
