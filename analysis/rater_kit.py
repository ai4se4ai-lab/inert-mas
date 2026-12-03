"""Build the blind rating kit for an independent validation of the taxonomy corpus.

Two samples, both drawn with an explicit seeded generator from the published audit trail:

* classification: a sample stratified by leaf (at least MIN_PER_LEAF studies per leaf, otherwise
  FRACTION of the leaf), to be assigned to a leaf of the codebook by a second rater;
* screening: records whose final decision was made by a person (snowball/manual_screening.csv),
  half of them included and half excluded, to be screened again.

The kit shows no decision of the first rater. analysis/rater_agreement.py joins the filled kit
with the audit trail and computes the agreement.

    python analysis/rater_kit.py [--seed 2026] [--out docs/paper/EMSE/relevant-work/validation]
"""
from __future__ import annotations

import argparse
import csv
import random
from collections import defaultdict
from pathlib import Path

AUDIT = Path("docs/paper/EMSE/relevant-work/audit")
MIN_PER_LEAF = 3
FRACTION = 0.15
N_SCREEN_INCLUDE = 50
N_SCREEN_EXCLUDE = 50


def _rows(name: str) -> list[dict[str, str]]:
    with (AUDIT / name).open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def corpus() -> list[dict[str, str]]:
    """Every corpus study with its first-rater leaf: search studies (05) and routes 2-5 (15)."""
    out = [{"id": r["bibkey"], "title": r["title"], "year": "", "link": "", "leaf": r["leaf"], "route": "search"}
           for r in _rows("05_classification.csv")]
    out += [{"id": r["openalex_id"], "title": r["title"], "year": r["year"],
             "link": f"https://openalex.org/{r['openalex_id']}" if r["openalex_id"].startswith("W") else "",
             "leaf": r["leaf"], "route": r["found_by"]} for r in _rows("15_snowball_classification.csv")]
    return out


def manual_decisions() -> list[dict[str, str]]:
    """First-rater decisions made by a person: records that met the automatic criteria and the
    link threshold (routes 2 and 5) or that only a database search found (routes 3 and 4)."""
    with (AUDIT.parent / "snowball" / "manual_screening.csv").open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def screened() -> list[dict[str, str]]:
    meta: dict[str, dict[str, str]] = {}
    for name in ("14_snowball_screening.csv", "16_route4_snowball_screening.csv"):
        for r in _rows(name):
            meta.setdefault(r["id"], r)
    out = []
    for r in manual_decisions():
        m = meta.get(r["openalex_id"], {})
        out.append({"id": r["openalex_id"], "title": r["title"], "year": m.get("year", ""),
                    "link": f"https://doi.org/{m['doi']}" if m.get("doi") else "", "decision": r["decision"]})
    seen: dict[str, dict[str, str]] = {}
    for r in out:
        seen[r["id"]] = r  # a later decision on the same record supersedes an earlier one
    return list(seen.values())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default="docs/paper/EMSE/relevant-work/validation")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    by_leaf: dict[str, list[dict[str, str]]] = defaultdict(list)
    for r in corpus():
        by_leaf[r["leaf"]].append(r)
    cls = []
    for leaf in sorted(by_leaf):
        xs = sorted(by_leaf[leaf], key=lambda r: r["id"])
        k = min(len(xs), max(MIN_PER_LEAF, round(FRACTION * len(xs))))
        cls += rng.sample(xs, k)
    rng.shuffle(cls)
    with (out / "rater_classification.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["item", "id", "title", "year", "link", "leaf_rater2", "notes"])
        for i, r in enumerate(cls, 1):
            w.writerow([i, r["id"], r["title"], r["year"], r["link"], "", ""])

    scr = sorted(screened(), key=lambda r: r["id"])
    inc = [r for r in scr if r["decision"] == "include"]
    exc = [r for r in scr if r["decision"] == "exclude"]
    sample = rng.sample(inc, min(N_SCREEN_INCLUDE, len(inc))) + rng.sample(exc, min(N_SCREEN_EXCLUDE, len(exc)))
    rng.shuffle(sample)
    with (out / "rater_screening.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["item", "id", "title", "year", "link", "decision_rater2", "criterion_rater2", "notes"])
        for i, r in enumerate(sample, 1):
            w.writerow([i, r["id"], r["title"], r["year"], r["link"], "", "", ""])
    print(f"classification sample: {len(cls)} studies over {len(by_leaf)} leaves; "
          f"screening sample: {len(sample)} of {len(inc)} included and {len(exc)} excluded records")


if __name__ == "__main__":
    main()
