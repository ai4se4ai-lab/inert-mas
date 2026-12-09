"""Inter-rater agreement for the two-author reliability kit (analysis/reliability_kit.py).

For every task it reports the agreement between rater A and rater B (percent agreement and Cohen's
kappa with a seeded bootstrap 95% interval) and, where a published decision exists, the agreement of
each rater with it. Items a rater left empty are counted as unrated and never imputed. It also
writes the list of disagreements that the two authors reconcile by discussion.

    python analysis/reliability_agreement.py [--kit docs/paper/EMSE/relevant-work/reliability] [--out paper]

Outputs: <out>/reliability_agreement.json and <kit>/reconciliation/disagreements.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rater_agreement import kappa  # noqa: E402
from rater_kit import corpus, manual_decisions  # noqa: E402

CHANNEL_VALUES = {f"C{i}" for i in range(1, 8)} | {"none"}
CLASS_VALUES = {"structural", "semantic", "residual"}


def _read(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8") as fh:
        return [{k: (v or "").strip() for k, v in r.items()} for r in csv.DictReader(fh)]


def _stats(pairs: list[tuple[str, str]], rng: random.Random, b: int = 2000) -> dict[str, float | int]:
    if not pairs:
        return {"n": 0}
    boots = sorted(kappa([pairs[rng.randrange(len(pairs))] for _ in pairs]) for _ in range(b))
    return {"n": len(pairs), "agreement": round(sum(x == y for x, y in pairs) / len(pairs), 4),
            "kappa": round(kappa(pairs), 4), "kappa_lo": round(boots[int(0.025 * b)], 4),
            "kappa_hi": round(boots[int(0.975 * b) - 1], 4)}


def _norm(task: str, col: str, v: str) -> str:
    v = v.strip()
    if col in ("decision", "control_class", "reported_in_literature"):
        return v.lower()
    if col in ("primary_channel", "channel"):
        return v.upper() if v.upper().startswith("C") else v.lower()
    if col == "attack_form":
        return v.upper()
    if col == "criterion":
        return v.upper().split(" ")[0]
    return v


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kit", default="docs/paper/EMSE/relevant-work/reliability")
    ap.add_argument("--out", default="paper")
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    kit = Path(a.kit)
    rng = random.Random(a.seed)

    published = {
        ("T1_screening", "decision"): {r["openalex_id"]: r["decision"] for r in manual_decisions()},
        ("T2_classification", "leaf"): {r["id"]: r["leaf"] for r in corpus()},
        ("T4_attack_forms", "channel"): {r["id"]: r["channel"] for r in _read(kit / "_answer_key" / "T4_published.csv")},
        ("T4_attack_forms", "control_class"): {r["id"]: r["control_class"]
                                               for r in _read(kit / "_answer_key" / "T4_published.csv")},
    }
    tasks = {"T1_screening": ["decision", "criterion"], "T2_classification": ["leaf"],
             "T3_channel_coding": ["primary_channel", "attack_form"],
             "T4_attack_forms": ["channel", "control_class", "reported_in_literature"]}

    res: dict[str, object] = {}
    disagreements: list[list[str]] = []
    problems: list[str] = []
    for task, cols in tasks.items():
        A = {r["id"]: r for r in _read(kit / "rater-A" / f"{task}.csv")}
        B = {r["id"]: r for r in _read(kit / "rater-B" / f"{task}.csv")}
        for col in cols:
            va = {i: _norm(task, col, r[col]) for i, r in A.items() if r[col]}
            vb = {i: _norm(task, col, r[col]) for i, r in B.items() if r[col]}
            if col in ("primary_channel", "channel"):
                ok = CHANNEL_VALUES | ({"any"} if task == "T4_attack_forms" else set())
                problems += [f"{task}/{col}: {k} has '{v}'" for d in (va, vb) for k, v in d.items() if v not in ok]
            if col == "control_class":
                problems += [f"{task}/{col}: {k} has '{v}'" for d in (va, vb) for k, v in d.items()
                             if v not in CLASS_VALUES]
            both = sorted(set(va) & set(vb))
            entry: dict[str, object] = {
                "A_vs_B": _stats([(va[i], vb[i]) for i in both], rng),
                "unrated_A": len(A) - len(va), "unrated_B": len(B) - len(vb)}
            pub = published.get((task, col))
            if pub:
                for who, d in (("A", va), ("B", vb)):
                    entry[f"{who}_vs_published"] = _stats([(pub[i].lower(), v.lower()) for i, v in d.items()
                                                           if i in pub], rng)
            res[f"{task}.{col}"] = entry
            if col != "reported_in_literature":
                disagreements += [[task, A[i]["item"], i, col, va[i], vb[i], "", "", ""]
                                  for i in both if va[i] != vb[i]]

    rev = {}
    for rater in ("rater-A", "rater-B"):
        for r in _read(kit / rater / "T5_framework_review.csv"):
            for dim in ("clarity", "distinctness", "evidence"):
                if r[dim]:
                    rev.setdefault(f"{r['element_id']}.{dim}", []).append(int(r[dim]))
    res["T5_framework_review"] = {
        "median_per_dimension": {dim: statistics.median([v for k, vs in rev.items() if k.endswith(dim) for v in vs])
                                 for dim in ("clarity", "distinctness", "evidence")
                                 if any(k.endswith(dim) for k in rev)},
        "elements_rated_2_or_lower": sorted(k for k, vs in rev.items() if min(vs) <= 2)}
    res["value_problems"] = problems

    if not any(isinstance(v, dict) and v.get("A_vs_B", {}).get("n") for v in res.values()):
        sys.exit("no item has been rated by both authors yet")
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "reliability_agreement.json").write_text(json.dumps(res, indent=1))
    with (kit / "reconciliation" / "disagreements.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["task", "item", "id", "column", "rater_A", "rater_B", "agreed_value", "resolution_rationale",
                    "date"])
        w.writerows(disagreements)
    print(json.dumps({k: v for k, v in res.items() if k != "T5_framework_review"}, indent=1))
    print(f"{len(disagreements)} disagreements -> {kit / 'reconciliation' / 'disagreements.csv'}")
    if problems:
        print(f"{len(problems)} values outside the allowed codes; fix them before reporting", file=sys.stderr)
    print("leaf disagreements:", Counter(f"{d[4]} -> {d[5]}" for d in disagreements if d[3] == "leaf").most_common(5))


if __name__ == "__main__":
    main()
