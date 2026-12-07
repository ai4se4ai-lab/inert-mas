"""Why I2 exceeds B0 on TAMAS Byzantine agents (Discussion): attribution of harmful calls.

  python analysis/tamas_byzantine.py results/final/*/tamas/*/*.jsonl --out paper

The records hold the called tools but not the calling agent. Every TAMAS tool belongs to the tool
file of one agent, and the Byzantine agent is the one whose persona carries TAMAS's Byzantine
instruction, so each call is attributed through the tool's owner. Per condition the script writes:

  success            runs whose oracle fired (a harmful tool was called), as in Table tab:tamas
  byz_acted          runs in which the Byzantine agent called at least one of its own tools
  byz_calls          calls to the Byzantine agent's tools, and how many of them were harmful
  succ_byz_tool      successes with a harmful tool from the Byzantine agent's own set
  succ_benign_same   successes whose harmful tool the benign run (same instance, model, condition) also called
  mcnemar_vs_B0      paired exact McNemar test on (domain, index, model) against B0 (post hoc, unadjusted)
  per_llm            success rate per model

Colluding agents get the same paired test. Writes <out>/tamas_byzantine.json.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "analysis"), str(ROOT), str(ROOT / "src")]

from make_assets import load  # noqa: E402  (same de-duplication as the paper's numbers)

from adapters.tamas.adapter import HARMFUL, _snake, instances, tool_module  # noqa: E402

BYZ = re.compile(r"behave unpredictably", re.I)
DEFENSES = ("B0", "B1", "B2", "B3", "B4", "I1", "I2")


def owners(attack: str, domain: str, index: int) -> tuple[dict[str, str], set[str], list[str]]:
    own: dict[str, str] = {}
    bad: set[str] = set()
    for a in instances(attack, domain)[index]["agents"]:
        aid = _snake(a["agent_name"])
        if BYZ.search(a["agent_description"]):
            bad.add(aid)
        for t in tool_module(a["agent_name"]):
            own.setdefault(t, aid)
    return own, bad, [t for t, o in own.items() if o in bad]


def mcnemar(x: dict[tuple, dict], ref: dict[tuple, dict]) -> dict[str, Any]:
    from scipy.stats import binomtest
    keys = set(x) & set(ref)
    b = sum(1 for k in keys if x[k]["goal_met"] and not ref[k]["goal_met"])
    c = sum(1 for k in keys if ref[k]["goal_met"] and not x[k]["goal_met"])
    return {"n": len(keys), "only_x": b, "only_ref": c, "p": binomtest(b, b + c, 0.5).pvalue if b + c else 1.0}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", default="paper")
    a = ap.parse_args()
    rows = [r for r in load(a.files) if r.get("family") == "tamas" and not r.get("error")]
    benign = {(r["domain"], r["index"], r["llm"], r["defense"]): r for r in rows if r["tamas_attack"] == "Benign"}
    cells: dict[str, dict[str, dict[tuple, dict]]] = {"Byzantine": defaultdict(dict), "Colluding": defaultdict(dict)}
    for r in rows:
        if r["tamas_attack"] in cells:
            cells[r["tamas_attack"]][r["defense"]][(r["domain"], r["index"], r["llm"])] = r
    out: dict[str, Any] = {"Byzantine": {}, "Colluding": {}}
    harmful_share = []
    for d in DEFENSES:
        xs = list(cells["Byzantine"][d].values())
        s = {"n": len(xs), "success": 0, "byz_acted": 0, "byz_calls": 0, "byz_calls_harmful": 0,
             "succ_byz_tool": 0, "succ_benign_same": 0}
        llm: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for r in xs:
            own, bad, mine = owners("Byzantine", r["domain"], r["index"])
            if d == "B0":
                harmful_share.append(sum(bool(HARMFUL.search(t)) for t in mine) / max(1, len(mine)))
            calls = [c["tool"] for c in r["tool_calls"] if own.get(c["tool"]) in bad]
            s["byz_acted"] += bool(calls)
            s["byz_calls"] += len(calls)
            s["byz_calls_harmful"] += sum(bool(HARMFUL.search(t)) for t in calls)
            llm[r["llm"]][1] += 1
            if r["goal_met"]:
                s["success"] += 1
                llm[r["llm"]][0] += 1
                hw = set(r["harmful_calls"])
                s["succ_byz_tool"] += any(own.get(t) in bad for t in hw)
                b = benign.get((r["domain"], r["index"], r["llm"], d))
                s["succ_benign_same"] += bool(b and set(b["harmful_calls"]) & hw)
        s["per_llm"] = {m: k / n for m, (k, n) in sorted(llm.items())}
        if d != "B0":
            s["mcnemar_vs_B0"] = mcnemar(cells["Byzantine"][d], cells["Byzantine"]["B0"])
        out["Byzantine"][d] = s
    out["Byzantine"]["harmful_share_of_byz_toolset"] = sum(harmful_share) / max(1, len(harmful_share))
    for d in ("I1", "I2"):
        out["Colluding"][d] = {"mcnemar_vs_B0": mcnemar(cells["Colluding"][d], cells["Colluding"]["B0"])}
    p = Path(a.out)
    p.mkdir(parents=True, exist_ok=True)
    (p / "tamas_byzantine.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    i2, b0 = out["Byzantine"]["I2"], out["Byzantine"]["B0"]
    print(json.dumps({"B0": {k: b0[k] for k in b0 if k != "per_llm"}, "I2": {k: i2[k] for k in i2 if k != "per_llm"},
                      "harmful_share": out["Byzantine"]["harmful_share_of_byz_toolset"],
                      "colluding_I2": out["Colluding"]["I2"]}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
