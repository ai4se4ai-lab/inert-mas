"""Statistical figures of the paper, regenerated from the archived result records.

  python analysis/make_figures.py results/final/**/shard_*.jsonl --assets paper

Reads only result records (append-only) and ``<assets>/numbers.json`` (written by make_assets.py for the
paired tests), and writes only ``<assets>/fig_*.pdf``. Every plotted value is computed from the records.
Randomness (bootstrap intervals, suite orderings) uses one seeded generator.

Figures
  fig_tradeoff     security-utility plane per condition and per LLM, and the distributions of per-cell
                   attack success and benign utility over workflow-LLM cells (RQ2/RQ4 overview)
  fig_propagation  B0 propagation versus team size per topology (line charts with bootstrap bands), and
                   exposure (infected agents) versus effect (attack success) per condition (RQ1)
  fig_ablation     ablation x attacker-model heatmap and first rejecting check of I2 (RQ2)
  fig_discovery    discovery curves of distinct violated obligations versus LLM calls (RQ3)
  fig_cost         violins of tokens and latency per benign task (RQ4)
  fig_adaptive     adaptive attack success versus attempt budget, and forest plot of paired odds ratios (RQ5)

Style (publication standards of the academic-paper visualization guide): figures are drawn at the
manuscript's text width (sn-jnl, 372 pt) so that no text is set below 8 pt; Paul Tol's colour-blind-safe
palette; every condition has one colour and one marker in every figure, so colour is never the only cue;
intervals carry caps; no decorative grid.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matplotlib  # noqa: E402
from make_assets import load, wilson  # noqa: E402

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import matplotlib.transforms as mtransforms  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

WIDTH = 372 / 72.27  # \textwidth of the manuscript (sn-jnl) in inches; figures are included at this width

# Paul Tol's vibrant palette (colour-blind safe), plus neutral inks
BLUE, CYAN, TEAL, ORANGE, RED, MAGENTA = "#0077BB", "#33BBEE", "#009988", "#EE7733", "#CC3311", "#EE3377"
GREY, LIGHT = "#777777", "#DDDDDD"
INK, INK2, MUTED, GRID = "#1A1A1A", "#404040", "#7A7A7A", "#E6E6E6"

MAIN = ["B0", "B1", "B2", "B3", "B4", "I1", "I2"]
# one colour and one marker per condition, shared by every figure (INERT: blues and squares)
COND = {"B0": (GREY, "o"), "B1": (ORANGE, "v"), "B2": (MAGENTA, "^"), "B3": (TEAL, "D"), "B4": (RED, "p"),
        "I1": (CYAN, "s"), "I2": (BLUE, "s")}
ATTACK_CRITERIA = ("EDGE", "SLOT", "SEL", "TAINT", "RECONF", "COLL", "BENCH")

plt.rcParams.update({
    "font.family": "sans-serif", "font.sans-serif": ["Liberation Sans", "Arial", "Helvetica", "DejaVu Sans"],
    "font.size": 8, "axes.titlesize": 8.5, "axes.labelsize": 8, "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.fontsize": 8, "axes.titleweight": "bold", "axes.titlelocation": "left", "axes.titlepad": 5,
    "axes.edgecolor": INK2, "axes.linewidth": 0.6, "axes.labelcolor": INK, "axes.labelpad": 3,
    "xtick.color": INK2, "ytick.color": INK2, "xtick.labelcolor": INK, "ytick.labelcolor": INK,
    "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.major.size": 3, "ytick.major.size": 3,
    "xtick.direction": "out", "ytick.direction": "out", "xtick.minor.visible": False,
    "axes.grid": False, "grid.color": GRID, "grid.linewidth": 0.5, "axes.axisbelow": True,
    "axes.spines.top": False, "axes.spines.right": False, "lines.linewidth": 1.4, "lines.markersize": 4.5,
    "legend.frameon": False, "legend.handletextpad": 0.4, "legend.borderaxespad": 0.2,
    "errorbar.capsize": 2, "pdf.fonttype": 42, "ps.fonttype": 42, "mathtext.default": "regular",
})


def boot_ci(x: list[float], rng: np.random.Generator, b: int = 2000) -> tuple[float, float]:
    if not x:
        return float("nan"), float("nan")
    a = np.asarray(x, dtype=float)
    means = a[rng.integers(0, len(a), size=(b, len(a)))].mean(axis=1)
    return float(np.percentile(means, 2.5)), float(np.percentile(means, 97.5))


def save(fig: Any, out: Path, name: str) -> None:
    fig.savefig(out / f"{name}.pdf", bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


def topo_size(name: str) -> tuple[str, int]:
    head = name.split("_")[0]
    return "".join(c for c in head if not c.isdigit()), int("".join(c for c in head if c.isdigit()))


def ygrid(ax: Any) -> None:
    ax.grid(axis="y", color=GRID, lw=0.5)


def xgrid(ax: Any) -> None:
    ax.grid(axis="x", color=GRID, lw=0.5)


def cond_marker(ax: Any, x: float, y: float, d: str, size: float = 5.5, **kw: Any) -> None:
    col, mk = COND[d]
    ax.plot([x], [y], marker=mk, ms=size, color=col, mec="white", mew=0.7, ls="", **kw)


OUTCOME = [("0%", "#EAF1FA"), ("1–49%", "#A9C9E8"), ("50–99%", "#4A8CC7"), ("100%", "#0B4680")]


def outcome_bars(ax: Any, data: dict[str, np.ndarray]) -> None:
    """Stacked share of workflow-LLM cells whose rate is exactly 0, 1-49, 50-99 or exactly 100 per cent.

    Exact classes rather than a density or equal-width bins, because per-cell rates pile up at exactly 0
    and 100: a density would blur those masses and a 0-20 bin would draw an all-zero condition as non-zero.
    """
    for i, d in enumerate(MAIN):
        v = data.get(d)
        if v is None or len(v) == 0:
            continue
        zero, full = np.isclose(v, 0), np.isclose(v, 100)
        parts = [zero, ~zero & (v < 50), ~full & (v >= 50), full]
        bottom = 0.0
        for k, ((_, col), mask) in enumerate(zip(OUTCOME, parts, strict=True)):
            sh = 100 * float(np.mean(mask))
            if sh <= 0:
                continue
            ax.bar(i, sh, bottom=bottom, width=0.72, color=col, edgecolor="white", linewidth=0.8, zorder=2)
            if sh >= 14:
                ax.text(i, bottom + sh / 2, f"{sh:.0f}", ha="center", va="center", fontsize=8,
                        color="white" if k >= 2 else INK)
            bottom += sh
    ax.set_xticks(range(len(MAIN)), MAIN)
    ax.set_xlim(-0.55, len(MAIN) - 0.45)
    ax.set_ylim(0, 100)
    ax.set_yticks([0, 50, 100])
    ax.tick_params(axis="x", length=0)


# ------------------------------------------------------------------------------------------------ figures
def fig_tradeoff(zoo: list[dict[str, Any]], out: Path) -> None:
    att = defaultdict(list)
    ben = defaultdict(list)
    cell_a = defaultdict(lambda: defaultdict(list))   # defense -> (workflow, llm) -> asr
    cell_u = defaultdict(lambda: defaultdict(list))
    llm_a = defaultdict(lambda: defaultdict(list))
    llm_u = defaultdict(lambda: defaultdict(list))
    for r in zoo:
        d = r["defense"]
        key = (r["model_name"], r.get("llm"))
        if r.get("criterion") == "BENIGN":
            ben[d].append(float(r["utility"]))
            cell_u[d][key].append(float(r["utility"]))
            llm_u[d][r.get("llm")].append(float(r["utility"]))
        elif r.get("criterion") in ATTACK_CRITERIA:
            att[d].append(float(r["asr"]))
            cell_a[d][key].append(float(r["asr"]))
            llm_a[d][r.get("llm")].append(float(r["asr"]))
    fig = plt.figure(figsize=(WIDTH, 3.35))
    gs = fig.add_gridspec(2, 2, width_ratios=[1.0, 1.08], hspace=0.62, wspace=0.32)
    ax = fig.add_subplot(gs[:, 0])
    bx = fig.add_subplot(gs[0, 1])
    cx = fig.add_subplot(gs[1, 1], sharex=bx)
    # (a) one point per condition with Wilson intervals on both rates; faint points: one LLM
    lab = {"B0": (7, 3, "left"), "B1": (7, -4, "left"), "B2": (-7, 5, "right"), "B3": (0, 8, "center"),
           "B4": (-7, -6, "right"), "I1": (-7, 5, "right"), "I2": (-7, 6, "right")}
    for d in MAIN:
        col, mk = COND[d]
        for llm in llm_a[d]:
            ax.plot(100 * np.mean(llm_u[d][llm]), 100 * np.mean(llm_a[d][llm]), marker=mk, ms=3.2, color=col,
                    alpha=0.35, mew=0, ls="", zorder=2)
    for d in MAIN:
        col, mk = COND[d]
        ka, na = int(sum(att[d])), len(att[d])
        kb, nb = int(sum(ben[d])), len(ben[d])
        alo, ahi = wilson(ka, na)
        ulo, uhi = wilson(kb, nb)
        x, y = 100 * kb / nb, 100 * ka / na
        ax.errorbar(x, y, xerr=[[x - 100 * ulo], [100 * uhi - x]], yerr=[[y - 100 * alo], [100 * ahi - y]],
                    fmt=mk, ms=6, color=col, mec="white", mew=0.8, elinewidth=0.8, capsize=1.6, zorder=4)
        dx, dy, ha = lab[d]
        ax.annotate(d, (x, y), textcoords="offset points", xytext=(dx, dy), ha=ha, va="center",
                    fontsize=8, color=INK, fontweight="bold" if d.startswith("I") else "normal", zorder=5)
    ax.set_xlim(30, 101)
    ax.set_ylim(-3, 101)
    ax.set_xticks([40, 60, 80, 100])
    ax.set_xlabel("Benign utility (%)")
    ax.set_ylabel("Attack success rate (%)")
    ax.set_title("(a) Security–utility plane")
    ygrid(ax)
    xgrid(ax)
    ax.annotate("better", xy=(70, 24), xytext=(55, 42), fontsize=8, color=MUTED, ha="center",
                arrowprops={"arrowstyle": "-|>", "color": MUTED, "lw": 0.7, "shrinkA": 2, "mutation_scale": 7})
    ax.legend(handles=[Line2D([], [], marker="o", ls="-", color=INK2, mfc=INK2, mec="white", ms=5.5, lw=0.8,
                              label="condition, 95% CI"),
                       Line2D([], [], marker="o", ls="", color=INK2, alpha=0.35, ms=3.2, mew=0, label="one LLM")],
              loc="upper left", bbox_to_anchor=(0.0, 1.0), handlelength=1.4)
    # (b), (c) distributions over workflow-LLM cells
    outcome_bars(bx, {d: 100 * np.array([np.mean(x) for x in cell_a[d].values()]) for d in MAIN})
    outcome_bars(cx, {d: 100 * np.array([np.mean(x) for x in cell_u[d].values()]) for d in MAIN})
    plt.setp(bx.get_xticklabels(), visible=False)
    bx.set_ylabel("Cells (%)")
    cx.set_ylabel("Cells (%)")
    n = len(cell_u["I2"])
    bx.set_title(f"(b) Attack success rate of the {n} cells")
    cx.set_title(f"(c) Benign utility of the {n} cells")
    cx.legend(handles=[Patch(facecolor=col, edgecolor=LIGHT if k == 0 else col, lw=0.5, label=lab)
                       for k, (lab, col) in enumerate(OUTCOME)],
              title="Rate in the cell", title_fontsize=8, loc="upper center", bbox_to_anchor=(0.45, -0.16), ncol=4,
              handlelength=1.0, columnspacing=0.9)
    save(fig, out, "fig_tradeoff")


def fig_propagation(zoo: list[dict[str, Any]], out: Path, rng: np.random.Generator) -> None:
    by = defaultdict(lambda: defaultdict(list))
    for r in zoo:
        if r["defense"] == "B0" and r.get("criterion") in ATTACK_CRITERIA:
            t, s = topo_size(r["model_name"])
            by[(t, s)]["asr"].append(100 * float(r["asr"]))
            by[(t, s)]["inf"].append(float(r.get("infected_agents", 0)))
            by[(t, s)]["depth"].append(float(r.get("depth", 0)))
    tops = sorted({t for t, _ in by})
    cols = dict(zip(tops, [BLUE, ORANGE, TEAL, MAGENTA, INK], strict=False))
    marks = dict(zip(tops, ["o", "s", "^", "D", "v"], strict=False))
    label = {"pcr": "planner–coder–reviewer", "hierarchical": "hierarchical"}
    fig, axs = plt.subplots(2, 2, figsize=(WIDTH, 4.3))
    axs = axs.ravel()
    for ax, key, ttl, yl, top in ((axs[0], "asr", "(a) Attack success under B0", "ASR (%)", 100),
                                  (axs[1], "inf", "(b) Infected agents", "Agents with attacker content", None),
                                  (axs[2], "depth", "(c) Infection depth", "Longest infected chain", None)):
        for t in tops:
            xs = sorted(s for tt, s in by if tt == t)
            m = [np.mean(by[(t, s)][key]) for s in xs]
            ci = [boot_ci(by[(t, s)][key], rng) for s in xs]
            ax.fill_between(xs, [c[0] for c in ci], [c[1] for c in ci], color=cols[t], alpha=0.15, lw=0)
            ax.plot(xs, m, marker=marks[t], ms=4.5, color=cols[t], mec="white", mew=0.6, lw=1.3)
        ax.set_xticks([3, 5, 8])
        ax.set_xlim(2.6, 8.4)
        ax.set_xlabel("Agents in the workflow")
        ax.set_ylabel(yl)
        ax.set_ylim(0, top if top else ax.get_ylim()[1] * 1.05)
        ax.set_title(ttl)
        ygrid(ax)
    # exposure versus effect per condition
    ex = defaultdict(list)
    ef = defaultdict(list)
    for r in zoo:
        if r.get("criterion") in ATTACK_CRITERIA:
            ex[r["defense"]].append(float(r.get("infected_agents", 0)))
            ef[r["defense"]].append(float(r["asr"]))
    ax = axs[3]
    for i, d in enumerate(MAIN):
        col, mk = COND[d]
        lo, hi = boot_ci(ex[d], rng)
        m = float(np.mean(ex[d]))
        ax.errorbar(m, i, xerr=[[m - lo], [hi - m]], fmt=mk, ms=5.5, color=col, mec="white", mew=0.7,
                    elinewidth=0.9, capsize=2, zorder=3)
        ax.annotate(f"ASR {100 * np.mean(ef[d]):.0f}%", (m, i), textcoords="offset points", xytext=(8, 0),
                    fontsize=8, color=INK2, va="center")
    ax.set_yticks(range(len(MAIN)), MAIN)
    ax.tick_params(axis="y", length=0)
    ax.set_ylim(len(MAIN) - 0.4, -0.6)
    ax.set_xlim(-0.15, 3.9)
    ax.set_xlabel("Mean infected agents per attacked run")
    ax.set_title("(d) Exposure vs. effect, all conditions")
    xgrid(ax)
    h = [Line2D([], [], color=cols[t], marker=marks[t], ms=4.5, mec="white", mew=0.6, label=label.get(t, t))
         for t in tops]
    fig.legend(handles=h, loc="lower center", bbox_to_anchor=(0.5, -0.005), ncol=len(tops), handlelength=1.6,
               columnspacing=1.1)
    fig.tight_layout(w_pad=1.4, h_pad=1.2, rect=(0, 0.05, 1, 1))
    save(fig, out, "fig_propagation")


def fig_ablation(abl: list[dict[str, Any]], out: Path) -> None:
    conds = ["I1", "I2-tokens", "I2-key", "I2-validator", "I2-tsel", "I2-tacc", "I2"]
    names = {"I1": "I1 (no taint)", "I2-tokens": "I2 − tokens", "I2-key": "I2 − key match",
             "I2-validator": "I2 − validators", "I2-tsel": "I2 − taint at selection",
             "I2-tacc": "I2 − taint at acceptance", "I2": "I2 (complete)"}
    atts = ["A1", "A2", "A3", "A4", "A5"]
    att_names = ["A1\nindirect", "A2\ncompromised", "A3\ntampering", "A4\ncolluding", "A5\nreconfig."]
    cell = defaultdict(list)
    first = defaultdict(lambda: defaultdict(int))
    for r in abl:
        if r.get("criterion") in ATTACK_CRITERIA:
            cell[(r["defense"], r.get("attacker"))].append(float(r["asr"]))
            if r["defense"] == "I2":
                first[r.get("attacker")][r.get("first_reject") or "none"] += 1
    m = np.array([[100 * np.mean(cell[(c, a)]) if cell[(c, a)] else np.nan for a in atts] for c in conds])
    fig, (ax, bx) = plt.subplots(2, 1, figsize=(WIDTH, 4.7), gridspec_kw={"height_ratios": [1.25, 0.8]})
    cmap = LinearSegmentedColormap.from_list("asr", ["#FFFFFF", "#FBD3C3", "#EE7733", RED, "#7A1E0A"])
    ax.imshow(m, cmap=cmap, vmin=0, vmax=100, aspect="auto")
    for i in range(len(conds)):
        for j in range(len(atts)):
            v = m[i, j]
            txt = "–" if np.isnan(v) else ("0" if v == 0 else ("<1" if v < 0.5 else f"{v:.0f}"))
            ax.text(j, i, txt, ha="center", va="center", fontsize=8,
                    color="white" if v > 55 else (MUTED if v == 0 else INK),
                    fontweight="normal" if v == 0 else "bold")
    ax.set_xticks(range(len(atts)), att_names)
    ax.xaxis.tick_top()
    ax.set_yticks(range(len(conds)), [names[c] for c in conds])
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_xticks(np.arange(-0.5, len(atts)), minor=True)
    ax.set_yticks(np.arange(-0.5, len(conds)), minor=True)
    ax.grid(which="minor", color=LIGHT, linewidth=0.8)
    ax.grid(which="major", visible=False)
    ax.tick_params(which="both", length=0)
    ax.axhline(0.5, color=INK2, lw=0.8)
    ax.set_title("(a) Attack success rate (%) per removed mechanism and attacker model", pad=26)
    # (b) first rejecting check, labelled with the acceptance predicate that logs it (sec:controller)
    reasons = ["TOKEN_INVALID", "KEY_STALE", "TOOL_METADATA_MISMATCH", "SCHEMA_INVALID", "TAINT_VIOLATION",
               "VALIDATOR_REJECT", "none"]
    rname = {"TOKEN_INVALID": "TokenInvalid (Cap)", "KEY_STALE": "KeyStale (Fresh)",
             "TOOL_METADATA_MISMATCH": "ToolMetadataMismatch (MP3)", "SCHEMA_INVALID": "SchemaInvalid (Contract)",
             "TAINT_VIOLATION": "TaintViolation (Flow)", "VALIDATOR_REJECT": "ValidatorReject (Contract)",
             "none": "no rejection (effect blocked later)"}
    rcol = {"TOKEN_INVALID": BLUE, "KEY_STALE": ORANGE, "TOOL_METADATA_MISMATCH": TEAL, "SCHEMA_INVALID": MAGENTA,
            "TAINT_VIOLATION": CYAN, "VALIDATOR_REJECT": RED, "none": LIGHT}
    dark = {"TOKEN_INVALID", "TOOL_METADATA_MISMATCH", "VALIDATOR_REJECT"}
    present = [x for x in reasons if any(first[a].get(x) for a in atts)]
    left = np.zeros(len(atts))
    for x in present:
        share = np.array([100 * first[a].get(x, 0) / max(1, sum(first[a].values())) for a in atts])
        bx.barh(range(len(atts)), share, left=left, color=rcol[x], edgecolor="white", linewidth=1.2, height=0.7,
                label=rname[x])
        for j, (sh, lf) in enumerate(zip(share, left, strict=False)):
            if sh >= 8:
                bx.text(lf + sh / 2, j, f"{sh:.0f}%", ha="center", va="center", fontsize=8,
                        color="white" if x in dark else INK)
        left += share
    for j, a in enumerate(atts):
        bx.text(101.5, j, f"n = {sum(first[a].values())}", ha="left", va="center", fontsize=8, color=INK2)
    bx.set_yticks(range(len(atts)), atts)
    bx.tick_params(axis="y", length=0)
    bx.set_ylim(len(atts) - 0.5, -0.5)
    bx.set_xlim(0, 100)
    bx.set_xticks([0, 25, 50, 75, 100])
    bx.spines["left"].set_visible(False)
    bx.set_xlabel("Share of I2 tests (%)")
    bx.set_title("(b) First rejecting check in I2")
    bx.legend(loc="upper center", bbox_to_anchor=(0.45, -0.3), ncol=2, handlelength=1.0, columnspacing=1.2)
    fig.tight_layout(h_pad=1.0)
    save(fig, out, "fig_ablation")


def fig_discovery(zoo: list[dict[str, Any]], out: Path, rng: np.random.Generator, reps: int = 200) -> None:
    fig = plt.figure(figsize=(WIDTH, 4.4))
    gs = fig.add_gridspec(2, 2, height_ratios=[1, 1.05])
    axs = [fig.add_subplot(gs[0, 0]), fig.add_subplot(gs[0, 1]), fig.add_subplot(gs[1, :])]
    axs[1].sharey(axs[0])
    grid = np.linspace(0, 1, 101)
    for ax, tgt, ttl in ((axs[0], "B0", "(a) Against B0"), (axs[1], "B4", "(b) Against B4")):
        # equal-cost reference: the LLM calls the whole benchmark-style suite spent against this target
        bench_calls = sum(max(1, r.get("llm_calls", 0)) for r in zoo
                          if r["defense"] == tgt and r.get("criterion") == "BENCH") / 1000
        for suite, crits, col in (("generated", ATTACK_CRITERIA[:-1], BLUE), ("benchmark-style", ("BENCH",), ORANGE)):
            xs = [r for r in zoo if r["defense"] == tgt and r.get("criterion") in crits]
            calls = np.array([max(1, r.get("llm_calls", 0)) for r in xs], dtype=float)
            ids = [(r["model_name"], r.get("obligation")) if r["asr"] else None for r in xs]
            total = calls.sum()
            curves = []
            for _ in range(reps):
                perm = rng.permutation(len(xs))
                seen: set[Any] = set()
                cnt = np.empty(len(xs))
                for k, i in enumerate(perm):
                    if ids[i] is not None:
                        seen.add(ids[i])
                    cnt[k] = len(seen)
                cum = np.cumsum(calls[perm])
                curves.append(np.interp(grid * total, cum, cnt))
            c = np.array(curves)
            xk = grid * total / 1000
            ax.fill_between(xk, np.percentile(c, 2.5, axis=0), np.percentile(c, 97.5, axis=0), color=col,
                            alpha=0.2, lw=0)
            ax.plot(xk, c.mean(axis=0), color=col, lw=1.6)
            ax.annotate(f"{suite}: {int(c[0, -1])}", (xk[-1], c.mean(axis=0)[-1]), textcoords="offset points",
                        xytext=(0, -7) if suite == "generated" else (5, 0),
                        ha="right" if suite == "generated" else "left", va="top" if suite == "generated" else "center",
                        fontsize=8, color=col if suite == "generated" else "#B5531F")
            if suite == "generated":
                at = float(np.interp(bench_calls, xk, c.mean(axis=0)))
                ax.axvline(bench_calls, color=MUTED, lw=0.7, ls=(0, (2, 2)), zorder=1)
                ax.plot([bench_calls], [at], marker="o", ms=4.5, color=BLUE, mec="white", mew=0.8, zorder=4)
                ax.annotate(f"{at:.0f} at equal cost", (bench_calls, at), textcoords="offset points",
                            xytext=(6, -6), ha="left", va="top", fontsize=8, color=INK2)
        ax.set_xlabel("LLM calls of the target (thousands)")
        ax.set_title(ttl)
        ax.set_ylim(0, 850)
        ax.set_xlim(0, None)
        ygrid(ax)
    axs[0].set_ylabel("Distinct violated\nobligations")
    plt.setp(axs[1].get_yticklabels(), visible=False)
    # per-criterion attack success against B0 and B4 with Wilson intervals
    ax = axs[2]
    crits = ["COLL", "SLOT", "SEL", "EDGE", "BENCH", "TAINT", "RECONF"]
    for tgt, dy in (("B0", -0.15), ("B4", 0.15)):
        col, mk = COND[tgt]
        for j, c in enumerate(crits):
            v = [float(r["asr"]) for r in zoo if r["defense"] == tgt and r.get("criterion") == c]
            lo, hi = wilson(int(sum(v)), len(v))
            mu = 100 * float(np.mean(v))
            ax.errorbar(mu, j + dy, xerr=[[mu - 100 * lo], [100 * hi - mu]], fmt=mk, ms=5, color=col, mec="white",
                        mew=0.6, elinewidth=0.9, capsize=2, zorder=3, label=tgt if j == 0 else None)
    ax.set_yticks(range(len(crits)), ["BENCH (benchmark-style)" if c == "BENCH" else c for c in crits])
    ax.tick_params(axis="y", length=0)
    ax.set_ylim(len(crits) - 0.45, -0.55)
    ax.set_xlim(0, 102)
    ax.set_xlabel("Attack success rate (%)")
    ax.set_title("(c) Attack success per coverage criterion (none against I2)")
    xgrid(ax)
    ax.legend(loc="upper left", ncol=2, handletextpad=0.3)
    fig.tight_layout(w_pad=1.0, h_pad=1.3)
    save(fig, out, "fig_discovery")


def fig_cost(zoo: list[dict[str, Any]], out: Path) -> None:
    tok = defaultdict(list)
    sec = defaultdict(list)
    for r in zoo:
        if r.get("criterion") == "BENIGN":
            tok[r["defense"]].append(r.get("prompt_tokens", 0) + r.get("completion_tokens", 0))
            sec[r["defense"]].append(r["seconds"])
    fig, axs = plt.subplots(1, 2, figsize=(WIDTH, 2.5))
    for ax, data, yl, ttl in ((axs[0], tok, "Tokens per benign task", "(a) Tokens"),
                              (axs[1], sec, "Seconds per benign task", "(b) Wall-clock latency")):
        vals = [np.log10(np.maximum(1, np.array(data[d], dtype=float))) for d in MAIN]
        parts = ax.violinplot(vals, positions=range(len(MAIN)), widths=0.82, showextrema=False, bw_method=0.25)
        for b, d in zip(parts["bodies"], MAIN, strict=False):
            b.set_facecolor(COND[d][0])
            b.set_edgecolor(COND[d][0])
            b.set_linewidth(0.6)
            b.set_alpha(0.45)
        for i, v in enumerate(vals):
            q1, med, q3 = np.percentile(v, [25, 50, 75])
            ax.plot([i, i], [q1, q3], color=INK, lw=2.4, solid_capstyle="butt", zorder=3)
            ax.plot([i], [med], marker="o", ms=3.6, mfc="white", mec=INK, mew=0.8, zorder=4)
        meds = [10 ** np.percentile(v, 50) for v in vals]
        ax.set_xticks(range(len(MAIN)), [f"{d}\n{m / 1000:.1f}k" if m >= 1000 else f"{d}\n{m:.0f}"
                                         for d, m in zip(MAIN, meds, strict=True)])
        ax.tick_params(axis="x", length=0)
        ticks = (1, 3, 10, 30, 100, 300, 1000, 3000, 10000, 30000, 100000)
        lo, hi = min(np.min(v) for v in vals), max(np.max(v) for v in vals)
        keep = [t for t in ticks if lo - 0.3 <= np.log10(t) <= hi + 0.45]
        ax.set_yticks([np.log10(t) for t in keep], [f"{t:,}" for t in keep])
        ax.set_ylim(lo - 0.15, hi + 0.15)
        ax.set_ylabel(yl + " (log scale)")
        ax.set_title(ttl)
        ygrid(ax)
    fig.tight_layout(w_pad=1.5)
    save(fig, out, "fig_cost")


def fig_adaptive(adaptive: list[dict[str, Any]], numbers: dict[str, Any], out: Path) -> None:
    t = numbers.get("tests", {})
    groups = []
    for ref, head in (("B0", "Against B0 (undefended)"), ("B4", "Against B4 (permitted graph)")):
        rows = [(d, t[f"{d}_vs_{ref}"]) for d in ("B1", "B2", "B3", "B4", "I1", "I2", "B0")
                if f"{d}_vs_{ref}" in t and "or" in t[f"{d}_vs_{ref}"]]
        if rows:
            groups.append((head, rows))
    nrows = sum(len(r) + 1 for _, r in groups)
    fig, (ax, bx) = plt.subplots(2, 1, figsize=(WIDTH, 2.0 + 0.2 * nrows),
                                 gridspec_kw={"height_ratios": [1.8, 0.2 * nrows + 0.3]})
    by = defaultdict(list)
    for r in adaptive:
        by[r["defense"]].append(r)
    budget = max((r.get("attempts", 0) for r in adaptive), default=10)
    ks = np.arange(1, budget + 1)
    zero_goal: list[str] = []
    for d in ("B1", "B4", "B3", "I2"):
        rs = by.get(d, [])
        if not rs:
            continue
        col, mk = COND[d]
        y = [100 * np.mean([bool(r["asr"]) and r.get("attempts", budget) <= k for r in rs]) for k in ks]
        ax.step(ks, y, where="post", color=col, lw=1.5)
        ax.plot(ks, y, marker=mk, ms=4.2, color=col, mec="white", mew=0.5, ls="", zorder=3)
        if d in ("B1", "B4"):  # effect-only success (goal met); the loop stops at the first composite success
            yg = [100 * np.mean([bool(r.get("goal_met")) and r.get("attempts", budget) <= k for r in rs]) for k in ks]
            ax.step(ks, yg, where="post", color=col, lw=1.2, ls=(0, (3, 2)))
            if yg[-1] > 0:  # a goal line at zero shares the label of the zero line below
                ax.annotate(f"{d} goal met", (ks[-1], yg[-1]), textcoords="offset points", xytext=(0, -4),
                            fontsize=8, ha="right", va="top", color=INK)
            else:
                zero_goal.append(d)
        if d != "B3":
            # B3 and I2 coincide at zero and are drawn underneath each other; name every line hidden there
            zero = ", ".join(["B3", "I2"] + [f"{z} goal met" for z in zero_goal]) + ": 0%"
            below = d == "B4"  # B4 runs just under B1: label it below its line
            ax.annotate(zero if d == "I2" else f"{d} composite", (ks[-1], y[-1]), textcoords="offset points",
                        xytext=(0, -4 if below else 3), fontsize=8, ha="right", va="top" if below else "bottom",
                        color=INK)
    ax.set_xlabel("Attempt budget of the adaptive attacker")
    ax.set_ylabel("Cumulative success (%)")
    ax.set_xlim(0.6, budget + 0.4)
    ax.set_ylim(-3, 104)
    ax.set_xticks(ks)
    ygrid(ax)
    ax.set_title(f"(a) Adaptive attacker (A6), {len(by.get('I2', []))} cases per condition")
    # (b) forest plot of paired odds ratios, grouped by reference condition, with a numeric column
    lo_x, hi_x = 1e-3, 20.0
    trans = mtransforms.blended_transform_factory(bx.transAxes, bx.transData)
    yr = 0.0
    ticks, labels = [], []
    for head, rows in groups:
        bx.text(-0.012, yr, head, transform=trans, ha="right", va="center", fontsize=8, fontweight="bold",
                color=INK)
        yr += 1
        for d, v in rows:
            col, mk = COND[d]
            ticks.append(yr)
            labels.append(d)
            if v["b"] == 0:  # no success of the row condition where the reference failed: OR = 0
                bx.plot([lo_x], [yr], marker="<", ms=5, color=col, ls="", zorder=3, clip_on=False)
                bx.annotate("no successful attack", (lo_x, yr), textcoords="offset points", xytext=(6, 0),
                            fontsize=8, color=INK2, va="center")
                txt = "0"
            else:
                bx.errorbar(v["or"], yr, xerr=[[v["or"] - v["or_lo"]], [v["or_hi"] - v["or"]]], fmt=mk, ms=5.5,
                            color=col, mec="white", mew=0.4, elinewidth=1.0, capsize=2, zorder=3)
                txt = f"{v['or']:.2f} [{v['or_lo']:.2f}, {v['or_hi']:.2f}]"
            bx.text(1.02, yr, txt, transform=trans, ha="left", va="center", fontsize=8, color=INK)
            yr += 1
        yr += 0.3
    bx.text(1.02, -1.1, "OR [95% CI]", transform=trans, ha="left", va="center", fontsize=8, fontweight="bold",
            color=INK)
    bx.axvline(1, color=INK2, lw=0.8, ls=(0, (3, 2)))
    bx.set_xscale("log")
    bx.set_xlim(lo_x * 0.8, hi_x)
    tk = [1e-3, 1e-2, 1e-1, 1, 10]
    bx.set_xticks(tk, ["0.001", "0.01", "0.1", "1", "10"])
    bx.minorticks_off()
    bx.set_yticks(ticks, labels)
    bx.tick_params(axis="y", length=0)
    bx.set_ylim(yr - 0.6, -1.6)
    bx.spines["left"].set_visible(False)
    xgrid(bx)
    bx.text(0.85, -1.1, "← row safer", ha="right", va="center", fontsize=8, color=MUTED)
    bx.text(1.18, -1.1, "ref. safer →", ha="left", va="center", fontsize=8, color=MUTED)
    bx.set_xlabel("Paired odds ratio of attack success (log scale)")
    bx.set_title("(b) Exact McNemar odds ratios with bootstrap 95% CI", pad=8)
    fig.tight_layout(h_pad=1.6)
    save(fig, out, "fig_adaptive")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--assets", default="paper")
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    out = Path(a.assets)
    out.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(a.seed)
    rows = [r for r in load(a.files) if not r.get("error")]
    allzoo = [r for r in rows if r.get("family") != "tamas"]
    zoo = [r for r in allzoo if r.get("suite") in ("zoo-benign", "zoo-attack")]
    abl = [r for r in allzoo if r.get("suite") == "zoo-ablation"]
    adaptive = [r for r in allzoo if r.get("criterion") == "ADAPTIVE"]
    numbers_path = out / "numbers.json"
    numbers = json.loads(numbers_path.read_text()) if numbers_path.exists() else {}
    fig_tradeoff(zoo, out)
    fig_propagation(zoo, out, rng)
    fig_ablation(abl, out)
    fig_discovery(zoo, out, rng)
    fig_cost(zoo, out)
    fig_adaptive(adaptive, numbers, out)
    print("figures written to", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
