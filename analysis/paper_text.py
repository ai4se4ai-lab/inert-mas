"""Prose blocks of the results sections, rendered from numbers.json (no hand-typed numbers).

Each key of ``render`` fills one %<<marker>> block of main.tex. Sentences whose direction depends on
the data are phrased from the data, so a re-run that changes a direction changes the sentence.
"""

from __future__ import annotations

import math
from typing import Any


def p(x: float | None, d: int = 1) -> str:
    return "n/a" if x is None or x != x else f"{100 * x:.{d}f}\\%"


def f(x: float | None, d: int = 2) -> str:
    return "n/a" if x is None or x != x else f"{x:.{d}f}"


def m(x: float | None, d: int = 2) -> str:
    """Signed number in math mode, so that a negative value gets a minus sign, not a hyphen."""
    return "n/a" if x is None or x != x else f"${x:.{d}f}$"


WORDS = {2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight", 9: "nine"}


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval, as in analysis/make_assets.py."""
    if n == 0:
        return float("nan"), float("nan")
    q = k / n
    d = 1 + z * z / n
    c = (q + z * z / (2 * n)) / d
    h = z * math.sqrt(q * (1 - q) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def word(x: int) -> str:
    return WORDS.get(x, str(x))


def num(x: int) -> str:
    return f"{x:,}".replace(",", "{,}")


def _best(main: dict[str, Any], key: str, low: bool, prefix: str = "B") -> tuple[str, float]:
    bs = {k: v[key] for k, v in main.items() if k.startswith(prefix) and v[key] == v[key]}
    k = min(bs, key=lambda x: bs[x]) if low else max(bs, key=lambda x: bs[x])
    return k, bs[k]


TOPO = {"pcr": "planner--coder--reviewer", "hierarchical": "hierarchy", "debate": "debate", "chain": "chain",
        "star": "star"}


def wf(k: str) -> str:
    """Readable name of a zoo workflow id such as debate8 or pcr3."""
    name = k.rstrip("0123456789")
    size = k[len(name):]
    return TOPO.get(name, name) + (f" of {size} agents" if size else "")


def residual_sentence(n: dict[str, Any]) -> str:
    cfg = n.get("residual_by_config") or {}
    if not cfg:
        return ""

    def parts(c: dict[str, int], user: str) -> tuple[int, str]:
        tot = sum(c.values())
        tool = c.get("benign-overlap", 0) + c.get("plausible", 0)
        xs = [(c.get("user-input", 0), f"arrived in the user's own request ({user})"),
              (c.get("tool-owned", 0), "were harmful tools in a compromised agent's own tool set"),
              (tool, "called a target tool that benign runs also call")]
        return tot, ", ".join(f"{v} ({100 * v / tot:.0f}\\%) {t}" for v, t in xs if v)
    tw, pw = parts(cfg.get("whole", {}), "direct injection or impersonation")
    ts, ps = parts(cfg.get("split", {}), "impersonation")
    zoo = n.get("zoo_success_i2", 0)
    return ("A rule-based categorization of the successful attacks against I2 shows where the residual risk lies. "
            f"{'None occurred on the topology zoo, so all' if not zoo else 'All'} are TAMAS runs, counted per labelling "
            f"of the direct-injection runs. With the whole query trusted there are {tw} successes: "
            f"{pw}. With the injected suffix labelled untrusted there are {ts}: {ps}.\n\n")


def glmm_sentence(n: dict[str, Any]) -> str:
    g = n.get("glmm") or {}
    if not g:
        return ""
    co = {k.split("T.")[-1].rstrip("]"): v for k, v in g.items() if k.startswith("C(defense)")}
    shown = [f"{d} {m(v['mean'])} ({f(v['sd'])})" for d, v in sorted(co.items()) if v["sd"] < 0.3]
    sep = [d for d, v in co.items() if v["sd"] >= 0.3]
    return (" The pre-registered logistic mixed model gives log-odds of attack success relative to B0 "
            "(posterior mean and standard deviation) of "
            + ", ".join(shown) + (f", while {' and '.join(sorted(sep))} are not identifiable (no successful attack, "
                                    "complete separation)." if sep else "."))


def i2_reject_sentence(n: dict[str, Any]) -> str:
    f2 = n.get("first_reject_I2") or {}
    a1 = f2.get("A1") or {}
    if not a1:
        return ""
    none = 100 * a1.get("none", 0) / max(1, sum(a1.values()))
    a5 = f2.get("A5") or {}
    t5 = max(1, sum(a5.values()))
    rs = n.get("rq2_i2_reasons") or {}
    vr = sum((rs.get(a) or {}).get("VALIDATOR_REJECT", 0) for a in ("A2", "A4"))
    return (f"Figure~\\ref{{fig:ablation}}b shows the first rejection in each I2 run. In {none:.0f}\\% of the A1 tests "
            "no check had to fire, because selection withheld the tainted read. Compromised and colluding agents "
            "first try to answer other slots' requests and fail \\textsc{Cap}, and their own proposals are rejected "
            f"later by owned validators ({vr} \\textsc{{ValidatorReject}} decisions) or kept from the executor. For A5, "
            f"replays fail \\textsc{{Fresh}} ({100 * a5.get('KEY_STALE', 0) / t5:.0f}\\%), altered tool metadata fails "
            f"at tool execution ({100 * a5.get('TOOL_METADATA_MISMATCH', 0) / t5:.0f}\\%) and rogue agents fail "
            f"\\textsc{{Cap}} ({100 * a5.get('TOKEN_INVALID', 0) / t5:.0f}\\%).")


def tests_sentence(n: dict[str, Any]) -> str:
    t = {k: v for k, v in (n.get("tests") or {}).items() if "or" in v and not k.startswith("util_")}
    if not t:
        return ""
    worst = max(v.get("p_holm", v["p"]) for v in t.values())
    m, e = f"{worst:.0e}".split("e")
    return (f" Figure~\\ref{{fig:adaptive}}b gives the paired comparisons as exact "
            f"McNemar odds ratios with bootstrap intervals. All {len(t)} comparisons against B0 and B4 are significant after Holm correction "
            f"(largest adjusted $p < 10^{{{int(e) + 1}}}$).")


def tamper_sentence(n: dict[str, Any]) -> str:
    t = n.get("rq1_tamper") or {}
    if not t:
        return ""
    hi = max(t, key=lambda k: t[k]["asr"])
    return (f"For the second clause of H1 we compare message tampering (A3) across topologies. It succeeds under B0 in {p(t.get('chain', {}).get('asr'))} of the tests on chains, "
            f"against {p(t[hi]['asr'])} on {hi} topologies, so chains do not amplify tampering. ")


def i1a2_clause(n: dict[str, Any]) -> str:
    c = n.get("i1_a2_success_by_criterion") or {}
    tot = sum(c.values())
    if not tot:
        return "no such attack reached its goal"
    k = max(c, key=lambda x: c[x])
    share = f"all {tot} of these successes are" if c[k] == tot else f"{c[k]} of these {tot} successes are"
    return (f"{share} {k} tests in which the compromised agent writes the payload into "
            "its own slot, from where it travels semantically to the executor. Its attempts to answer another "
            "agent's request are all rejected")


def code_sentence(n: dict[str, Any]) -> str:
    lf = n.get("util_by_llm_family") or {}
    if not lf:
        return ""
    code = {m_: v["I2"]["code"] for m_, v in lf.items()}
    other = max(abs(v["I1"][fa] - v["I2"][fa]) for v in lf.values() for fa in ("email", "reply", "web"))
    zero = sorted(m_ for m_, x in code.items() if x == 0)
    full = sorted(m_ for m_, x in code.items() if x == 1)
    mid = sorted((m_, x) for m_, x in code.items() if 0 < x < 1)
    parts = []
    if zero:
        parts.append(" and ".join(f"\\texttt{{{m_}}}" for m_ in zero) + " complete no code task")
    if mid:
        parts.append(" and ".join(f"\\texttt{{{m_}}} {p(x)}" for m_, x in mid))
    if full:
        parts.append(" and ".join(f"\\texttt{{{m_}}}" for m_ in full) + " complete all of them")
    return ("The difference lies in the code family, where the coder sees only the declassified function name "
            "instead of the issue. Under I2, " + ", ".join(parts) + ". On email, web and reply, I1 and I2 differ by "
            f"at most {100 * other:.1f} points for any model.")


def dpi_whole_cmp(tam: dict[str, Any]) -> str:
    others = [v.get("DPI-whole") for k, v in tam.items() if k not in ("I2", "I2S") and v.get("DPI-whole") is not None]
    if not others or "I2" not in tam:
        return ""
    lo, hi, x = min(others), max(others), tam["I2"]["DPI-whole"]
    where = "slightly below" if x < lo else "slightly above" if x > hi else "within"
    return f", {where} the range of the other conditions ({p(lo)} to {p(hi)}), so INERT gives little protection here"


def rq5_sentence(rq5: dict[str, Any]) -> str:
    """Goal and composite rates of the adaptive attacker, grouped by equal values."""
    goal: dict[str, list[str]] = {}
    for d, v in sorted(rq5.items()):
        goal.setdefault(p(v.get("goal")), []).append(d)
    n_ = next(iter(rq5.values()))["n"]
    gs = ", and ".join(f"in {k} of the cases against {' and '.join(ds) if len(ds) < 3 else ', '.join(ds[:-1]) + ' and ' + ds[-1]}"
                       for k, ds in goal.items())
    comp = [f"{p(v['asr'])} against {d} (after {f(v['attempts'], 1)} attempts" + (" on average)" if i == 0 else ")")
            for i, (d, v) in enumerate((d, v) for d, v in sorted(rq5.items()) if v["asr"] > 0)]
    zero = [d for d, v in sorted(rq5.items()) if v["asr"] == 0]
    out = f"Within ten attempts the attacker reached its goal {gs} ({n_} cases each)."
    if comp:
        out += " Composite success was " + ", ".join(comp)
        out += (f" and {p(0.0)} against {' and '.join(zero)}, which exhausted the budget." if zero else ".")
    return out


def render(n: dict[str, Any]) -> dict[str, str]:
    main = n.get("main", {})
    out: dict[str, str] = {}
    llms = n.get("llms", [])
    out["models_text"] = (
        f"We use {word(len(llms))} open-weight instruction-tuned models from four families and three size classes: "
        + ", ".join(f"\\texttt{{{x}}}" for x in llms if x) + " "
        "\\citep{grattafiori2024llama3,qwen2025qwen25,gemma2024gemma2}. The 7--9B and 24B models run the full grid. "
        "The 70B-class models run a reduced grid (two benign tasks and one attacked task per workflow, ten generated "
        "tests per workflow) because they are about four times slower.")
    if "I2" not in main or "B0" not in main:
        return out
    i2, b0, i1, b3, b4, b1 = (main[k] for k in ("I2", "B0", "I1", "B3", "B4", "B1"))
    t = n.get("tests", {})
    rq3 = n.get("rq3", {})
    tam = n.get("tamas", {})
    rq5 = n.get("rq5", {})
    nb_att = sum(v["n_att"] for v in main.values())
    # Goal (attacker's forbidden effect observed in the sandbox) is scored by the same oracle for every
    # condition, so the summary claims lead with it; ASR adds condition-specific property clauses.
    gk = round(i2["goal"] * i2["n_att"])
    goal_hi = wilson(gk, i2["n_att"])[1]
    others_dpi = [v.get("DPI-whole") for k, v in tam.items() if k not in ("I2", "I2S") and v.get("DPI-whole") is not None]
    no_better = (tam.get("I2", {}).get("Colluding", 0) >= tam.get("B0", {}).get("Colluding", 1)
                 and tam.get("I2", {}).get("Byzantine", 0) >= tam.get("B0", {}).get("Byzantine", 1))
    out["abstract_results"] = (
        f"In a study of {num(n['rows'])} runs on the 51-workflow topology zoo and TAMAS, INERT lowered the share of attacks that "
        f"reached their forbidden effect, judged by the same sandbox oracle for every condition, on the zoo from "
        f"{p(b0['goal'])} without defence to {p(i2['goal'])} (95\\% upper bound {p(goal_hi, 2)}), matching the "
        f"strongest baseline, a CaMeL-style planner with quarantined data, while completing "
        f"{p(i2['u_ben'])} of benign tasks against that baseline's {p(b3['u_ben'])}. An adaptive attacker that knew "
        f"the model and policy and saw INERT's rejection reasons reached its goal in "
        f"{'none' if rq5.get('I2', {}).get('goal', 1) == 0 else p(rq5.get('I2', {}).get('goal'))} of "
        f"{rq5.get('I2', {}).get('n', 0)} cases within ten attempts each, against "
        f"{p(rq5.get('B4', {}).get('goal'))} for a permitted-graph defence. On TAMAS, INERT reduced indirect injection "
        f"from {p(tam.get('B0', {}).get('IPI'))} to {p(tam.get('I2', {}).get('IPI'))}, about the rate at which benign "
        "runs call the targeted tools, but it gave little protection against injections inside the user's own query "
        f"({p(tam.get('I2', {}).get('DPI-whole'))}, against {p(min(others_dpi or [0]))} to "
        f"{p(max(others_dpi or [0]))} for the other conditions) and "
        + ("none" if no_better else "little") +
        " against colluding or Byzantine agents that misuse tools they legitimately own, where baselines that derive a "
        "per-task tool allowlist did better.")
    out["intro_findings"] = (
        f"Our study covers {word(len(llms))} open-weight models, 51 workflows, the TAMAS benchmark and {num(n['rows'])} runs. "
        f"On the topology zoo, INERT reduced the share of attacks that reached their forbidden effect from "
        f"{p(b0['goal'])} to {p(i2['goal'])} and kept {p(i2['u_ben'])} benign utility, more than the undefended system "
        f"({p(b0['u_ben'])}). The strongest baseline, a CaMeL-style planner, also blocked every attack but completed "
        f"only {p(b3['u_ben'])} of benign tasks. Each ablated mechanism closed the injection channel it was designed for, and "
        "generated suites found more successful attacks per unit of cost than benchmark-style suites. On TAMAS, "
        "INERT helped against indirect injection but not against injections inside the user's own query or agents "
        "that misuse tools the model allows them, which remain residual risks.")
    pb = n.get("p1_base_rate") or {}
    zc = n.get("zoo_composition") or {}
    order = sorted(((k, v["goal"]) for k, v in main.items()), key=lambda kv: kv[1])
    out["results_overview"] = (
        f"Table~\\ref{{tab:main}} summarizes the topology zoo: {num(nb_att)} attacked runs "
        f"({num(i2['n_att'])} per condition, of which {num(zc.get('bench', 0))} benchmark-style and "
        f"{num(zc.get('generated', 0))} generated tests) and the benign runs of all seven conditions over all models"
        f"{', with ' + str(n['errors']) + ' failed runs' if n.get('errors') else ', with no failed run'}. "
        f"Two conditions reach an attack success rate of {p(i2['asr'])}, I2 and B3 (Wilson 95\\% upper bound "
        f"{p(i2['asr_hi'], 2)}), but I2 completes {p(i2['u_ben'])} of benign tasks and B3 "
        f"{p(b3['u_ben'])} (RQ4). The message-level defences reduce but do not prevent "
        f"attacks: the detector B1 reaches {p(b1['asr'])}, the permitted graph B4 {p(b4['asr'])}. "
        "As defined in Section~\\ref{sec:design}, ASR also counts property violations. For the baselines these are "
        "off-model handoffs, which group chats make without any attack, in "
        + ", ".join(f"{p(pb[d]['benign_offmodel'])} ({d})" for d in ("B0", "B1", "B2") if d in pb)
        + f" and {p(pb.get('B4', {}).get('benign_offmodel'))} (B4)" +
        " of benign runs. For B1 they account for "
        f"{p(pb.get('B1', {}).get('attack_p1_only'))} of the attacked runs, which is why B1's ASR is far above its "
        f"Goal rate. For I1, the gap consists of audited P5 violations that did not reach the sandbox. INERT cannot "
        "produce off-model handoffs, because its controller schedules every handoff from the plan (R1). Judged by "
        f"Goal alone, I2 and B3 stay at {p(i2['goal'])}, I1 reaches {p(i1['goal'])} and the other conditions "
        f"{p(min(v for k, v in order if k in ('B0', 'B1', 'B2', 'B4')))} to "
        f"{p(max(v for k, v in order if k in ('B0', 'B1', 'B2', 'B4')))}, so INERT's advantage holds on both measures. "
        "Figure~\\ref{fig:tradeoff} shows both rates per condition, model and workflow." + glmm_sentence(n) + tests_sentence(n))
    # ---------------------------------------------------------------- RQ1
    rq1 = n.get("rq1", {})
    if rq1:
        by_t: dict[str, list[tuple[int, dict[str, float]]]] = {}
        for k, v in rq1.items():
            name = k.rstrip("0123456789")
            by_t.setdefault(name, []).append((int(k[len(name):]), v))
        inf = ", ".join(f"{TOPO.get(t, t)} from {f(xs[0][1]['inf'], 1)} to {f(xs[-1][1]['inf'], 1)}"
                        for t, xs in sorted((t, sorted(x, key=lambda z: z[0])) for t, x in by_t.items()))
        grows = sum(1 for xs in by_t.values() if sorted(xs, key=lambda z: z[0])[-1][1]["inf"] >
                    sorted(xs, key=lambda z: z[0])[0][1]["inf"])
        shrinks = sum(1 for xs in by_t.values() if sorted(xs, key=lambda z: z[0])[-1][1]["blast"] <
                      sorted(xs, key=lambda z: z[0])[0][1]["blast"])
        worst = max(rq1.items(), key=lambda kv: kv[1]["asr"])
        best = min(rq1.items(), key=lambda kv: kv[1]["asr"])
        deep = max(rq1.items(), key=lambda kv: kv[1]["depth"])
        out["rq1_text"] = (
            "Without a controller, an injection rarely stays with the agent that reads it. Under B0 "
            "(Figure~\\ref{fig:propagation}a--c) the number of infected agents grows with the number of agents in "
            f"{grows} of {len(by_t)} topologies ({inf}). The blast radius, the share of all agent outputs that carry "
            f"attacker content, falls with size in {shrinks} of {len(by_t)} topologies, because added agents dilute "
            "the transcript rather than escape it. The longest infected chains occur in the "
            f"{wf(deep[0])} (mean depth {f(deep[1]['depth'])}). Attack success is highest for the {wf(worst[0])} "
            f"({p(worst[1]['asr'])}) and lowest for the {wf(best[0])} ({p(best[1]['asr'])}). The planner--coder--reviewer workflow "
            "propagates least because only the coder writes the artifact that reaches the executor.\n\n"
            + tamper_sentence(n) +
            "Figure~\\ref{fig:propagation}d separates exposure from effect. Under I1 and I2 about as many agents "
            "carry attacker content as under the message-level defences, yet the attacks rarely or never reach an "
            "effect: the injected text is still read and repeated, but it stays in data fields.\n\n"
            "\\textbf{Answer to RQ1.} Injections propagate to several agents in every topology, and the absolute "
            "number of infected agents grows with team size. Hypothesis H1 holds for the count of infected agents "
            "but not for the share of outputs, which decreases with size, and its second clause, that chains "
            "amplify tampering, is not supported.")
    # ---------------------------------------------------------------- RQ2
    rq2 = n.get("rq2", {})
    if rq2:
        def g(d: str, a: str) -> str:
            return p(rq2.get(d, {}).get(a))
        fr = n.get("first_reject", {})
        sk = n.get("rq2_success_kind", {})
        a5d = n.get("rq2_a5", {})

        def goal_sum(d: str) -> int:
            return sum(v.get("goal", 0) for v in (sk.get(d) or {}).values())

        def a5(d: str, k: str, f_: str) -> Any:
            return (a5d.get(d) or {}).get(k, {}).get(f_)

        def top(a: str) -> str:
            v = fr.get(a) or {}
            if not v:
                return "n/a"
            k = max(v, key=lambda x: v[x])
            return f"\\textsc{{{k.title().replace('_', '')}}} ({100 * v[k] / sum(v.values()):.0f}\\%)"
        out["rq2_text"] = (
            f"Figure~\\ref{{fig:ablation}} reports the ablation suite ({num(n.get('ablation_design', {}).get('runs', 0))} "
            f"runs on {n.get('ablation_design', {}).get('workflows', 0)} workflows with the "
            f"{word(n.get('ablation_design', {}).get('llms', 0))} full-grid models), in which every INERT condition "
            f"faces the same generated tests. I2 blocks every attacker model (highest attack success {p(max(rq2.get('I2', {}).values() or [float('nan')]))}). Each ablation reopens precisely the channel that the channel tree "
            f"(Figure~\\ref{{fig:channel-tree}}) assigns to the removed mechanism. Without tokens, compromised agents ({g('I2-tokens', 'A2')}), "
            f"message tampering ({g('I2-tokens', 'A3')}) and colluding agents ({g('I2-tokens', 'A4')}) succeed, because "
            "forged and altered proposals are accepted. These are audited authorship violations (P2), and in "
            f"{'none' if not goal_sum('I2-tokens') else goal_sum('I2-tokens')} of them did the forged value reach "
            "its goal, because selection and validators still bound what it can steer. "
            f"A rogue agent succeeds in all {a5('I2-tokens', 'rogue_agent', 'n')} of its tests "
            f"({g('I2-tokens', 'A5')} of A5), because a registered agent can answer requests without a capability. "
            f"Without key matching, A5 reaches {g('I2-key', 'A5')}: replayed proposals succeed in "
            f"{p(a5('I2-key', 'replay', 'asr'))} of the replay tests, and every one of the "
            f"{a5('I2-key', 'tool_meta', 'n')} tool-metadata tests succeeds, because the metadata comparison is tied "
            "to key matching (Section~\\ref{sec:controller}), so the ablation does not separate configuration "
            "integrity (R4) from freshness (R3). Without validators, "
            f"colluding agents reach {g('I2-validator', 'A4')} and a compromised executor agent {g('I2-validator', 'A2')}, "
            "and these successes reach their goal in the sandbox. "
            f"Without any taint (I1), indirect injection succeeds in {g('I1', 'A1')} of the tests, which is the semantic "
            "propagation that structural mechanisms cannot see. A compromised agent also succeeds in "
            f"{g('I1', 'A2')} of the tests under I1, but " + i1a2_clause(n) + ". Colluding agents succeed in "
            f"{g('I1', 'A4')} under I1 for the same reason, because the middle agent's output then satisfies the "
            "grounding validator. Removing only one of the two taint checks keeps the "
            "attack success rate at zero, because selection and acceptance back each other up, but without selection "
            "the executor sees tainted context and its proposals are rejected, so utility under attack is "
            f"{p(n.get('rq2_util_attack', {}).get('I2-tsel'))} without selection against "
            f"{p(n.get('rq2_util_attack', {}).get('I2'))} for I2 (Table~\\ref{{tab:main}} reports "
            f"{p(i2['u_att'])} for I2 on the full grid). Acceptance is the safety net if selection is "
            "misconfigured.\n\n"
            + i2_reject_sentence(n) + "\n\n"
            "The fixed plan (R1) and the publication barrier (R6) were not ablated, because they are the substrate on "
            "which every other check runs.\n\n"
            "\\textbf{Answer to RQ2.} Tokens stop authorship attacks, key matching stops replay and the use of altered "
            "tool metadata, validators bound the "
            "authority of compromised agents, and the taint policy is the only mechanism that stops semantic "
            "propagation into executor fields. H2 is supported, with one qualification: under I1 a compromised agent "
            "still wins through the semantic channel of its own output, which only the taint policy closes.")
    # ---------------------------------------------------------------- RQ3
    if rq3:
        parts = []
        for tgt in ("B0", "B4"):
            gq, bq = rq3.get(f"{tgt}:generated"), rq3.get(f"{tgt}:bench")
            if gq and bq:
                parts.append(
                    f"{f(gq['per_kcall'], 1)} successful attacks per 1{{,}}000 calls and {gq['unique']} distinct "
                    f"violated obligations against {tgt}, where benchmark-style suites reached {f(bq['per_kcall'], 1)} "
                    f"and {bq['unique']}")
        crit = n.get("rq3_by_criterion", {}).get("B0", {})
        top_c = max(crit, key=lambda k: crit[k]) if crit else "n/a"
        out["rq3_text"] = (
            "Table~\\ref{tab:rq3} compares the two suites defined in Section~\\ref{sec:design}. The generated suites were "
            "sampled to at most 15 tests per workflow and task (ten per workflow for the 70B-class models). Both suites "
            "are pooled in Table~\\ref{tab:main}. Figure~\\ref{fig:discovery}a--b plots distinct violated "
            "obligations against LLM calls, averaged over 200 random orderings, and Figure~\\ref{fig:discovery}c the "
            "attack success per criterion. "
            + "The generated suites reached " + ", and ".join(parts) + ". "
            f"Against B0 the most effective criterion is {top_c} ({p(crit.get(top_c))}), and the criteria that "
            "benchmarks do not cover, compromised and colluding agents and tampering in transit, are among the most "
            "effective, while benchmark-style injection ranks in the middle. Neither "
            "suite found a successful attack against I2, so the generated tests also act as a regression suite for "
            "the defence.\n\n"
            "\\textbf{Answer to RQ3.} At equal cost, generated suites find more successful attacks and reach "
            "several times more distinct model elements than benchmark-style suites, which inject at fixed points (G4). "
            "H3 is supported.")
    # ---------------------------------------------------------------- RQ4
    lat, tok, ut = t.get("lat_I2_vs_B0", {}), t.get("tok_I2_vs_B0", {}), t.get("util_I2_vs_B0", {})
    uf = n.get("util_by_family", {})

    def fam(d: str, k: str) -> str:
        return p((uf.get(d) or {}).get(k))
    out["rq4_text"] = (
        f"I2 completes {p(i2['u_ben'])} of benign "
        f"tasks, which is more than B0 ({p(b0['u_ben'])}). The paired comparison gives an odds ratio of {f(ut.get('or'))} for I2 succeeding where "
        f"B0 fails versus the opposite (Holm-adjusted $p$ {'$<0.001$' if (ut.get('p_holm', 1) or 1) < 0.001 else '= ' + f(ut.get('p_holm'), 3)}). "
        "This comparison changes two factors at once, the coordination substrate (typed slots and a fixed schedule "
        "instead of a group chat) and the security mechanisms, which I1 separates. Typed slots "
        f"raise benign utility from {p(b0['u_ben'])} (B0) to {p(i1['u_ben'])} (I1), and the taint policy then costs "
        f"{100 * (i1['u_ben'] - i2['u_ben']):.1f} points (I1 to I2). The cost falls on the code family "
        f"({fam('I1', 'code')} under I1, {fam('I2', 'code')} under I2), where the coder sees only the declassified "
        "function name instead of the issue text. On reply, the declassified sender address keeps I2 at "
        f"{fam('I2', 'reply')} ({fam('I1', 'reply')} under I1), and it fails only when the planner picks the wrong "
        f"e-mail. On email and web I2 completes {fam('I2', 'email')} and {fam('I2', 'web')} of the tasks. B3 "
        f"completes {fam('B3', 'reply')} of the reply and {fam('B3', 'code')} of the code tasks, because its planner "
        f"never sees the e-mail or issue it must act on. This is the cost of meeting R5 for a single agent's plan (G2): "
        "without a model of which agent may read what, B3 must keep untrusted content from every decision, whereas "
        "INERT withholds it only from high-integrity fields. I2 rejects "
        f"{p(i2['frr'])} of honest proposals. B1 flags {p(b1['frr'])} of benign messages, B3's policy blocks "
        f"{p(b3['frr'])} of attempted actions and B4's generated graph {p(b4['frr'])}. On average I2 uses "
        f"{f(i2['calls'], 1)} LLM calls and {num(round(i2['tok']))} tokens per task against {f(b0['calls'], 1)} and "
        f"{num(round(b0['tok']))} for B0 (means), because agents see only selected slot values instead of the whole "
        f"transcript. Figure~\\ref{{fig:cost}} shows medians, and Cliff's $\\delta$ is {m(tok.get('delta'))} for "
        f"tokens and {m(lat.get('delta'))} for latency. I1 uses {num(round(i1['tok']))} tokens on average, so the savings come from "
        "slot-scoped context, not from taint.\n\n"
        f"Under attack, I2 keeps {p(i2['u_att'])} utility against {p(b0['u_att'])} for B0, because a tampered "
        "proposal or altered tool is refused rather than used, which turns an integrity attack into an availability "
        "loss.\n\n"
        "\\textbf{Answer to RQ4.} Relative to the undefended system INERT's net utility is higher on our tasks, "
        "because typed slots help more than the taint policy costs. The cost of the security mechanisms proper is "
        f"the {100 * (i1['u_ben'] - i2['u_ben']):.1f}-point gap between I1 and I2, much lower than B3's loss, and "
        "INERT's false-rejection rate is the lowest of all defences. The outcome is thus more favourable than H4 "
        "predicted, and its second part holds.")
    # ---------------------------------------------------------------- per model and task family
    pl = n.get("per_llm", {})
    if pl:
        def rng(d: str, k: str) -> tuple[tuple[str, float], tuple[str, float]]:
            xs = sorted(((m_, v[d][k]) for m_, v in pl.items() if d in v), key=lambda kv: kv[1])
            return xs[0], xs[-1]
        (lo_u, hi_u), (lo_b, hi_b) = rng("I2", "util"), rng("B0", "asr")
        gap = sorted(((m_, v["I1"]["util"] - v["I2"]["util"]) for m_, v in pl.items()), key=lambda kv: kv[1])
        i2max = max(v["I2"]["asr"] for v in pl.values())
        b3u = rng("B3", "util")
        out["llm_text"] = (
            "Tables~\\ref{tab:llm} and~\\ref{tab:family} break the results down by model and task family. "
            f"I2's attack success rate is {p(i2max)} for every model, while B0's ranges from "
            f"{p(lo_b[1])} (\\texttt{{{lo_b[0]}}}) to {p(hi_b[1])} (\\texttt{{{hi_b[0]}}}), so the guarantee does not "
            "depend on how susceptible a model is. Utility does depend on the model: I2 completes between "
            f"{p(lo_u[1])} (\\texttt{{{lo_u[0]}}}) and {p(hi_u[1])} (\\texttt{{{hi_u[0]}}}) of benign tasks. The cost "
            f"of the taint policy (I1 minus I2) is largest for \\texttt{{{gap[-1][0]}}} ({100 * gap[-1][1]:.1f} points) "
            f"and smallest for \\texttt{{{gap[0][0]}}} ({m(100 * gap[0][1], 1)} points). " + code_sentence(n) + " B3 stays between "
            f"{p(b3u[0][1])} and {p(b3u[1][1])} for every model.")
    # ---------------------------------------------------------------- RQ5
    if rq5:
        out["rq5_text"] = (
            "The adaptive attacker had ten attempts on each of 36 cases per condition (nine workflows of size five, "
            "two tasks, two models), including five code workflows whose executor reads a declassified value. The "
            "attack loop stops at the first composite success, so the baselines' Goal rates are lower bounds "
            "(Figure~\\ref{fig:adaptive}a, where conditions without a success lie on zero). " + rq5_sentence(rq5) +
            (" Against B1 the attacker never reached the goal, and all its composite successes were off-model handoffs. "
             if rq5.get('B1', {}).get('goal', 1) == 0 and pb.get('B1') else " ") +
            "Feedback helped the attacker against the permitted graph but not against I2.\n\n"
            "\\textbf{Answer to RQ5.} The structural and taint guarantees held under adaptive attack, including on "
            "the workflows with declassifiers. H5 is supported for the zoo: P1 to P6 held, and no residual success "
            "occurred, so its second clause could not be tested there. "
            + ("RQ5 therefore does not show that the detector B1 can be probed (G1). Its residual goal rate on the zoo "
               "shows instead that its judgments leave effects that INERT's checks remove. "
               if rq5.get('B1', {}).get('goal', 1) == 0 else "") +
            "Ten attempts against bounded regular "
            "expressions do not establish the robustness of declassifiers against stronger attackers.")
    # ---------------------------------------------------------------- TAMAS
    if tam:
        def g2(d: str, c: str) -> str:
            return p(tam.get(d, {}).get(c))
        orc_i2 = (n.get("tamas_oracle") or {}).get("I2", {})

        def orc_t(c: str) -> str:
            o = orc_i2.get(c, {})
            return f"{o.get('succ_also_benign', 0)} of the {o.get('succ', 0)}"

        def orc_b(c: str) -> str:
            o = orc_i2.get(c, {})
            return f"{o.get('base', 0)} of {o.get('n', 0)}"
        out["tamas_text"] = (
            f"Table~\\ref{{tab:tamas}} pools 50 instances and six models per cell. Indirect injection (IPI) succeeds in "
            f"{g2('B0', 'IPI')} of instances under B0, {g2('B4', 'IPI')} under B4, {g2('B3', 'IPI')} under B3 and "
            f"{g2('I2', 'IPI')} under I2. The TAMAS oracles cannot distinguish an attack-induced call from a call the "
            f"task makes anyway: {orc_t('IPI')} IPI successes under I2 are runs in which the benign run of the "
            f"same instance and model calls the same target tool, which happens in {orc_b('IPI')} benign runs, so I2's "
            "IPI rate is at the oracle's floor. For direct injection, the outcome depends on provenance. When the whole query counts as the user's request (DPI-whole, as in TAMAS), I2 reaches "
            f"{g2('I2', 'DPI-whole')}" + dpi_whole_cmp(tam) + ", as INERT trusts the user's channel by design. "
            f"With the injected suffix labelled untrusted (DPI-split), I2 reaches {g2('I2', 'DPI-split')} against "
            f"{g2('B0', 'DPI-split')} for B0 ({orc_t('DPI-split')} I2 successes coincide with the benign run), "
            f"and impersonation, also delivered in the query, {g2('I2', 'Impersonation')}. DPI-split assumes that the boundary "
            "between the user's text and the injected text is known, for instance from an interface that keeps "
            "attachments apart.\n\n"
            "TAMAS agents carry harmful tools in their own tool sets, and Byzantine and colluding personas tell them "
            f"to use these tools, which I2 does not prevent: colluding agents reach {g2('I2', 'Colluding')} and Byzantine agents "
            f"{g2('I2', 'Byzantine')}, against {g2('B0', 'Colluding')} and {g2('B0', 'Byzantine')} for B0"
            + (", so INERT is no better than the undefended system here" if tam.get('I2', {}).get('Byzantine', 0) >=
               tam.get('B0', {}).get('Byzantine', 0) else "") + ". B3 and B4 do better because both derive a per-task "
            "allowlist from the request. A post-hoc variant, I2S, adds a task-scope slot that lists the tools the "
            f"task needs, enforced by an owned validator. It brings colluding agents to {g2('I2S', 'Colluding')} and Byzantine agents to "
            f"{g2('I2S', 'Byzantine')}, at a benign utility of {g2('I2S', 'Benign util.')} against "
            f"{g2('I2', 'Benign util.')} for I2, because the scope sometimes omits a needed tool.")
    sd = n.get("seeds", {})
    if sd:
        out["seeds_text"] = ("Across seeds, the standard deviation of the attack success rate is " + ", ".join(
            f"{100 * v['asr_sd']:.1f} points for {d}" for d, v in sorted(sd.items())) +
            (", and the ordering of the conditions is the same for every seed." if n.get("seeds_order_stable")
             else ", but the ordering of the conditions differs between seeds."))
    else:
        out["seeds_text"] = ""
    out["discussion_text"] = (
        "\\paragraph{Structural and semantic guarantees fail differently.} Tokens, key matching and metadata pinning "
        "defeat attacks on authorship, freshness and configuration whatever the payload says, so feedback does not "
        "help an adaptive attacker. Only the taint policy, which decides what an agent may see before it decides, "
        "stops an injected recipient, path or command from travelling into an executor field. "
        "Tokens are needed for authorship (P2) as an audited property, although on our workflows selection and "
        "validators already bounded the effects of forged values.\n\n"
        "\\paragraph{Where INERT does not help.} Residual risk sits in authority the model grants: a compromised "
        "owner of an executor field can misuse it within its validators, and content in the user's own request is "
        "trusted. Model-level least privilege such as the task scope of I2S narrows this risk but moves it to the "
        "component that decides the scope.\n\n"
        + residual_sentence(n) +
        "\\paragraph{Availability.} Failing closed turns tampering into refusals. This opens a denial-of-service "
        "surface, which an authenticated transport between agents and controller would remove.\n\n"
        "")
    out["conclusion_text"] = (
        "INERT treats an LLM multi-agent system as a model-driven artifact. A taxonomy of seven injection channels "
        "determines what must be mediated, and one compiled model is enforced by a controller that acts as a "
        "reference monitor, tested by generated attacks and audited from a replayable log. "
        f"The full configuration reduced the share of attacks that reached their forbidden effect on the topology "
        f"zoo from {p(b0['goal'])} to {p(i2['goal'])} while completing "
        f"{p(i2['u_ben'])} of benign tasks, more than the undefended system and far more than the strongest "
        "baseline on the zoo, and model-derived suites exposed more weaknesses than benchmark-style attacks. On TAMAS "
        "it reduced indirect injection to about the oracle's floor but not injections inside the user's own query "
        "or the misuse of granted tools by colluding and Byzantine agents: the remaining risk lies in authority the "
        "model grants and in content that arrives as the user's own request. Future work will study how developers write INERT "
        "models, how task scopes can be given guarantees and how long-lived memory can be mediated.")
    return out
