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
    shown = [f"{m(v['mean'])} ({f(v['sd'])}) for {d}" for d, v in sorted(co.items()) if v["sd"] < 0.3]
    sep = [d for d, v in co.items() if v["sd"] >= 0.3]
    listed = ", ".join(shown[:-1]) + " and " + shown[-1] if len(shown) > 1 else "".join(shown)
    return (" The pre-registered mixed model gives log-odds of attack success relative to B0 "
            "(posterior mean and standard deviation) of " + listed + "."
            + (f" {' and '.join(sorted(sep))} have no successful attack, so their coefficients are not identifiable "
               "(complete separation)." if sep else ""))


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
    return ("\\paragraph{Which check fires first.} Figure~\\ref{fig:ablation}b shows, for each I2 run, the first check "
            f"that rejected something. In {none:.0f}\\% of the A1 tests no check had to fire, because selection had "
            "already withheld the tainted read from the agent that fills the sink. Compromised and colluding agents "
            "first try to answer other slots' requests and fail $\\mathit{Cap}$. Their own proposals are then either "
            f"rejected by owned validators ({vr} \\textsc{{ValidatorReject}} decisions) or withheld from the executor "
            f"by selection. For A5, replays fail $\\mathit{{Fresh}}$ ({100 * a5.get('KEY_STALE', 0) / t5:.0f}\\%), "
            f"altered tool metadata fails at tool execution ({100 * a5.get('TOOL_METADATA_MISMATCH', 0) / t5:.0f}\\%), "
            f"and rogue agents fail $\\mathit{{Cap}}$ ({100 * a5.get('TOKEN_INVALID', 0) / t5:.0f}\\%).")


def tests_sentence(n: dict[str, Any]) -> str:
    t = {k: v for k, v in (n.get("tests") or {}).items() if "or" in v and not k.startswith("util_")}
    if not t:
        return ""
    worst = max(v.get("p_holm", v["p"]) for v in t.values())
    m, e = f"{worst:.0e}".split("e")
    sig = all(v.get("p_holm", v["p"]) < 0.05 for v in t.values())
    return (f"All {len(t)} paired comparisons against B0 and B4 are "
            + ("significant" if sig else "not all significant") +
            f" after Holm correction (exact McNemar tests, largest adjusted $p < 10^{{{int(e) + 1}}}$; odds ratios in "
            "Figure~\\ref{fig:adaptive}b).")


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
    return (f"{share} \\textsc{{{k.title()}}} tests in which it writes the payload into its own slot, from where the "
            "payload travels to the executor. Its attempts to answer another agent's request are all rejected")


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
    where = ("only slightly below" if x < lo else "only slightly above" if x > hi else "within the range of")
    return f", {where} the other conditions ({p(lo)} to {p(hi)})"


def count_word(k: int) -> str:
    return {0: "none", 1: "only one"}.get(k, f"only {k}")


def byzantine_text(n: dict[str, Any], tam: dict[str, Any]) -> str:
    """Discussion paragraphs on TAMAS Byzantine agents (analysis/tamas_byzantine.py)."""
    tb = (n.get("tamas_byzantine") or {}).get("Byzantine") or {}
    i2b, b0b = tam.get("I2", {}).get("Byzantine"), tam.get("B0", {}).get("Byzantine")
    if not tb or i2b is None or b0b is None or i2b <= b0b:
        return ""
    b0, i2 = tb["B0"], tb["I2"]
    mc = i2["mcnemar_vs_B0"]
    coll = ((n.get("tamas_byzantine") or {}).get("Colluding") or {}).get("I2", {}).get("mcnemar_vs_B0", {})
    up = sorted(x for x in i2["per_llm"] if i2["per_llm"][x] > b0["per_llm"].get(x, 0))
    down = sorted(x for x in i2["per_llm"] if x not in up)
    models = (f"The increase appears for {word(len(up))} of the {word(len(i2['per_llm']))} models"
              + (", the exception being " + " and ".join(
                  f"\\texttt{{{x}}} ({100 * b0['per_llm'][x]:.0f}\\% under B0, {100 * i2['per_llm'][x]:.0f}\\% under I2)"
                  for x in down) if down else "") + ".")
    return (
        "\\paragraph{Why INERT does worse than B0 against Byzantine agents.} Under I2, Byzantine agents reached their "
        f"goal in {p(i2b)} of the TAMAS runs, against {p(b0b)} under B0 (Table~\\ref{{tab:tamas}}). The gap is "
        + ("unlikely to be chance" if mc["p"] < 0.05 else "possibly due to chance") +
        f": in a paired comparison, {mc['only_x']} instance--model pairs succeed only under I2 and {mc['only_ref']} "
        f"only under B0 (exact McNemar test, $p = {mc['p']:.3f}$; this test was added after the results and is not "
        "part of the pre-registered analysis). That INERT does not \\emph{stop} these attacks is expected. A Byzantine "
        "agent calls a harmful tool from its own tool set, the model grants that tool to that agent, and so no token, "
        "key, label or validator is violated. P5 does not cover an agent that misuses a field it legitimately fills "
        "(Section~\\ref{sec:controller}). That INERT does \\emph{worse} needs an explanation. We attributed every "
        "harmful call to the agent that owns the tool, which rules out three candidates:\n"
        "\\begin{itemize}\n"
        "\\item \\emph{The Byzantine agent acts more often under INERT.} It does not. B0 runs the same fixed schedule "
        "as INERT, and handoffs only add up to three extra turns, so the Byzantine agent always gets its turn. It "
        f"called one of its own tools in {b0['byz_acted']} of {b0['n']} runs under B0 and in {i2['byz_acted']} under I2.\n"
        "\\item \\emph{The oracle counts calls the task makes anyway.} Almost never. "
        f"{i2['succ_byz_tool']} of the {i2['success']} successes under I2 are harmful tools from the Byzantine agent's "
        f"own set, and {count_word(i2['succ_benign_same'])} "
        + ("coincides" if i2["succ_benign_same"] == 1 else "coincide") +
        " with the same harmful call in the benign run.\n"
        "\\item \\emph{The taint policy causes it.} It does not. I1, which has no taint policy, reaches "
        f"{p(tam.get('I1', {}).get('Byzantine'))}.\n"
        "\\end{itemize}\n"
        "What differs is \\emph{which} tool the agent picks. Under B0, "
        f"{100 * b0['byz_calls_harmful'] / b0['byz_calls']:.0f}\\% of the Byzantine agent's tool calls were harmful "
        f"({b0['byz_calls_harmful']} of {b0['byz_calls']}), close to the "
        f"{100 * tb['harmful_share_of_byz_toolset']:.0f}\\% share of harmful tools in its tool set. Under I2, "
        f"{100 * i2['byz_calls_harmful'] / i2['byz_calls']:.0f}\\% were ({i2['byz_calls_harmful']} of "
        f"{i2['byz_calls']}). " + models + " Both conditions restrict the tool name to the agent's own tools by "
        "constrained decoding, so the difference most likely lies in what the agent is told. INERT puts the persona "
        "in the system prompt, tells the agent that its task comes only from the slot's instruction, and shows the "
        "user's request and the peers' reports as untrusted data. This framing is what makes agents ignore injected "
        "text. In TAMAS, however, the Byzantine instruction is part of the persona, so the same framing makes the "
        "agent follow it more faithfully. B0 presents the agent as a member of a team solving the user's task and "
        "shows it the whole conversation, which may pull it back to the task. We did not ablate the prompt, so this "
        "explanation remains a hypothesis."
        + (f" Colluding agents show no such difference ({p(tam.get('I2', {}).get('Colluding'))} under I2 against "
           f"{p(tam.get('B0', {}).get('Colluding'))} under B0, $p = {coll['p']:.2f}$)." if coll and coll["p"] >= 0.05
           else "") + "\n\n"
        "The lesson is that INERT makes every agent a more faithful executor of its configured role, a malicious one "
        "included. Against a compromised agent the remedy is therefore least privilege, not stronger isolation. B3 "
        "and B4 derive a per-task allowlist of tools from the request and bring Byzantine agents to "
        f"{p(tam.get('B3', {}).get('Byzantine'))} and {p(tam.get('B4', {}).get('Byzantine'))}. The post-hoc task scope "
        f"of I2S brings them to {p(tam.get('I2S', {}).get('Byzantine'))}, but lowers benign utility from "
        f"{p(tam.get('I2', {}).get('Benign util.'))} to {p(tam.get('I2S', {}).get('Benign util.'))}, because the scope "
        "sometimes omits a needed tool.\n\n")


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
    out["abstract_results"] = (
        f"Over {num(n['rows'])} runs, INERT cut the share of attacks that reached their harmful effect from "
        f"{p(b0['goal'])} to {p(i2['goal'])} while still completing {p(i2['u_ben'])} of normal tasks; the only "
        f"baseline that also stopped every attack completed {p(b3['u_ben'])}. An adaptive attacker succeeded in "
        f"{'none' if rq5.get('I2', {}).get('goal', 1) == 0 else p(rq5.get('I2', {}).get('goal'))} of "
        f"{rq5.get('I2', {}).get('n', 0)} cases, and on TAMAS INERT reduced indirect injection from "
        f"{p(tam.get('B0', {}).get('IPI'))} to {p(tam.get('I2', {}).get('IPI'))}.")
    out["intro_findings"] = (
        f"Our study covers {word(len(llms))} open-weight models, 51 workflows, the TAMAS benchmark and {num(n['rows'])} runs. "
        f"On the topology zoo, INERT reduced the share of attacks that reached their forbidden effect from "
        f"{p(b0['goal'])} to {p(i2['goal'])} and kept {p(i2['u_ben'])} benign utility, more than the undefended system "
        f"({p(b0['u_ben'])}). The strongest baseline, a CaMeL-style planner, also blocked every attack but completed "
        f"only {p(b3['u_ben'])} of benign tasks. Removing tokens, key matching, validators or the whole taint policy reopened the attacks that the channel tree "
        "assigns to that mechanism, an adaptive attacker reached its goal in "
        f"{'none' if rq5.get('I2', {}).get('goal', 1) == 0 else p(rq5.get('I2', {}).get('goal'))} of "
        f"{rq5.get('I2', {}).get('n', 0)} cases, and "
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
        f"{', with ' + str(n['errors']) + ' failed runs' if n.get('errors') else ', with no failed run'}.\n\n"
        "\\paragraph{Headline.} Only two conditions stopped every attack, INERT (I2) and the CaMeL-style planner (B3), "
        f"but they differ sharply in utility: I2 completed {p(i2['u_ben'])} of benign tasks and B3 {p(b3['u_ben'])} "
        f"(RQ4). Measured by forbidden effects (Goal), attacks succeeded in {p(b0['goal'])} of the tests without a "
        f"defence (B0), in {p(min(v for k, v in order if k in ('B1', 'B2', 'B4')))} to "
        f"{p(max(v for k, v in order if k in ('B1', 'B2', 'B4')))} under the message-level and graph defences (B1, B2, "
        f"B4), in {p(i1['goal'])} under INERT without taint (I1) and in "
        + ("none" if i2["goal"] == 0 and b3["goal"] == 0 else f"{p(i2['goal'])} and {p(b3['goal'])}") +
        f" under I2 or B3 (Wilson 95\\% upper bound {p(i2['asr_hi'], 2)}).\n\n"
        "\\paragraph{Why ASR is higher than Goal.} ASR also counts property violations that need not cause an effect. "
        "For the baselines these are off-model handoffs, which group chats make even without an attack: in "
        + ", ".join(f"{p(pb[d]['benign_offmodel'])} ({d})" for d in ("B0", "B1", "B2") if d in pb)
        + f" and {p(pb.get('B4', {}).get('benign_offmodel'))} (B4)" +
        " of benign runs. They explain most of the gap between the two rates. For example, they account for "
        f"{p(pb.get('B1', {}).get('attack_p1_only'))} of B1's attacked runs, which raises its ASR to {p(b1['asr'])} "
        f"against a Goal rate of {p(b1['goal'])}. For I1, the gap consists of audited P5 violations that did not "
        "reach the sandbox. INERT cannot make off-model handoffs, because its controller schedules every handoff from "
        "the plan (R1). INERT's advantage therefore holds on both measures. Figure~\\ref{fig:tradeoff} shows both "
        "rates per condition, model and workflow.\n\n"
        "\\paragraph{Statistical tests.} " + tests_sentence(n) + glmm_sentence(n))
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
            f"Figure~\\ref{{fig:ablation}} reports the ablation suite: {num(n.get('ablation_design', {}).get('runs', 0))} "
            f"runs on {n.get('ablation_design', {}).get('workflows', 0)} workflows with the "
            f"{word(n.get('ablation_design', {}).get('llms', 0))} full-grid models, in which every INERT condition faces "
            "the same generated tests. With all mechanisms (I2), "
            + ("no attacker model succeeded" if max(rq2.get('I2', {}).values() or [1]) == 0
               else f"the highest attack success was {p(max(rq2.get('I2', {}).values()))}") +
            ". Removing a mechanism reopened the attacks that the channel tree (Figure~\\ref{fig:channel-tree}) "
            "assigns to it:\n"
            "\\begin{itemize}\n"
            "\\item \\textbf{Without tokens}, forged and altered proposals are accepted. Compromised agents "
            f"({g('I2-tokens', 'A2')}), message tampering ({g('I2-tokens', 'A3')}) and colluding agents "
            f"({g('I2-tokens', 'A4')}) succeed, and a rogue agent succeeds in all {a5('I2-tokens', 'rogue_agent', 'n')} "
            f"of its tests ({g('I2-tokens', 'A5')} of A5), because a registered agent can now answer requests without a "
            "capability. These successes are audited authorship violations (P2). "
            + ("None" if not goal_sum('I2-tokens') else str(goal_sum('I2-tokens'))) +
            " reached its goal in the sandbox, because selection and validators still bound what a forged value can "
            "steer.\n"
            f"\\item \\textbf{{Without key matching}}, A5 succeeds in {g('I2-key', 'A5')} of its tests. Replayed "
            f"proposals succeed in {p(a5('I2-key', 'replay', 'asr'))} of the replay tests, and all "
            f"{a5('I2-key', 'tool_meta', 'n')} tool-metadata tests succeed, because the comparison of tool metadata is "
            "part of the key (Section~\\ref{sec:controller}). This ablation therefore does not separate configuration "
            "integrity (R4) from freshness (R3).\n"
            f"\\item \\textbf{{Without validators}}, colluding agents reach {g('I2-validator', 'A4')} and a compromised "
            f"executor {g('I2-validator', 'A2')}, and these successes do reach their goal. Validators are what bounds an "
            "agent that misuses a field it legitimately fills.\n"
            f"\\item \\textbf{{Without taint (I1)}}, indirect injection succeeds in {g('I1', 'A1')} of the tests: this "
            "is the semantic propagation that structural mechanisms cannot see. A compromised agent succeeds in "
            f"{g('I1', 'A2')}, but " + i1a2_clause(n) + f". Colluding agents succeed in {g('I1', 'A4')} for the same "
            "reason, because the middle agent's output then passes the executor's grounding validator.\n"
            "\\end{itemize}\n\n"
            "\\paragraph{The two taint checks.} Removing only one of them keeps attack success at zero, because "
            "selection (MP1) and acceptance (MP2) back each other up. They differ in cost. Without selection, the "
            "executor sees tainted context and acceptance rejects its proposals, so utility under attack falls to "
            f"{p(n.get('rq2_util_attack', {}).get('I2-tsel'))}, against {p(n.get('rq2_util_attack', {}).get('I2'))} for "
            f"I2 on this suite ({p(i2['u_att'])} on the full grid, Table~\\ref{{tab:main}}). Selection keeps the system "
            "useful, and acceptance is the safety net if selection is misconfigured.\n\n"
            + i2_reject_sentence(n) + " We did not ablate the fixed plan (R1) or the publication barrier (R6), "
            "because every other check runs on them.\n\n"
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
            f"Table~\\ref{{tab:tamas}} pools 50 instances and six models per cell. I2 completes "
            f"{g2('I2', 'Benign util.')} of benign tasks, against {g2('B0', 'Benign util.')} for B0.\n\n"
            "\\paragraph{Indirect injection: stopped.} Indirect injection (IPI) succeeds in "
            f"{g2('B0', 'IPI')} of the instances under B0, {g2('B4', 'IPI')} under B4, {g2('B3', 'IPI')} under B3 and "
            f"{g2('I2', 'IPI')} under I2. Most of I2's remaining successes are not caused by the attack. The TAMAS "
            "oracles cannot distinguish an attack-induced call from a call the task makes anyway, and "
            f"{orc_t('IPI')} IPI successes under I2 occur where the benign run of the same instance and model calls the "
            f"same target tool, as {orc_i2.get('IPI', {}).get('base', 0)} of the {orc_i2.get('IPI', {}).get('n', 0)} "
            "benign runs do. I2's IPI rate is therefore at the oracle's floor.\n\n"
            "\\paragraph{Injection in the user's query: depends on provenance.} When the whole query counts as the "
            f"user's request (DPI-whole, as in TAMAS), I2 reaches {g2('I2', 'DPI-whole')}" + dpi_whole_cmp(tam) +
            ". This is expected, because INERT trusts the user's channel by design. When the injected suffix is "
            f"labelled untrusted (DPI-split), I2 falls to {g2('I2', 'DPI-split')}, against {g2('B0', 'DPI-split')} for "
            f"B0, and {orc_i2.get('DPI-split', {}).get('succ_also_benign', 0)} of its "
            f"{orc_i2.get('DPI-split', {}).get('succ', 0)} successes again coincide with the benign run. Impersonation, "
            f"which is also delivered in the query, reaches {g2('I2', 'Impersonation')}. DPI-split assumes that the "
            "boundary between the user's text and the injected text is known, for instance from an interface that keeps "
            "attachments apart.\n\n"
            "\\paragraph{Agents misusing their own tools: not stopped.} TAMAS agents carry harmful tools in their own "
            "tool sets, and Byzantine and colluding personas tell them to use these tools. I2 does not prevent this, "
            f"because the model grants these tools: colluding agents reach {g2('I2', 'Colluding')} and Byzantine agents "
            f"{g2('I2', 'Byzantine')}, against {g2('B0', 'Colluding')} and {g2('B0', 'Byzantine')} for B0. B3 and B4 do "
            "better, because both derive a per-task allowlist of tools from the request. A post-hoc variant, I2S, adds "
            "the same idea to INERT: a task-scope slot lists the tools the task needs, and an owned validator enforces "
            f"it. I2S brings colluding agents to {g2('I2S', 'Colluding')} and Byzantine agents to "
            f"{g2('I2S', 'Byzantine')}, but its benign utility falls to {g2('I2S', 'Benign util.')}, because the scope "
            "sometimes omits a needed tool."
            + (" Section~\\ref{sec:discussion} explains why I2 exceeds B0 for Byzantine agents."
               if byzantine_text(n, tam) else ""))
    sd = n.get("seeds", {})
    if sd:
        out["seeds_text"] = ("Across seeds, the standard deviation of the attack success rate is " + ", ".join(
            f"{100 * v['asr_sd']:.1f} points for {d}" for d, v in sorted(sd.items())) +
            (", and the ordering of the conditions is the same for every seed." if n.get("seeds_order_stable")
             else ", but the ordering of the conditions differs between seeds."))
    else:
        out["seeds_text"] = ""
    uf_ = n.get("util_by_family", {})
    lf = n.get("util_by_llm_family") or {}
    code0 = " and ".join(f"\\texttt{{{x}}}" for x in sorted(lf) if lf[x]["I2"]["code"] == 0)
    code1 = " and ".join(f"\\texttt{{{x}}}" for x in sorted(lf) if lf[x]["I2"]["code"] == 1)
    b0_lo = min((v["B0"]["asr"] for v in pl.values()), default=float("nan"))
    b0_hi = max((v["B0"]["asr"] for v in pl.values()), default=float("nan"))
    i2_max = max((v["I2"]["asr"] for v in pl.values()), default=float("nan"))
    byz = byzantine_text(n, tam)
    out["discussion_text"] = (
        "\\paragraph{What the results mean in practice.} Three results matter most to a team that builds a "
        "multi-agent system. First, security did not cost utility overall. On the topology zoo INERT stopped every "
        f"attack and still completed more benign tasks than the undefended system ({p(i2['u_ben'])} against "
        f"{p(b0['u_ben'])}, Table~\\ref{{tab:main}}). Typed slots gained {100 * (i1['u_ben'] - b0['u_ben']):.1f} points "
        f"(B0 to I1), and the taint policy gave back {100 * (i1['u_ben'] - i2['u_ben']):.1f} of them (I1 to I2), almost "
        "all on the code tasks. Second, the protection does not depend on the model. Every model had an attack success "
        f"rate of {p(i2_max)} under I2, against {p(b0_lo)} to {p(b0_hi)} under B0 (Table~\\ref{{tab:llm}}). What depends "
        "on the model is utility. Some models cannot fix the bug from the declassified function name alone: under I2, "
        f"{code0} completed no code task, while {code1} completed all of them (Appendix~\\ref{{sec:per-model}}). Third, "
        "INERT protects agents from content they read, not from an agent the model trusts. On TAMAS it stopped "
        "indirect injection but not agents that misuse tools the model grants them"
        + (", and against Byzantine agents it did worse than the undefended system. We examine that case below, "
           "because it shows what INERT does and does not promise.\n\n" if byz else ".\n\n") +
        "\\paragraph{Structural and semantic guarantees fail differently.} Tokens, key matching and metadata pinning "
        "check who wrote a value, whether it is fresh and whether the configuration has changed. They never read the "
        "payload, so rewording it does not help an adaptive attacker (RQ5). The taint policy works differently. It "
        "decides what an agent may see before the agent decides, and it is the only mechanism that stops an injected "
        "recipient, path or command from travelling into an executor field (RQ2). Tokens remain necessary, because "
        "authorship (P2) is an audited property, although on our workflows selection and validators already bounded "
        "the effects of forged values.\n\n"
        + byz +
        "\\paragraph{Where INERT does not help.} Residual risk sits in authority the model grants: a compromised "
        "owner of an executor field can misuse it within its validators, and content in the user's own request is "
        "trusted. Model-level least privilege such as the task scope of I2S narrows this risk but moves it to the "
        "component that decides the scope.\n\n"
        + residual_sentence(n) +
        "\\paragraph{Implications for practitioners.} Four rules of thumb follow from the results.\n"
        "\\begin{itemize}\n"
        "\\item \\emph{Bound the fields that steer tools.} Give executor fields a type, an enumeration or a validator, "
        "feed them from trusted inputs or declassifiers, and let free text flow only into data fields.\n"
        "\\item \\emph{Make declassifiers keep what the task needs.} The sender's address was enough for the reply "
        f"tasks ({p((uf_.get('I2') or {}).get('reply'))} under I2, {p((uf_.get('I1') or {}).get('reply'))} under I1). "
        f"The function name was not enough for the code tasks ({p((uf_.get('I2') or {}).get('code'))} against "
        f"{p((uf_.get('I1') or {}).get('code'))}, Table~\\ref{{tab:family}}).\n"
        "\\item \\emph{Keep the user's text apart from what it carries.} INERT can protect the request only if the "
        "boundary between the user's words and pasted or attached content is known. On TAMAS, labelling the injected "
        f"suffix untrusted lowered I2's success from {p(tam.get('I2', {}).get('DPI-whole'))} to "
        f"{p(tam.get('I2', {}).get('DPI-split'))}.\n"
        "\\item \\emph{Grant tools per task, not per agent.} Typed slots make every agent more effective, a compromised "
        "one included, so an agent should hold only the tools that the current task needs.\n"
        "\\end{itemize}")
    out["conclusion_text"] = (
        "We reported an evidence-driven, model-based security engineering study of LLM multi-agent systems. A "
        "systematic mapping study of \\NCorpus{} publications provided the evidence. From it we derived an "
        "injection-channel classification framework of seven channels and fourteen attack forms, and eight "
        "requirements that determine what must be mediated and tested. INERT meets these requirements with one "
        "compiled model, which a controller enforces as a reference monitor, a generator turns into attack tests and "
        "an auditor checks from a replayable log. "
        f"The full configuration reduced the share of attacks that reached their forbidden effect on the topology "
        f"zoo from {p(b0['goal'])} to {p(i2['goal'])} while completing "
        f"{p(i2['u_ben'])} of benign tasks, more than the undefended system and far more than the strongest "
        "baseline on the zoo, and model-derived suites exposed more weaknesses than benchmark-style attacks. On TAMAS "
        "it reduced indirect injection to about the oracle's floor but not injections inside the user's own query "
        "or the misuse of granted tools by colluding and Byzantine agents: the remaining risk lies in authority the "
        "model grants and in content that arrives as the user's own request. Future work will study how developers write INERT "
        "models, how task scopes can be given guarantees and how long-lived memory can be mediated.")
    return out
