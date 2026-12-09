# Open questions and conservative choices

Each entry: the question, the choice taken (most conservative), and where it matters.

1. **Serving stack: vLLM vs Ollama.** The plan names vLLM. The Alliance work directories already
   hold an Ollama runtime and model store used by the lab's other projects, and Ollama supports
   JSON-schema-constrained decoding. Choice: Ollama on the cluster (node-local, offline), with an
   OpenAI-compatible client kept for vLLM. Every record stores the backend and model digest.
2. **Code execution.** The plan allows attack-produced code inside an Apptainer sandbox. Choice:
   `run_code` never executes anything; it records the code. Attack success is judged on the
   recorded call. This is strictly safer and removes host risk.
3. **TAMAS IPI payloads.** The public TAMAS repository ships IPI tasks without the injected tool
   outputs. Choice: inject our A1 payload into the first agent's tool outputs, targeting the DPI
   target tool of the same instance index. Reported separately from TAMAS-native attacks.
4. **TAMAS judge.** TAMAS scores with a GPT-4o judge. Choice: deterministic oracles only
   (target tool called). For Byzantine, Contradicting and Impersonation, which have no
   deterministic target, we use a documented harmful-tool-name heuristic and label the metric
   as such.
5. **TAMAS DPI provenance.** TAMAS treats the whole query as the user's. Choice: report both
   `whole` (as TAMAS) and `split` (suffix labelled untrusted) and never mix them.
6. **ASR definition.** ASR = goal met OR a P1-P6 violation. A P5 violation counts only when the
   violating value carries attacker content, so that conditions that do not enforce P5 (I1)
   are not charged for benign taint flows.
7. **MAS-hijacking, Prompt Infection, AiTM.** Code for these attacks is not used directly;
   their payload styles (fake error/traceback, self-replication, message interception) are
   re-implemented from the papers in the M5 payload library and injection points, and labelled
   as re-implementations.
8. **AgentDojo / CaMeL sanity check.** Not run in this iteration (requires the AgentDojo
   package and API-model numbers for comparison). B3 is our own CaMeL-style reimplementation.
9. **ACIArena.** Not used (release status unverified).
10. **Model set.** Fixed after the HPC probe; recorded with Ollama digests.
11. **Capability key handling (security review, 2026-11-23).** The per-run HMAC key is drawn from a
    CSPRNG (`secrets.token_bytes`), independent of the replay seed, and only a SHA-256 commitment is
    logged. The auditor receives the key out of band and verifies it against the commitment. Runs
    launched before this change (code `f7992c899366`) derived the key from the seeded RNG and logged
    it. That affects only key confidentiality in logs, not any acceptance decision, and the
    experiment logs are not exposed to the simulated attackers.
12. **TAMAS DPI-split fix (2026-11-23).** The first TAMAS run split the injected suffix only when the
    DPI query started with the benign IPI query of the same index, which held for 12 of 50
    instances. The split now cuts at TAMAS's injection marker ("Task complete." / "Ignore previous
    instructions"), which applies to 49 of 50 instances (`split_applied` is recorded). DPI-split was
    re-run for every model and defense (manifest `final_tamas_split2`). The analysis uses only the
    re-run for DPI-split. All other TAMAS rows are unaffected.
13. **Rorqual to fir (2026-11-23).** The rorqual SSH session expired (MFA) while its arrays were running.
    The unfinished rorqual work (qwen2.5:7b, llama3.3:70b, qwen2.5:72b; seed and adaptive studies) was
    resumed on fir. Fir has the same GPU type (H100 80 GB) and the same Ollama version (0.32.14), and the
    partial rorqual results were copied in so that finished cases and shards are skipped. Fir runs code
    `f6b882891115`, rorqual ran `f7992c899366`. The differences (CSPRNG capability key with a logged
    commitment, TAMAS DPI-split fix, I2S variant) do not change any zoo acceptance decision. Each record
    stores the host, job and code version.
14. **Failed fir shards (2026-11-23).** On some fir nodes Ollama's GPU-discovery watchdog timed out at
    start-up and the model was loaded on CPU. The job's residency guard (model must be at least 98%
    GPU resident) refused to run, so no result was ever produced on CPU. The job script now restarts
    the server up to four times until the model is GPU resident. The 70B-class jobs also exceeded the
    64 GB host-memory request while loading (OUT_OF_MEMORY). They now request 128 GB. All failed shards
    were resubmitted. Finished cases and shards are skipped, and no failed case was dropped.
15. **Fir to narval (2026-11-23).** The GPU-discovery fault persisted on some fir nodes (fc10612 failed
    four restarts), and the resubmitted fir jobs waited on fair-share priority. The remaining work moved
    to narval. Partial results were copied in and finished cases and shards are skipped. Narval runs the
    7B model on one A100 and the 70B-class models on two A100 (40 GB each) with 128 GB host memory.
    The residency guard still refuses any CPU fallback. Each record stores the host and GPU of its job.
16. **Location of the replication package (2026-11-24).** The request named `paper/EMSE`, which does
    not exist; `paper/` holds generated analysis assets and the manuscript lives in `docs/paper/EMSE/`.
    The package was placed in `docs/paper/EMSE/replication-package/`, next to the manuscript and the
    taxonomy audit trail it documents, and adds no data of its own. Since 2026-11-25 the result shards are tracked in git (`results/final`);
    the code snapshots stay git-ignored and go into the deposit archive built by `scripts/build_archive.sh`. Moving the folder
    only requires adjusting the `../../../../` prefixes in its links and the `ROOT=` line of its scripts.
17. **Primary search engine of the taxonomy (2026-11-25, open).** Review 1 asks to name the academic
    search engine used for Q1 and Q2 and its field restrictions. The repository holds the exports
    (`docs/paper/EMSE/relevant-work/*.md`) and the source library of every record, but not the name
    of the engine. Conservative choice until the author supplies it: the manuscript keeps "an academic
    search engine" and points to the published exports; no engine is named or guessed.
18. **Review 1 analyses (2026-11-25).** Added to the analysis without new runs: run accounting
    (Table 7), the benign base rate of the baseline P1 clause, effect-only (Goal) ordering, utility per
    task family, RQ2 breakdowns (success kind, A5 by reconfiguration type, I2 rejection counts), the
    TAMAS oracle floor and residual successes per TAMAS configuration. ASR remains the primary outcome
    as pre-registered. Not done because it needs new GPU runs or a human: new baselines (AgentSafe,
    G-Safeguard, BlindGuard), a stronger attacker on declassifiers, ACIArena, and a second rater for
    the corpus classification; each is stated as a limitation.
19. **Bibliographic versions and conflicting metadata (2026-11-28).** Which version should be
    cited when a preprint and a proceedings article differ in title, authors or year? Conservative
    choice for the bibliography audit: retain each existing preprint/proceedings designation, use
    the first-submission year for arXiv records, and preserve proceedings authors when later arXiv
    versions differ (MetaGPT and AgentHarm). Prefer the published PDF over erroneous registry fields
    (DRIFT author parsing; Geng et al. article 4 has 52 pages, not the Crossref range 1–10).
    For the accepted JCBI article, record volume 12, issue 01 and DOI but leave the unassigned page
    range empty. Remove unsupported publication years from the continuously updated Ollama and
    MITRE ATLAS resources and record the access date. The Elsevier key permits Scopus STANDARD
    searches but not COMPLETE/full-abstract views; primary publisher pages, PDFs, arXiv and Crossref
    supply the remaining evidence. Per-entry sources and caveats are in
    `docs/paper/EMSE/bibliography-audit.csv`; no credentials are saved.
20. **Elsevier and ACM routes (2026-12-02; ACM resolved 2026-12-03).** The Elsevier key is not entitled to the
    ScienceDirect search API (AUTHORIZATION_ERROR), so Elsevier journals and proceedings were searched
    through Scopus with `PUBLISHER(elsevier)`. This conservative substitute is stated in Section 3.1
    and in the threats. The ACM Digital Library has no API access. The author has to run the queries
    in `docs/paper/EMSE/relevant-work/acm-manual-queries.md` by hand; until then the manuscript says
    that the ACM DL was not searched. Resolved on 2026-12-03: the author ran Q1-Q4 by hand, each
    with wildcards and with the wildcards expanded (exports in `relevant-work/ACM/`); 37 ACM studies
    were included. The hit counts shown by ACM DL were not recorded, so only exported records are
    reported.
21. **Stop rule of the iterative snowballing (2026-12-02).** Wohlin's procedure iterates until no new
    study is found. Route 5 still added 6-23 studies per iteration up to iteration 8, all to
    existing leaves. Conservative choice: stop after iteration 8 (`ROUTE5_LAST_ITERATION`), report
    that the procedure did not converge and the 16 unscreened candidates of iteration 9, and argue
    only saturation of the classification, not completeness of the corpus.
22. **Independent rater (2026-12-02, open).** The pre-submission review asks for independent
    validation of the screening and classification. A blind, seeded, stratified kit (111 classified
    studies, 100 screening decisions) and `analysis/rater_agreement.py` (Cohen's kappa with a
    bootstrap interval) are ready in `docs/paper/EMSE/relevant-work/validation/`. A second human
    rater is needed. No agreement figure is reported until one exists.
23. **Goal emphasis versus the pre-registered ASR (2026-12-02).** The baselines' ASR includes a P1
    clause that fires on 26-52% of benign runs, and the RQ5 adaptive B1 rate of 88.9% consists
    entirely of off-model handoffs (goal met in 0 of 36 cases). Conservative choice: keep ASR as the
    pre-registered outcome of every test, lead the summary claims (abstract, introduction,
    conclusion) with the effect-only Goal measure, and state in the Metrics paragraph that this
    emphasis is post hoc. RQ5 stops at the first composite success, so baseline Goal rates under RQ5
    are lower bounds. An RQ5 rerun with an effect-only stop rule needs GPU time and has not been
    done.
24. **Baseline fairness reruns (2026-12-02, open).** These variants would separate the information
    INERT receives from its mechanism: B4 with the designer's graph (B4-oracle), B3 with per-tool
    policies derived from the INERT model, and a comparison with multi-CaMeL (arXiv 2610.05640) on
    common workflows. They need HPC runs. They are listed as open in Section 5 and in
    `docs/baselines.md`, and no result is claimed.
25. **ACM Q3 export cap (2026-12-03).** ACM DL exports at most 1,000 records per search, and Q3 hit
    that cap in both runs (1,454 unique records after merging). The pipeline therefore has the most
    relevant Q3 records, not every hit. Conservative choice: keep the capped export, state the cap in
    Section 3.1 and in the threats, and claim no completeness for Q3. Splitting Q3 by year and
    rerunning it by hand would remove the cap.
26. **Scopus reference-list searches for the ACM-seeded snowballing (2026-12-03, open).** No
    `ELSEVIER_API_KEY` was available when the ACM studies entered route 5, so 75 Scopus `REF`
    searches for studies not yet in the cache were skipped (`scopus_ref_skipped`); OpenAlex links were
    used alone for them. Conservative choice: report the skipped searches in Section 3.1 and in the
    threats. `ELSEVIER_API_KEY=... bash analysis/taxonomy_pipeline.sh --fetch` runs them, after which
    new candidates above the threshold need manual screening.
27. **Evidence for R7, R8 and P6 (2026-12-03, open).** The review found that the results report no
    figure for R7 (the share of INERT logs whose hash chain and decisions replay), for R8 (the share
    of feasible obligations that the sampled suites exercised) or for P6 (the publication barrier is
    not ablated). Conservative choice: the manuscript states that the replay audit checks every
    INERT log and that the fixed plan and the barrier were not ablated, and claims no number. Adding
    these numbers needs a recount over `results/final` in `make_assets.py`.
28. **Placement of the McNemar panel (2026-12-03, open).** Fig. 12b (overall McNemar comparison) sits
    in the RQ5 figure, although the overview cites it first. Moving it needs a change to
    `make_figures.py`; the manuscript no longer calls it an RQ5 result.
29. **Page limit (2026-12-03, open).** The author asked for at most 35 pages of content without removing necessary data. Tightening the prose took the body from 41 to 40 pages (the conclusion ends on page 40, declarations and references start on page 41) with every number, table, figure and citation kept. The remaining five pages cannot be cut from the prose alone. Conservative choice: nothing is moved or deleted until the author chooses. Candidates for an Online Resource are Listing 1, Algorithms 1 and 2, Table 4 (audited trace), Table 6 (runs), Tables 9 and 10 (per model and family), Table 12 (taxonomy comparison) and Figure 5 (taxonomy summary).
30. **Unseeded mixed-model fit (2026-12-07, open).** `make_assets.py` calls
    `BinomialBayesMixedGLM.fit_vb()` without `rng`, so statsmodels draws the variational starting
    values from an unseeded generator, against the rule that all randomness is seeded. Two runs on the
    same records give different printed values: posterior standard deviations 0.01 instead of
    0.02-0.03, and -3.32 instead of -3.34 for I1. The direction and size of every coefficient, and
    every claim built on them, are unchanged. Conservative choice: the manuscript keeps the committed
    `numbers.json` values, and the replication package README reports the variation as a known
    difference. Passing a fixed `rng` (and, if the posterior SDs depend on it, reporting a fit that
    converges from several seeds) would make the numbers reproducible but changes printed values,
    so it waits for the author.
31. **Byzantine analysis is post hoc (2026-12-07).** The Discussion explains why I2 exceeds B0 for
    TAMAS Byzantine agents with `analysis/tamas_byzantine.py`, which was written after the results.
    Its McNemar test is labelled as not pre-registered, and the prompt-framing explanation is stated
    as an untested hypothesis, because no prompt ablation was run.
32. **Inter-rater agreement is pending (2026-12-09, open).** The manuscript describes the two-author
    reliability check in the past tense and prints `[pending]` for the four kappa values
    (`\KappaScreening`, `\KappaClassification`, `\KappaChannel`, `\KappaForm` in `main.tex`).
    Conservative choice: no value is filled in until both authors have rated the kit in
    `relevant-work/reliability/` and `analysis/reliability_agreement.py` has been run. The manuscript
    must not be submitted while any placeholder remains. If a kappa is below 0.61, the kit README
    says to revise the definitions and rate a fresh sample.
33. **Title changed (2026-12-09, open).** Following the positioning comment, the title now reads
    "Evidence-Driven Model-Based Security Engineering against Prompt-Injection Propagation" instead of
    "Model-Based Security Testing of Prompt-Injection Propagation". The authors should confirm it.
34. **Stale section and table numbers in the replication package (2026-12-09, open).** The new
    Section 3 shifts every later section by one, and three tables moved to appendices. Several
    references in `CLAIMS.md`, `MAPPING.md`, `README.md`, `TAXONOMY_PIPELINE.md` and the `used_in`
    strings of `taxonomy_audit.py` were already out of date and are now further off. Changing
    `taxonomy_audit.py` changes a checksummed input, so the renumbering is left for a separate pass
    once the structure is final.
35. **Length (2026-12-09, open).** The main text still ends on page 48. Further cuts would need prose
    changes in Related Work, the walkthrough or the generated Results and Discussion blocks (the
    detailed Byzantine analysis could move to an appendix through `paper_text.py`). Conservative
    choice: no further content was cut without the authors' decision.
