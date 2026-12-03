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
