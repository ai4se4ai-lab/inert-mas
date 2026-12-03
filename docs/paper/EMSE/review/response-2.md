# Response to the pre-submission review (2026-12-02)

This document answers each comment of the internal pre-submission review. For each one it says what
was changed and where. Status values are **done**, **partly** (the remaining work is stated) and
**open** (needs new runs or a second person). Every new number comes from the archived records or
the cached search responses and is recounted by the replication scripts.

| # | Comment | Status | Change |
| --- | --- | --- | --- |
| 1 | Independent validation of the literature classification and the taxonomy | partly | The method is in place, but no second rating has been done. `docs/paper/EMSE/relevant-work/validation/` holds a blind kit drawn with seed 2026: 111 studies stratified by leaf and 100 screening decisions, 50 included and 50 excluded. It comes with instructions, and `analysis/rater_agreement.py` computes percent agreement and Cohen's κ with a bootstrap 95% interval. Threats to Validity now describes the kit and repeats that no inter-rater agreement exists yet. A second human rater is needed (open question 22). |
| 2 | Consistency of the attack success metrics across INERT and the baselines | done | The Metrics paragraph (§5) states that Goal is scored by one sandbox oracle for every condition, whereas which violations ASR can observe differs between conditions. ASR remains the pre-registered outcome of every test. The abstract, introduction and conclusion now lead with Goal, and the paper says this emphasis is post hoc. RQ5 now reports Goal next to the composite measure (Fig. 11a has dashed Goal lines). The old abstract claim that the adaptive attacker "defeated an injection detector in 88.9%" was wrong in substance: all 32 of those successes were off-model handoffs, and the goal was met in 0 of 36 cases. The claim was removed. Against B4 the goal was met in 44.4% of cases (composite 75.0%). The RQ5 loop stops at the first composite success, so baseline Goal rates are lower bounds; the text says so (open question 23). The Related Work sentence about detectors being evaded was corrected accordingly. |
| 3 | Fairness of the baseline comparisons, especially CaMeL (B3) and ControlValve (B4) | partly | A new paragraph in §5, *Fairness of the baseline comparison*, lists what all conditions share and the two differences that favour INERT. First, B3 adapts single-agent CaMeL: it uses JSON plans, has no interpreter-level control-flow capabilities and applies a uniform policy instead of per-tool policies. Second, INERT receives the designer's graph and validators, whereas B4 infers the graph and omits ControlValve's per-edge rules. Existing ablations bound part of the effect: without validators, I2 still blocks every A1, A3 and A5 attack. `docs/baselines.md` gains a fairness table. A B4 variant with the designer's graph, a B3 variant with per-tool policies and a comparison with multi-CaMeL need HPC runs and are listed as open (open question 24). |
| 4 | Formal guarantees and their assumptions | done | *Guarantees and their limits* (§4) now lists the assumptions S1-S6: TCB integrity and key secrecy, correct labels, a correct model, stateless proposals (checked in `src/inert/agents/agent.py`), correct declassifiers and validators, and a trusted user channel. It also states which properties need which assumptions, that "by construction" is relative to S1, and that P5 is a label-propagation (dependency) property, not semantic non-interference. The flows P5 does not cover are named: data fields, the success bit of a declassifier, fail-closed observability, and implicit flows through guards. |
| 5 | Better alignment between the abstract claims and the TAMAS results | done | The abstract's TAMAS sentence is restored and completed. It reports that indirect injection fell from 51.7% to 8.0%, about the oracle's floor. It also reports that INERT gave little protection against injections inside the user's own query (44.3%, against 45.7%-55.3% for the other conditions) and none against colluding or Byzantine agents, where baselines with per-task tool allowlists did better. The introduction and conclusion say the same. |
| 6 | Multi-CaMeL (arXiv 2610.05640) | done | A new Related Work paragraph, *Multi-agent CaMeL*, summarises the paper: boundary laundering, the message/variables protocol, system-level control-flow integrity, the non-composition result and its MultiAgentDojo and AssetOpsBench results. It maps their ideas onto ours: message/variables correspond to instruction/data fields, and boundary laundering is channel C4. It names four differences: tree-shaped hierarchies versus designer workflows with chains, debates and peer handoffs; no designer model versus assumption S3; no authentication, freshness, metadata integrity, audit or test generation; frontier versus open-weight models. Table 3 gains a "MAS flow control (trees)" row, and gaps G2 and G3 are qualified. The paper also states that B3 is not multi-CaMeL. Route 5 of the corpus found the paper independently in its fourth iteration. |

## Corpus extension (author's request)

* **Route 4.** Four Boolean queries (Q1-Q4) were run on IEEE Xplore (API) and on Elsevier
  (through Scopus; ScienceDirect search is not available to our key) on 2026-12-02. They returned
  539 records. 291 met the criteria, 172 of them new. Manual screening added 79 studies: 77 from
  IEEE and 2 from Elsevier.
* **Route 5.** Iterative backward and forward snowballing of the route-4 studies ran for
  iterations 2-8 with the same link threshold. It screened 3,384 candidates and added 94 studies.
  It did not converge: 16 candidates of iteration 9 were not screened (open question 21).
* **Result.** The corpus grows from 543 to 716 studies. No new leaf was needed. The collection
  figure was redrawn with five routes, and the corpus-tree counts were regenerated. §3.2 and §3.4
  cite the new studies per channel and cross-cutting dimension. Table 3 and the Related Work cite
  the new defence and testing work. 57 bibliography entries were added and checked
  (`bibliography-audit.csv`).
* **ACM Digital Library.** The queries, export steps and file layout for a manual search are in
  `relevant-work/acm-manual-queries.md`.

## Checks

* `verify_taxonomy.sh` reproduces every audit file, the corpus files and the manuscript blocks from
  the cached responses (982 files). The input checksums were regenerated, and no API key appears
  in any file.
* `verify_results.sh` reproduces every result asset and the manuscript. The only differences are
  the known variational-Bayes noise in the mixed-model posteriors (about 1e-9), reported as notes.
* `check_claims.py` shows 0 failed checks, including the new RQ5 Goal recounts.
* The manuscript builds with no undefined citations or references (70 pages with references).
