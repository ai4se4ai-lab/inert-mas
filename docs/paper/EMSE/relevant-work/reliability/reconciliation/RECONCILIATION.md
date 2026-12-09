# Reconciliation of disagreements

Do this only after both authors have finished all five tasks and the agreement before discussion
has been saved as `agreement_before_discussion.json` (see `../README.md`, steps 1 and 2).

## Procedure

1. Run `python analysis/reliability_agreement.py`. It writes `disagreements.csv` with one row per
   item on which the two ratings differ.
2. Meet (in person or online) and go through the rows task by task. For each row:
   - each author explains their choice in one or two sentences;
   - agree on a value, or record `unresolved` if you cannot agree;
   - write the reason in `resolution_rationale` and the date in `date`.
3. Copy every resolved row to `reconciliation_log.csv`. This file is the permanent record.
4. Check whether the agreed value differs from the published one. For T1 and T2 the published
   decisions are in `../../audit/`; for T4 they are in `../_answer_key/T4_published.csv`.
   Count these cases.
5. Change a published decision only through the pipeline (`snowball/manual_screening.csv` or the
   coding spec named in `TAXONOMY_PIPELINE.md`), and rerun `analysis/taxonomy_pipeline.sh`.
   Mention every change in `CHANGELOG.md`.
6. Look for patterns. If several disagreements concern the same leaf, channel or attack form, the
   definition is probably unclear. Write the revised definition below, add the question to
   `docs/open-questions.md`, and update `../codebook/CODEBOOK.md`.

## What to report in the manuscript

- Cohen's kappa with its 95% interval for T1, T2, T3 (channel and attack form) and T4, **before**
  discussion.
- The number of disagreements, how many were resolved and how many changed a published decision.
- For T1 and T2, the agreement of each rater with the published (LLM-assisted) decisions.
- The T5 medians and every element that one of the raters scored 2 or lower, with the change made.

## Definition changes agreed during reconciliation

| Date | Element | Old definition | New definition | Reason |
|---|---|---|---|---|
| | | | | |

## Unresolved items

| Task | Item | Rater A | Rater B | Why it stayed unresolved |
|---|---|---|---|---|
| | | | | |
