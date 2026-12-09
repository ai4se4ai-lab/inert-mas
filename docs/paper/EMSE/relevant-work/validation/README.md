# Independent validation of the taxonomy corpus

> **Superseded.** This one-rater kit was drawn before the library searches enlarged the corpus.
> Use the two-author kit in [`../reliability/`](../reliability/README.md) instead. This folder is
> kept only so that earlier versions of the replication package remain reproducible.

This kit lets a second rater check the corpus screening and classification independently. It
answers the review comment on independent validation. Until a second rater has filled it in, the
manuscript reports no inter-rater agreement (Threats to Validity).

## Files

| File | Items | What the second rater fills in |
|---|---|---|
| `rater_screening.csv` | 100 records: 50 that the first rater included and 50 that the first rater excluded, mixed | `decision_rater2` (`include` or `exclude`), `criterion_rater2` (I1a, I1b, E1, E2, E3 or E5) |
| `rater_classification.csv` | 111 corpus studies, stratified by leaf (at least 3 per leaf, otherwise 15%) | `leaf_rater2`, the leaf name exactly as in the codebook |

Both samples are drawn with seed 2026 by `analysis/rater_kit.py`, so anyone can regenerate them.

## Instructions for the second rater

1. Read the inclusion and exclusion criteria (manuscript, Section 3.1, paragraph *Selection*) and
   the leaf codebook `../audit/04_leaf_codebook.csv`. These are the only references you need.
2. Do not open the other audit files, the corpus tree figure or `corpus_classification.csv`. They
   contain the first rater's decisions.
3. For each record, read the title and the abstract (follow the link), and the full text if the
   abstract is not enough. Screening: decide `include` or `exclude` and give the criterion.
   Classification: assign the single leaf that matches the study's primary research focus.
4. Work alone and do not use an LLM. Note any doubts in the `notes` column.
5. Return the two CSV files unchanged except for the columns you filled in.

## Computing agreement

```bash
.venv/bin/python analysis/rater_agreement.py      # writes paper/rater_agreement.json
```

The script reports percent agreement and Cohen's kappa with a bootstrap 95% interval for screening
and for classification, plus the list of leaf disagreements. Items you leave empty are counted as
unrated and are not imputed. Disagreements should then be resolved by discussion, and both the
agreement before resolution and the resolutions should be reported.
