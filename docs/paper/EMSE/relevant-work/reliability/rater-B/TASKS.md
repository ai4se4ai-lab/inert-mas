# Tasks for rater B: Siamak Farshidi (second author)

You are the independent rater. You have not taken part in the screening or classification, so
your ratings show whether another researcher, using only the written criteria and definitions,
reaches the same decisions.

Read `../README.md` (ground rules) and `../codebook/CODEBOOK.md` first. They take about 20 minutes
and are the only material you need.

## Before you start

- [ ] Do not open `../rater-A/`, `../_answer_key/`, `../../audit/`, `../../validation/`,
      `../../corpus_classification.csv` or `../../snowball/`.
- [ ] Do not look at Figures 3 and 4 of the manuscript (the corpus tree and the channel tree)
      until you have finished. They show the published decisions.
- [ ] Note the start date in the table at the end of this file.

## Task list

| # | Task | File | Items | Fill in | Time |
|---|---|---|---|---|---|
| 1 | Screening | `T1_screening.csv` | 100 | `decision`, `criterion`, `confidence`, `notes` | about 4 h |
| 2 | Classification of publications | `T2_classification.csv` | 122 | `leaf`, `confidence`, `notes` | about 5 h |
| 3 | Channel coding of publications | `T3_channel_coding.csv` | 60 | `primary_channel`, `attack_form`, `other_channels`, `confidence`, `notes` | about 3 h |
| 4 | Assessment of the attack forms | `T4_attack_forms.csv` | 14 | `channel`, `control_class`, `reported_in_literature`, `confidence`, `notes` | about 30 min |
| 5 | Review of the framework | `T5_framework_review.csv` | 21 | `clarity`, `distinctness`, `evidence`, `suggested_change`, `notes` | about 30 min |

Do the tasks in this order. T4 and T5 come last, so that your judgment of the framework draws on
the studies you have just read.

## How to do each task

**T1 Screening.** For each record, read the title and abstract (the `link` column opens it).
Decide `include` or `exclude` and give the criterion code. Some records were included and some
excluded in the original screening. They are mixed, and you should not try to balance them.

**T2 Classification.** For each study, choose the one leaf that matches its primary research
focus. If you hesitate between two leaves, give the second one in `notes`.

**T3 Channel coding.** For each study, decide through which channel the attack it studies (or
defends against) mainly arrives, and which attack form it is. If the study concerns no particular
channel, write `none`. If it describes an attack that fits no form, write `none` in
`attack_form` and describe the attack in `notes`. Such cases are valuable, because they show
where the framework may be incomplete.

**T4 Attack forms.** For each of the 14 forms, decide from the codebook definitions alone in which
channel it occurs and which control class it belongs to.

**T5 Framework review.** Rate each channel and each attack form from 1 to 5 on clarity,
distinctness and evidence. Explain every score of 2 or lower in `suggested_change`. You are
welcome to be critical: an honest low score helps us more than a polite high one.

## When you finish

- [ ] Check that every row has a value or a reason in `notes` why it is empty.
- [ ] Commit only `rater-B/` with the message `M7: rater-B completes T1-T5`, or send the five
      CSV files to the first author unchanged except for the columns you filled in.
- [ ] Tell rater A that you have finished. Do not discuss items yet.

## Log

| Date | Task | Items done | Remarks |
|---|---|---|---|
| | | | |
