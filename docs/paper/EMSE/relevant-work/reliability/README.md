# Reliability kit for the systematic mapping study

This folder lets the two authors check the mapping study independently. Each author rates the
same items alone. We then compute Cohen's kappa, discuss every disagreement and record how it
was resolved. The manuscript reports both the agreement before discussion and the resolutions.

The kit answers the review comment on reliability. It replaces the older one-rater kit in
`../validation/`, which was drawn before the library searches enlarged the corpus.

## Who does what

| Folder | Author | Role |
|---|---|---|
| `rater-A/` | Majid Babaei (first author) | Repeats the screening and classification **by hand, without an LLM** and without looking at his earlier decisions. His original decisions were made with LLM assistance, so this also shows whether the assistance changed the outcome. |
| `rater-B/` | Siamak Farshidi (second author) | Independent rater. Has not seen the screening or classification decisions. |

Each author has a task sheet in their folder (`rater-A/TASKS.md`, `rater-B/TASKS.md`).

## The five tasks

| Task | File | Items | What you decide for each item | Agreement measure |
|---|---|---|---|---|
| T1 Screening | `T1_screening.csv` | 100 records (50 that were included and 50 that were excluded, mixed) | include or exclude, and the criterion | Cohen's kappa |
| T2 Classification | `T2_classification.csv` | 122 corpus studies, at least 3 per leaf | the one leaf of the corpus tree | Cohen's kappa |
| T3 Channel coding | `T3_channel_coding.csv` | 60 corpus studies from the threat, benchmark and taxonomy leaves | the main injection channel (C1 to C7, or `none`) and the attack form (AF01 to AF14, or `none`) | Cohen's kappa |
| T4 Attack forms | `T4_attack_forms.csv` | the 14 attack forms | the channel and the control class of each form, and whether the literature reports it | Cohen's kappa, and agreement with the published framework |
| T5 Framework review | `T5_framework_review.csv` | the 7 channels and the 14 attack forms | three ratings from 1 to 5: clarity, distinctness, evidence | medians, and a list of every element rated 2 or lower |

T1 and T2 assess the **mapping of publications** (the corpus tree, Figure 3 of the manuscript).
T3 to T5 assess the **injection-channel classification framework** (the channel tree, Figure 4).
These are two different levels of analysis, so they are checked separately.

Expected effort: about 4 hours for T1, 5 hours for T2, 3 hours for T3 and 1 hour for T4 and T5
together. You can work in several sessions.

## Reference material (the only files a rater may open)

| File | Contents |
|---|---|
| `codebook/CODEBOOK.md` | inclusion and exclusion criteria, the leaves, the channels, the control classes, the attack forms and the allowed codes for every column |
| `codebook/leaf_codebook.csv` | the 18 leaves with their definitions |
| `codebook/attack_forms.csv` | the 14 attack forms with their identifiers |

**Do not open** `_answer_key/`, `../audit/`, `../validation/`, `../corpus_classification.csv`,
`../snowball/` or the corpus tree and channel tree figures in the manuscript. They contain the
published decisions. Do not open the other author's folder until both of you have finished.

## Ground rules

1. Work alone. Do not discuss items with the other author until both of you have handed in.
2. Do not use an LLM or any other automated tool to make or suggest a decision.
3. Read the title and the abstract. Open the full text only when the abstract is not enough, and
   say so in `notes`.
4. Use only the codes listed in `codebook/CODEBOOK.md`. Leave a cell empty if you cannot decide;
   empty cells are reported as unrated and never filled in for you.
5. Fill in `confidence` (`high`, `medium` or `low`) for every item. It is not used for kappa, but
   it helps us focus the discussion.
6. Change only the columns you are asked to fill in. Do not reorder, add or delete rows.
7. When you finish, commit your folder with a message such as `M7: rater-B completes T1-T5`.

## Steps after both authors have finished

1. Compute the agreement:

   ```bash
   python analysis/reliability_agreement.py
   ```

   This writes `paper/reliability_agreement.json` and `reconciliation/disagreements.csv`. It also
   lists any value that is not an allowed code. Fix those first and run the script again.
2. Save the agreement **before discussion**. Copy the JSON file to
   `reconciliation/agreement_before_discussion.json` and commit it. Do not edit it afterwards.
3. Meet and go through `reconciliation/disagreements.csv`, following
   `reconciliation/RECONCILIATION.md`. Record the agreed value and the reason for every item.
4. If a disagreement shows that a definition is unclear, write the change in
   `reconciliation/RECONCILIATION.md` and in `docs/open-questions.md`. Do not change the
   definitions silently.
5. Report in the manuscript: kappa with its 95% interval for each task before discussion, the
   number of disagreements, how many changed a published decision, and the T5 medians. The
   macros `\KappaScreening`, `\KappaClassification`, `\KappaChannel` and `\KappaForm` in
   `main.tex` are placeholders for these values.

## How to read kappa

We use the bands of Landis and Koch: 0.41 to 0.60 moderate, 0.61 to 0.80 substantial and above
0.80 almost perfect agreement. We report the value whatever it turns out to be. If kappa for a
task is below 0.61, we revise the unclear definitions, document the change and rate a fresh sample
of the same size.

## Rebuilding the kit

```bash
python analysis/reliability_kit.py        # seed 2026; overwrites the empty sheets
```

Run this only before rating starts, because it overwrites the sheets.
