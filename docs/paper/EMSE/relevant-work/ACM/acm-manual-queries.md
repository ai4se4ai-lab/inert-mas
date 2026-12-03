# ACM Digital Library: manual searches for the taxonomy corpus

We have no API key for the ACM Digital Library (ACM DL), so its searches must be run by hand.
They repeat the four library queries (Q1 to Q4) that the pipeline ran on IEEE Xplore and on
Elsevier via Scopus on 2026-12-02 (route 4, Section 3.1). The searches were run on 2026-12-03, and
the pipeline screens the exports like the other routes (Sections 3 and 4).

## 1. Settings for every query

* Open <https://dl.acm.org/search/advanced> and use **Edit Search** (the free-text query box),
  not the field-by-field form.
* Search scope: **The ACM Guide to Computing Literature** (all publishers, as with Scopus). If
  you prefer ACM-published work only, choose **The ACM Full-Text Collection** and note it in
  `counts.csv`.
* Publication date: **2022 to 2026**.
* Content type: leave everything selected. The screening removes non-research items (E1).
* Search fields: Title, Abstract and Author Keywords. Each query below is written once with the
  `Title:`, `Abstract:` and `Keyword:` field prefixes, joined by OR.
* Write down the date, the exact query string and the hit count before exporting anything.

If ACM DL rejects the wildcard `*` in a query, replace it as follows and record the change in
`counts.csv`:

* `agent*` becomes `agent OR agents OR agentic`
* `LLM*` becomes `LLM OR LLMs`
* `taxonom*` becomes `taxonomy OR taxonomies`
* `channel*` becomes `channel OR channels`
* `protocol*` becomes `protocol OR protocols`
* `attack*` becomes `attack OR attacks`
* `hijack*` becomes `hijack OR hijacking OR hijacked`
* `tamper*` becomes `tamper OR tampering OR tampered`
* `impersonat*` becomes `impersonation OR impersonate OR impersonating`
* `"language model*"` becomes `"language model" OR "language models"`

## 2. Queries

### Q1: prompt injection in agentic and multi-agent systems

Boolean form:

```text
("prompt injection") AND (agent* OR "multi-agent" OR multiagent)
```

ACM DL form (paste as one line):

```text
Title:(("prompt injection") AND (agent* OR "multi-agent" OR multiagent)) OR Abstract:(("prompt injection") AND (agent* OR "multi-agent" OR multiagent)) OR Keyword:(("prompt injection") AND (agent* OR "multi-agent" OR multiagent))
```

### Q2: taxonomies of injection channels in agent collaboration

Boolean form:

```text
(taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR "agent collaboration" OR "agent communication") AND (LLM* OR "language model*")
```

ACM DL form:

```text
Abstract:((taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR "agent collaboration" OR "agent communication") AND (LLM* OR "language model*")) OR Title:((taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR "agent collaboration" OR "agent communication") AND (LLM* OR "language model*")) OR Keyword:((taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR "agent collaboration" OR "agent communication") AND (LLM* OR "language model*"))
```

### Q3: named injection forms in agentic or tool-using systems

Boolean form:

```text
("prompt injection" OR "indirect injection" OR "tool poisoning" OR "memory poisoning" OR "message tampering" OR "agent hijacking" OR "goal hijacking" OR "agent-in-the-middle") AND ("LLM agent*" OR "language model agent*" OR "multi-agent" OR agentic OR "model context protocol" OR "tool-augmented" OR "tool use")
```

ACM DL form:

```text
Abstract:(("prompt injection" OR "indirect injection" OR "tool poisoning" OR "memory poisoning" OR "message tampering" OR "agent hijacking" OR "goal hijacking" OR "agent-in-the-middle") AND ("LLM agent*" OR "language model agent*" OR "multi-agent" OR agentic OR "model context protocol" OR "tool-augmented" OR "tool use")) OR Title:(("prompt injection" OR "indirect injection" OR "tool poisoning" OR "memory poisoning" OR "message tampering" OR "agent hijacking" OR "goal hijacking" OR "agent-in-the-middle") AND ("LLM agent*" OR "language model agent*" OR "multi-agent" OR agentic OR "model context protocol" OR "tool-augmented" OR "tool use")) OR Keyword:(("prompt injection" OR "indirect injection" OR "tool poisoning" OR "memory poisoning" OR "message tampering" OR "agent hijacking" OR "goal hijacking" OR "agent-in-the-middle") AND ("LLM agent*" OR "language model agent*" OR "multi-agent" OR agentic OR "model context protocol" OR "tool-augmented" OR "tool use"))
```

Wildcards inside quoted phrases (`"LLM agent*"`) may not work in ACM DL. If they do not, use
`"LLM agent" OR "LLM agents" OR "language model agent" OR "language model agents"`.

### Q4: attacks on and compromise of LLM multi-agent systems

Boolean form:

```text
("multi-agent" OR multiagent OR "agent collaboration" OR "agent communication" OR agentic) AND ("large language model*" OR LLM*) AND (injection OR poisoning OR hijack* OR tamper* OR impersonat* OR "malicious agent*" OR compromised)
```

ACM DL form:

```text
Abstract:(("multi-agent" OR multiagent OR "agent collaboration" OR "agent communication" OR agentic) AND ("large language model*" OR LLM*) AND (injection OR poisoning OR hijack* OR tamper* OR impersonat* OR "malicious agent*" OR compromised)) OR Title:(("multi-agent" OR multiagent OR "agent collaboration" OR "agent communication" OR agentic) AND ("large language model*" OR LLM*) AND (injection OR poisoning OR hijack* OR tamper* OR impersonat* OR "malicious agent*" OR compromised)) OR Keyword:(("multi-agent" OR multiagent OR "agent collaboration" OR "agent communication" OR agentic) AND ("large language model*" OR LLM*) AND (injection OR poisoning OR hijack* OR tamper* OR impersonat* OR "malicious agent*" OR compromised))
```

Q4 is the broadest query. On IEEE Xplore it returned 382 records. If ACM DL returns more than
about 1,000 hits, export them all anyway: screening is automatic first and manual only for
records that pass the criteria.

## 3. What was run (3 December 2026)

All four queries were run on 2026-12-03 over **The ACM Guide to Computing Literature** (the exports
contain AAAI, IEEE Press and VLDB records as well as ACM ones), each twice:

* `Q<k>/wildcards.bib`: the query as written in Section 2, with wildcards.
* `Q<k>/expanded.bib`: the same query with the wildcards expanded as listed in Section 1, because
  ACM DL does not honour wildcards inside quoted phrases (Q4 with wildcards returned only 7 records).

The two exports of a query are merged and deduplicated by DOI. `counts.csv` lists the exported
records per file. The hit counts shown by ACM DL were not recorded. Two deviations from the plan
above:

* Q3 stopped at the ACM DL export limit of 1,000 records (in relevance order) in both runs, so for
  Q3 the pipeline has the most relevant records of each run rather than every hit (1,454 unique
  records after merging).
* The expanded Q1 run was exported without the date filter. Records outside 2022-2026 are removed by
  the screening (E2).

## 4. How the records entered the corpus

The ACM search is part of the publisher-library route (route 4 in the code, "library searches" in the
manuscript), together with IEEE Xplore and Elsevier. `analysis/snowball.py` (`_acm_entries`,
`libraries`) processes it as follows:

1. All BibTeX files are parsed. `@proceedings` entries (front matter of a whole volume, not a study)
   are set aside and counted (`acm_front_matter` in `audit/snowball_summary.json`).
2. Records are matched to OpenAlex by DOI, otherwise by normalized title. The ACM abstract is used
   when OpenAlex has none.
3. The automatic title and abstract criteria are applied, together with E5 for records that earlier
   routes already contain. A record found by several libraries is credited to IEEE Xplore, then
   Elsevier, then ACM DL.
4. The new records that meet the criteria are screened manually and classified with the codebook
   (`snowball/manual_screening.csv`).
5. The included studies join the seeds of the iterative snowballing (route 5). Without
   `ELSEVIER_API_KEY` the Scopus reference-list searches for studies that are not yet cached are
   skipped and counted (`scopus_ref_skipped` per iteration); `bash analysis/taxonomy_pipeline.sh
   --fetch` with the key runs them, after which new candidates may need manual screening.

Counts are in `audit/snowball_summary.json` (`libraries`, `iteration2`) and in the manuscript macros
`\NLibAcm...`.

## 5. Where the files are

```text
docs/paper/EMSE/relevant-work/ACM/
  acm-manual-queries.md   this protocol
  counts.csv              exported records per query and run
  Q1/wildcards.bib  Q1/expanded.bib
  Q2/ ...  Q3/ ...  Q4/ ...
```

PDFs were not needed: screening used titles and abstracts only.
