"""Backward and forward snowballing of the taxonomy corpus (Wohlin 2014), with every API response cached.

  python analysis/snowball.py fetch      # resolve seeds, fetch references and citations (network, cached)
  python analysis/snowball.py screen     # offline: candidates, screening, link threshold, classification

Sources: OpenAlex (open, no key; references from each seed's record, citations via cites: filters) and Scopus
(ELSEVIER_API_KEY, read from the environment and never written to disk; the cache key omits it). Scopus contributes
(i) forward snowballing by searching reference lists for each seed's title, REF("title"), which also reaches seeds
OpenAlex does not index, and (ii) a database search with the two queries translated to Scopus syntax. Scopus
abstracts and reference lists need an institutional entitlement, so abstracts come from OpenAlex by DOI.
All raw responses are stored under docs/paper/EMSE/relevant-work/snowball/cache/, so `screen` and every later step
run offline and reproducibly; only `fetch` of something not yet cached needs the network or a key.

Outputs (docs/paper/EMSE/relevant-work/audit/):
  12_seed_resolution.csv     each of the corpus studies with its resolved OpenAlex id and match quality
  13_snowball_candidates.csv every candidate reached by backward or forward snowballing, with its links to seeds
  14_snowball_screening.csv  every candidate in the window with the screening decision and the rule that made it
  15_snowball_classification.csv  every included candidate with its leaf and how the leaf was assigned
  snowball_summary.json      counts per step and the sensitivity of the result to the link threshold
"""

from __future__ import annotations

import collections
import csv
import difflib
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from corpus_tree import _norm, tree  # noqa: E402

WORK = Path("docs/paper/EMSE/relevant-work")
CACHE = WORK / "snowball" / "cache"
AUDIT = WORK / "audit"
UA = {"User-Agent": "inert-taxonomy-pipeline/1.0", "Content-Type": "application/json"}
SEARCH_DATE = "2026-11-24"
WINDOW = (2022, 2026)  # LLM-agent era up to the search date
LINK_THRESHOLD = 5     # a candidate must be cited by or cite at least this many seeds (sensitivity k=1..6 reported)
ROUTE5_LAST_ITERATION = 8  # route 5 stops here: every iteration up to 8 still added 6-23 studies, all to existing leaves
                           # (saturation of the classification, not of the literature); see the paper, Section 3.1

# ------------------------------------------------------------------------------------------------ cached HTTP
def _get(url: str, body: dict | None = None, tries: int = 8, auth: str = "",
         headers: dict | None = None) -> object:
    key = hashlib.sha256((url + json.dumps(body, sort_keys=True)).encode()).hexdigest()[:24]
    path = CACHE / f"{key}.json"
    if path.exists():
        return json.loads(path.read_text())["response"]
    if headers is not None and not headers:
        raise RuntimeError(f"not cached and ELSEVIER_API_KEY is not set: {url[:120]}")
    data = json.dumps(body).encode() if body is not None else None
    for i in range(tries):
        try:
            req = urllib.request.Request(url + auth, data=data, headers={**UA, **(headers or {})},
                                         method="POST" if body is not None else "GET")
            with urllib.request.urlopen(req, timeout=60) as r:
                resp = json.loads(r.read())
            CACHE.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"url": url, "body": body, "retrieved": time.strftime("%Y-%m-%d"),
                                        "response": resp}))
            time.sleep(0.3)
            return resp
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504):
                time.sleep(min(60, 3 * 2 ** i))
                continue
            if e.code == 404:
                return None
            raise RuntimeError(f"HTTP {e.code} on {url}: {e.read()[:300]!r}") from e
        except (urllib.error.URLError, TimeoutError):
            time.sleep(min(60, 3 * 2 ** i))
    raise RuntimeError(f"giving up on {url}")


# ------------------------------------------------------------------------------------------------ Scopus source
SCOPUS = "https://api.elsevier.com/content/search/scopus"
SC_FIELDS = "eid,dc:title,prism:doi,prism:coverDate,prism:publicationName,citedby-count,subtypeDescription"
SC_YEARS = f" AND PUBYEAR > {WINDOW[0] - 1} AND PUBYEAR < {WINDOW[1] + 1}"
SCOPUS_QUERIES = {  # the two search queries in Scopus Boolean syntax (title, abstract and keywords)
    "Q1": 'TITLE-ABS-KEY("prompt injection" AND (agent* OR "multi-agent" OR multiagent))',
    "Q2": 'TITLE-ABS-KEY((taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR '
          '"agent collaboration" OR "agent communication") AND (LLM* OR "language model*"))',
}


def _sc_headers() -> dict:
    key = os.environ.get("ELSEVIER_API_KEY")
    return {"X-ELS-APIKey": key, "Accept": "application/json"} if key else {}


def _sc_pages(query: str) -> list[dict]:
    """All records of a Scopus search (25 per page, at most 5,000); fails loudly instead of truncating."""
    out, start = [], 0
    while True:
        url = SCOPUS + "?" + urllib.parse.urlencode({"query": query, "count": 25, "start": start, "field": SC_FIELDS})
        sr = (_get(url, headers=_sc_headers()) or {}).get("search-results", {})  # type: ignore[union-attr]
        total = int(sr.get("opensearch:totalResults") or 0)
        if total > 5000:
            raise RuntimeError(f"{total} Scopus results exceed the paging limit: {query[:120]}")
        res = [e for e in sr.get("entry", []) if "error" not in e]
        out += res
        start += 25
        if start >= total or not res:
            return out


def _sc_work(e: dict) -> dict:
    return {"eid": e.get("eid", ""), "title": e.get("dc:title") or "", "doi": (e.get("prism:doi") or "").lower(),
            "year": int((e.get("prism:coverDate") or "0")[:4] or 0), "venue": e.get("prism:publicationName") or "",
            "abstract": "", "type": e.get("subtypeDescription") or "", "scopus_cited_by": e.get("citedby-count")}


def _ref_phrase(title: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r'["{}\\]', " ", title)).strip()


# ------------------------------------------------------------------------------------------------ route 4: publisher libraries
# IEEE Xplore (IEEE_API_KEY) and Elsevier (ELSEVIER_API_KEY). The ScienceDirect Search API needs an institutional
# entitlement that our key lacks, so Elsevier content is searched in Scopus restricted to PUBLISHER(elsevier), which
# covers the Elsevier journals and proceedings indexed there. Q1 and Q2 are the queries of routes 1 and 3; Q3 names the
# attack forms of the channels (Section 3.3) and Q4 targets attacks on LLM multi-agent systems (criterion I1b) without
# requiring the term "prompt injection", which publisher venues use less often than preprints do.
DL_SEARCH_DATE = "2026-12-02"
IEEE = "https://ieeexploreapi.ieee.org/api/v1/search/articles"
DL_QUERIES = {
    "Q1": '("prompt injection") AND (agent* OR "multi-agent" OR multiagent)',
    "Q2": '(taxonom* OR channel* OR protocol*) AND (injection OR attack*) AND ("multi-agent" OR "agent collaboration" OR '
          '"agent communication") AND (LLM* OR "language model*")',
    "Q3": '("prompt injection" OR "indirect injection" OR "tool poisoning" OR "memory poisoning" OR "message tampering" OR '
          '"agent hijacking" OR "goal hijacking" OR "agent-in-the-middle") AND ("LLM agent*" OR "language model agent*" OR '
          '"multi-agent" OR agentic OR "model context protocol" OR "tool-augmented" OR "tool use")',
    "Q4": '("multi-agent" OR multiagent OR "agent collaboration" OR "agent communication" OR agentic) AND ("large language '
          'model*" OR LLM*) AND (injection OR poisoning OR hijack* OR tamper* OR impersonat* OR "malicious agent*" OR '
          'compromised)',
}
ELS_QUERIES = {q: f"TITLE-ABS-KEY({v}) AND PUBLISHER(elsevier)" for q, v in DL_QUERIES.items()}
ELS_QUERIES["Q1"] = SCOPUS_QUERIES["Q1"] + " AND PUBLISHER(elsevier)"


def _ieee_auth() -> str:
    key = os.environ.get("IEEE_API_KEY")
    return f"&apikey={key}" if key else ""


def _ieee_pages(query: str) -> list[dict]:
    out, start = [], 1
    while True:
        url = IEEE + "?" + urllib.parse.urlencode({"querytext": query, "start_year": WINDOW[0], "end_year": WINDOW[1],
                                                   "max_records": 200, "start_record": start})
        auth = _ieee_auth()
        r = _get(url, auth=auth, headers=None if auth else {}) or {}
        arts = r.get("articles", [])  # type: ignore[union-attr]
        out += arts
        start += 200
        if start > int(r.get("total_records") or 0) or not arts:  # type: ignore[union-attr]
            return out


def _ieee_work(a: dict) -> dict:
    return {"title": re.sub(r"<[^>]+>", "", a.get("title") or ""), "doi": (a.get("doi") or "").lower(),
            "year": int(a.get("publication_year") or 0), "venue": a.get("publication_title") or "",
            "abstract": re.sub(r"<[^>]+>", "", a.get("abstract") or ""), "type": a.get("content_type") or ""}


# ACM Digital Library: no API, so Q1-Q4 were run by hand on 2026-12-03 over the ACM Guide to Computing Literature and
# exported as BibTeX (protocol and counts in ACM/). Each query was run twice, as written and with the wildcards expanded
# (ACM DL ignores wildcards inside quoted phrases), and the two exports are merged. Q3 hit the export limit of 1,000
# records in both runs. Proceedings front matter (@proceedings, a whole volume rather than a study) is set aside.
ACM_DIR = WORK / "ACM"
ACM_SEARCH_DATE = "2026-12-03"
ACM_EXPORTS = ("wildcards", "expanded")


def _bib_field(entry: str, name: str) -> str:
    m = re.search(r"\n" + name + r"\s*=\s*\{(.*?)\},?\n", entry, re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else ""


def _acm_entries(query: str) -> tuple[list[dict], int]:
    """Records of one ACM query (both exports) and the number of front-matter entries set aside."""
    out, front = [], 0
    for variant in ACM_EXPORTS:
        text = (ACM_DIR / query / f"{variant}.bib").read_text(encoding="utf-8")
        for entry in re.split(r"\n(?=@)", text):
            m = re.match(r"@([\w-]+)\{([^,]+),", entry)
            if not m:
                continue
            if m.group(1).lower() == "proceedings":
                front += 1
                continue
            year = _bib_field(entry, "year")
            out.append({"title": _bib_field(entry, "title"), "doi": (_bib_field(entry, "doi") or m.group(2)).lower(),
                        "year": int(year) if year.isdigit() else 0,
                        "venue": _bib_field(entry, "booktitle") or _bib_field(entry, "journal"),
                        "abstract": _bib_field(entry, "abstract"), "type": m.group(1).lower()})
    return out, front


def libraries(seeds: list[dict], meta: dict[str, dict]) -> tuple[dict[str, set[str]], dict]:
    """Search hits of route 4 (record id -> {"IEEE Q1", "Elsevier Q3", "ACM Q2", ...}), keyed like the other
    candidates: an OpenAlex id where the DOI or normalized title matches, else ieee:<article number>, scopus:<eid> or
    acm:<doi>."""
    recs: dict[str, dict] = {}
    hits: dict[str, set[str]] = collections.defaultdict(set)
    per_query: dict[str, int] = {}
    acm_front = 0
    for q in DL_QUERIES:
        rows, front = _acm_entries(q)
        acm_front += front
        per_query[f"ACM {q}"] = len({r["doi"] for r in rows})
        for r in rows:
            rid = f"acm:{r['doi']}"
            recs[rid] = r
            hits[rid].add(f"ACM {q}")
    for q, query in DL_QUERIES.items():
        rows = _ieee_pages(query)
        per_query[f"IEEE {q}"] = len(rows)
        for a in rows:
            rid = f"ieee:{a.get('article_number')}"
            recs[rid] = _ieee_work(a)
            hits[rid].add(f"IEEE {q}")
    for q, query in ELS_QUERIES.items():
        rows = _sc_pages(query + SC_YEARS)
        per_query[f"Elsevier {q}"] = len(rows)
        for e in rows:
            rid = f"scopus:{e['eid']}"
            recs[rid] = _sc_work(e)
            hits[rid].add(f"Elsevier {q}")
    lib_keys = ("scopus:", "ieee:", "acm:")
    by_doi = {m["doi"].lower(): k for k, m in meta.items() if m.get("doi") and not k.startswith(lib_keys)}
    by_title = {_norm(m["title"]): k for k, m in meta.items() if m.get("title") and not k.startswith(lib_keys)}
    for s in seeds:
        if s["paperId"]:
            w = s["work"]
            by_doi.setdefault((w.get("doi") or "").replace("https://doi.org/", "").lower(), s["paperId"])
            by_title.setdefault(_norm(w.get("display_name") or ""), s["paperId"])
    def lookup(keys: tuple[str, ...]) -> None:  # OpenAlex by DOI, one batch list per source (keeps the cache stable)
        todo = sorted({r["doi"] for rid, r in recs.items() if rid.startswith(keys)
                       and r["doi"] and r["doi"] not in by_doi and _norm(r["title"]) not in by_title
                       and not re.search(r"[,|\s]", r["doi"])})
        for k in range(0, len(todo), 25):
            q = urllib.parse.quote("|".join(todo[k:k + 25]), safe="|/:")
            for w in _oa(f"/works?filter=doi:{q}&per-page=25&select={OA_META}").get("results", []):
                wid = w["id"].rsplit("/", 1)[-1]
                meta.setdefault(wid, _work(w))
                by_doi[(w.get("doi") or "").replace("https://doi.org/", "").lower()] = wid
    lookup(("ieee:", "scopus:"))
    lookup(("acm:",))
    out: dict[str, set[str]] = collections.defaultdict(set)
    abstracts: dict[str, str] = {}
    mapped = 0
    for rid, r in recs.items():
        wid = (by_doi.get(r["doi"]) if r["doi"] else None) or by_title.get(_norm(r["title"]))
        if wid:
            mapped += 1
            if r["abstract"]:
                abstracts.setdefault(wid, r["abstract"])  # library abstracts, used only for records new in route 4
        else:
            wid = rid
            meta[wid] = {k: r[k] for k in ("title", "year", "venue", "doi", "abstract", "type")} | {"paperId": wid}
        out[wid] |= hits[rid]
    return out, {"abstracts": abstracts, "per_query": per_query, "records": len(recs),
                 "records_ieee": sum(k.startswith("ieee:") for k in recs),
                 "records_elsevier": sum(k.startswith("scopus:") for k in recs),
                 "records_acm": sum(k.startswith("acm:") for k in recs), "acm_front_matter": acm_front,
                 "records_acm_in_window": sum(k.startswith("acm:") and WINDOW[0] <= r["year"] <= WINDOW[1]
                                              for k, r in recs.items()),
                 "mapped_to_openalex": mapped, "unique": len(out)}


def iteration2(dl_seed_ids: list[str], dl_seed_titles: dict[str, str], known: set[str]
               ) -> tuple[dict[str, set[str]], dict[str, dict], dict]:
    """Route 5: backward and forward snowballing of the studies included by route 4 (Wohlin's second iteration).
    Returns candidate -> {route-4 seeds it is linked to}, metadata of the candidates and counts."""
    links: dict[str, set[str]] = collections.defaultdict(set)
    meta: dict[str, dict] = {}
    oa_ids = sorted(i for i in dl_seed_ids if not i.startswith(("ieee:", "scopus:", "acm:")))
    for k in range(0, len(oa_ids), 25):
        r = _oa(f"/works?filter=openalex:{'|'.join(oa_ids[k:k + 25])}&per-page=25&select={OA_SELECT}")
        for w in r.get("results", []):
            sid = w["id"].rsplit("/", 1)[-1]
            for ref in w.get("referenced_works") or []:
                links[ref.rsplit("/", 1)[-1]].add(sid)
    n_back = len(links)
    for k in range(0, len(oa_ids), 25):
        chunk = oa_ids[k:k + 25]
        for w in _oa_pages(f"/works?filter=cites:{'|'.join(chunk)},publication_year:{WINDOW[0]}-{WINDOW[1]}"
                           f"&select={OA_META},referenced_works"):
            wid = w["id"].rsplit("/", 1)[-1]
            meta[wid] = _work(w)
            for ref in w.get("referenced_works") or []:
                rid = ref.rsplit("/", 1)[-1]
                if rid in chunk:
                    links[wid].add(rid)
    sc_cites: dict[str, set[str]] = collections.defaultdict(set)
    sc_recs: dict[str, dict] = {}
    sc_skipped = 0
    for sid in sorted(dl_seed_ids):  # Scopus reference-list search, as in route 2 (reaches records OpenAlex misses)
        try:
            rows = _sc_pages(f'REF("{_ref_phrase(dl_seed_titles[sid])}")' + SC_YEARS)
        except RuntimeError as e:  # not cached and no ELSEVIER_API_KEY: counted and reported, filled in by --fetch
            if "ELSEVIER_API_KEY" not in str(e):
                raise
            sc_skipped += 1
            continue
        for e in rows:
            sc_recs[e["eid"]] = _sc_work(e)
            sc_cites[e["eid"]].add(sid)
    missing = sorted(p for p in links if p not in meta)
    meta.update(metadata(missing))
    by_doi = {m["doi"].lower(): k for k, m in meta.items() if m.get("doi")}
    by_title = {_norm(m["title"]): k for k, m in meta.items() if m.get("title")}
    for eid, ks in sc_cites.items():
        r = sc_recs[eid]
        wid = (by_doi.get(r["doi"]) if r["doi"] else None) or by_title.get(_norm(r["title"]))
        if not wid:
            wid = f"scopus:{eid}"
            meta[wid] = {k: r[k] for k in ("title", "year", "venue", "doi", "abstract", "type")} | {"paperId": wid}
        links[wid] |= ks
    for p in list(links):
        if p in known or p in dl_seed_ids:
            del links[p]
    return links, meta, {"seeds": len(dl_seed_ids), "seeds_in_openalex": len(oa_ids), "backward_candidates": n_back,
                         "scopus_citing_records": len(sc_cites), "scopus_ref_skipped": sc_skipped}


# ------------------------------------------------------------------------------------------------ OpenAlex source
OA = "https://api.openalex.org"
OA_SELECT = "id,doi,display_name,publication_year,referenced_works,cited_by_count,type,primary_location"
OA_META = "id,doi,display_name,publication_year,type,primary_location,abstract_inverted_index"


def _abstract(inv: dict | None) -> str:
    if not inv:
        return ""
    pos = sorted((i, w) for w, idx in inv.items() for i in idx)
    return " ".join(w for _, w in pos)


def _oa(path: str) -> dict:
    key = os.environ.get("OPENALEX_API_KEY")  # optional; never written to disk (the cache key omits it)
    r = _get(OA + path, auth=f"&api_key={key}" if key else "")
    return r or {"results": [], "meta": {}}


def _oa_pages(path: str) -> list[dict]:
    """Page-number paging (allowed without a key up to 10,000 results); fails loudly instead of truncating."""
    out, page = [], 1
    while True:
        r = _oa(f"{path}&per-page=200&page={page}")
        res = r.get("results", [])
        out += res
        count = (r.get("meta") or {}).get("count", 0)
        if count > 10_000:
            raise RuntimeError(f"{count} results exceed the page-paging limit; split the query: {path[:120]}")
        if len(out) >= count or not res:
            return out
        page += 1


def _work(w: dict) -> dict:
    src = ((w.get("primary_location") or {}).get("source") or {})
    return {"paperId": w["id"].rsplit("/", 1)[-1], "title": w.get("display_name") or "",
            "year": w.get("publication_year"), "venue": src.get("display_name") or "",
            "doi": (w.get("doi") or "").replace("https://doi.org/", ""),
            "abstract": _abstract(w.get("abstract_inverted_index")), "type": w.get("type") or ""}


# ------------------------------------------------------------------------------------------------ seeds
def corpus() -> list[dict]:
    """The included studies with title and URL from the raw search exports."""
    rows = list(csv.DictReader((AUDIT / "03_screening.csv").open()))
    recs = {_norm(r["title"]): r for r in csv.DictReader((AUDIT / "01_search_records.csv").open())}
    out = []
    for r in rows:
        if r["decision"] == "include":
            rec = recs.get(_norm(r["title"]), {})
            out.append({"key": r["bibkey"], "title": r["title"], "year": r["year"], "url": rec.get("url", "")})
    return out


DOI_OVERRIDES = {  # seeds whose exported URL is a landing page without a DOI (checked by hand)
    "greshake2023indirect": "10.1145/3605764.3623985",
}


def seed_doi(url: str) -> str | None:
    m = re.search(r"arxiv\.org/(?:pdf|abs)/(\d{4}\.\d{4,5})", url)
    if m:
        return f"10.48550/arxiv.{m.group(1)}"
    m = re.search(r"doi\.org/(10\.[^\s]+)", url)
    return m.group(1).lower() if m else None


def resolve(seeds: list[dict]) -> list[dict]:
    dois = {s["key"]: DOI_OVERRIDES.get(s["key"]) or seed_doi(s["url"]) for s in seeds}
    by_doi: dict[str, dict] = {}
    wanted = sorted({d for d in dois.values() if d})
    for k in range(0, len(wanted), 50):
        r = _oa(f"/works?filter=doi:{'|'.join(wanted[k:k + 50])}&per-page=50&select={OA_SELECT}")
        for w in r.get("results", []):
            by_doi[(w.get("doi") or "").replace("https://doi.org/", "").lower()] = w
    out = []
    for s in seeds:
        w, how = by_doi.get(dois[s["key"]] or ""), "doi"
        if not w or _sim(w.get("display_name", ""), s["title"]) < 0.85:
            q = urllib.request.quote(re.sub(r"[^\w\s-]", " ", s["title"])[:250])
            r = _oa(f"/works?filter=title.search:{q}&per-page=5&select={OA_SELECT}")
            best = max(r.get("results", []), key=lambda x: _sim(x.get("display_name", ""), s["title"]), default=None)
            if best and _sim(best.get("display_name", ""), s["title"]) >= 0.85:
                w, how = best, "title search"
            else:
                w, how = (w if w else None), ("doi, title differs" if w else "unresolved")
        out.append({**s, "paperId": (w or {}).get("id", "").rsplit("/", 1)[-1], "work": w or {},
                    "s2_title": (w or {}).get("display_name", ""), "how": how,
                    "similarity": round(_sim((w or {}).get("display_name", ""), s["title"]), 3)})
    return out


def _sim(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, _norm(a), _norm(b)).ratio()


def backward(seeds: list[dict]) -> dict[str, set[str]]:
    back = collections.defaultdict(set)
    for s in seeds:
        for ref in (s["work"] or {}).get("referenced_works") or []:
            back[ref.rsplit("/", 1)[-1]].add(s["key"])
    return back


def forward(seeds: list[dict]) -> tuple[dict[str, set[str]], dict[str, dict]]:
    fwd, meta = collections.defaultdict(set), {}
    ids = {s["paperId"]: s["key"] for s in seeds if s["paperId"]}
    keys = sorted(ids)
    for k in range(0, len(keys), 25):  # longer OR-lists exceed the URL limit
        chunk = keys[k:k + 25]
        for w in _oa_pages(f"/works?filter=cites:{'|'.join(chunk)},publication_year:{WINDOW[0]}-{WINDOW[1]}"
                           f"&select={OA_META},referenced_works"):
            wid = w["id"].rsplit("/", 1)[-1]
            meta[wid] = _work(w)
            for ref in w.get("referenced_works") or []:
                rid = ref.rsplit("/", 1)[-1]
                if rid in ids:
                    fwd[wid].add(ids[rid])
    return fwd, meta


def metadata(ids: list[str]) -> dict[str, dict]:
    out = {}
    for k in range(0, len(ids), 25):
        r = _oa(f"/works?filter=openalex:{'|'.join(ids[k:k + 25])}&per-page=25&select={OA_META}")
        for w in r.get("results", []):
            out[w["id"].rsplit("/", 1)[-1]] = _work(w)
    return out


def scopus(seeds: list[dict], meta: dict[str, dict]) -> tuple[dict[str, set[str]], dict[str, set[str]], dict]:
    """Forward links (citing work -> seeds) and search hits (record -> queries) from Scopus, keyed like OpenAlex
    candidates. Scopus records are mapped to OpenAlex works by DOI, else by normalized title; the rest are kept as
    Scopus-only records (key scopus:<eid>, no abstract)."""
    recs: dict[str, dict] = {}
    cites: dict[str, set[str]] = collections.defaultdict(set)
    hits: dict[str, set[str]] = collections.defaultdict(set)
    per_seed = {}
    for s in seeds:
        rows = _sc_pages(f'REF("{_ref_phrase(s["title"])}")' + SC_YEARS)
        per_seed[s["key"]] = len(rows)
        for e in rows:
            recs[e["eid"]] = _sc_work(e)
            cites[e["eid"]].add(s["key"])
    for q, query in SCOPUS_QUERIES.items():
        for e in _sc_pages(query + SC_YEARS):
            recs[e["eid"]] = _sc_work(e)
            hits[e["eid"]].add(q)
    # map to OpenAlex: known works first, then a DOI lookup for the rest
    by_doi = {m["doi"].lower(): k for k, m in meta.items() if m.get("doi")}
    by_title = {_norm(m["title"]): k for k, m in meta.items() if m.get("title")}
    for s in seeds:
        if s["paperId"]:
            w = s["work"]
            by_doi.setdefault((w.get("doi") or "").replace("https://doi.org/", "").lower(), s["paperId"])
            by_title.setdefault(_norm(w.get("display_name") or ""), s["paperId"])
    todo = sorted({r["doi"] for r in recs.values()
                   if r["doi"] and r["doi"] not in by_doi and _norm(r["title"]) not in by_title
                   and not re.search(r"[,|\s]", r["doi"])})
    for k in range(0, len(todo), 25):
        q = urllib.parse.quote("|".join(todo[k:k + 25]), safe="|/:")
        for w in _oa(f"/works?filter=doi:{q}&per-page=25&select={OA_META}").get("results", []):
            wid = w["id"].rsplit("/", 1)[-1]
            meta.setdefault(wid, _work(w))
            by_doi[(w.get("doi") or "").replace("https://doi.org/", "").lower()] = wid
    ident = {}
    for eid, r in recs.items():
        wid = by_doi.get(r["doi"]) if r["doi"] else None
        wid = wid or by_title.get(_norm(r["title"]))
        if not wid:
            wid = f"scopus:{eid}"
            meta[wid] = {k: r[k] for k in ("title", "year", "venue", "doi", "abstract", "type")} | {"paperId": wid}
        ident[eid] = wid
    fwd, srch = collections.defaultdict(set), collections.defaultdict(set)
    for eid, ks in cites.items():
        fwd[ident[eid]] |= ks
    for eid, qs in hits.items():
        srch[ident[eid]] |= qs
    stats = {"citing_records": len(cites), "search_records": {q: sum(q in v for v in hits.values())
                                                              for q in SCOPUS_QUERIES},
             "records": len(recs), "mapped_to_openalex": sum(not v.startswith("scopus:") for v in ident.values()),
             "citing_per_seed": per_seed}
    return fwd, srch, stats


# ------------------------------------------------------------------------------------------------ screening
PI = re.compile(r"prompt[- ]injection|injection attack|indirect injection|instruction injection", re.I)
MULTI = re.compile(r"multi-agent|multiagent|\bMAS\b|agent collaboration|collaborat\w* agents|inter-agent|agent-to-agent"
                   r"|agent communication|agent societ|agent network|swarm|multiple (?:LLM )?agents", re.I)
ATTACK = re.compile(r"attack|adversar|malicious|secur|defen[cs]|threat|poison|hijack|tamper|compromis|exploit"
                    r"|red[- ]team|byzantine|backdoor|jailbreak", re.I)
AGENTIC = re.compile(r"\bagent|agentic|\btool|LLM-integrated|plugin|application|assistant|\bMCP\b|workflow", re.I)
AGENT = re.compile(r"\bagent|multi-agent|agentic|\bLLM-based (?:system|application)|tool[- ](?:use|call|integrated|augmented)"
                   r"|\bMCP\b|model context protocol|orchestrat", re.I)
SEC = re.compile(r"attack|adversar|jailbreak|secur|defen[cs]|threat|malicious|poison|hijack|leak|red[- ]team|exploit"
                 r"|privacy|safety|trust|vulnerab|guard|robust", re.I)
LLM = re.compile(r"\bLLM|language model|GPT|foundation model|generative AI|\bAI agent", re.I)
OFF_TOPIC = re.compile(r"reinforcement learning agent|multi-agent reinforcement|robot (?:swarm|navigation)|"
                       r"autonomous vehicle|smart grid|blockchain consensus", re.I)


def screen(c: dict) -> tuple[str, str]:
    text = f"{c.get('title') or ''} {c.get('abstract') or ''}"
    y = c.get("year")
    if not y or not (WINDOW[0] <= y <= WINDOW[1]):
        return "exclude", "E2 outside the 2022-2026 window"
    if not LLM.search(text) and not PI.search(text):
        return "exclude", "E3 not about LLMs or LLM-based systems"
    if OFF_TOPIC.search(text) and not PI.search(text):
        return "exclude", "E3 agents in a non-LLM sense"
    if PI.search(text):
        if AGENTIC.search(text):
            return "include", "I1a prompt injection in agentic or tool-using systems"
        return "exclude", "E1c prompt injection outside agentic or tool-using systems"
    if MULTI.search(text) and ATTACK.search(text):
        return "include", "I1b attacks on or security of LLM multi-agent systems"
    if AGENT.search(text) and SEC.search(text):
        return "exclude", "E1b single-agent safety or security without injection"
    return "exclude", "E1 no injection or multi-agent security focus"


# ------------------------------------------------------------------------------------------------ classification
TYPE_CUES = [  # contribution type, tested in this order on the title, then on the abstract
    ("survey", r"survey|review|\bSoK\b|systemati[sz]ation|taxonom|landscape|overview|roadmap|position paper|"
               r"open (?:problems|challenges)|perspective|primer"),
    ("evaluation", r"benchmark|evaluat|arena|competition|testbed|toolkit|dataset|red[- ]team|measur|assess|"
                   r"empirical (?:study|analysis)|systematically analy"),
    ("defense", r"defen(?:[cs]|d)|mitigat|protect|secur(?:e|ing)\b|shield|guard|safeguard|robust|resist|detect|"
                r"immun|harden|prevent|counter|isolat|sanitiz|filter|firewall|verif|by design|architecture for"),
    ("attack", r"attack|exploit|hijack|inject|poison|jailbreak|threat|vulnerab|risk|malicious|leak|break|abus|"
               r"compromis|manipulat|backdoor|trojan|contagio|infect|steal|spoof|impersonat|tamper|trick|evad|"
               r"understanding|characteri[sz]|trust boundar"),
]
LEAF_CUES = {  # within a contribution type, first matching leaf wins (title first, then abstract)
    "survey": [("Injection and protocol taxonomies", r"taxonom|\bSoK\b|systemati[sz]ation|categori|protocol|"
                                                     r"prompt injection"),
               ("Agent architectures and security", r".")],
    "evaluation": [("Multi-agent evaluation", r"multi-agent|multiagent|\bMAS\b|agent collaboration"),
                   ("Agent tasks and competitions", r"agent|tool|web|competition|environment|computer[- ]use"),
                   ("Prompt and model evaluation", r".")],
    "defense": [("Collaborative defenses", r"multi-agent defen|agents? (?:to )?defen|guard agent|sentinel|debate|"
                                           r"consensus|byzantine|graph neural|\bGNN\b|multi-agent (?:framework|system)"
                                           r" (?:for|to) (?:defen|detect|protect)"),
                ("Signals and monitoring", r"detect|monitor|anomal|activation|latent|manifold|attention|embedding|"
                                           r"classif|forensic|trac(?:e|ing)|signal|audit"),
                ("Identity and access control", r"identity|access control|authori[sz]|authenticat|zero[- ]trust|"
                                                r"registry|credential|privilege|permission|blockchain"),
                ("Tool and execution boundaries", r"sandbox|runtime|execution|compile|isolat|harness|tool[- ]call|"
                                                  r"container|firewall"),
                ("Planning and information flow", r"information[- ]flow|taint|plan|control[- ]flow|integrity|formal|"
                                                  r"by design|architect|pattern|data[- ]flow|provenance|program"),
                ("Prompt and model defenses", r"fine-tun|distill|train|align|preference|instruction hierarch|begging|"
                                              r"spotlight|delimit|guard model|shield|prompt(?:ing)? (?:defen|engineer)"),
                ("Prompt and model defenses", r".")],
    "attack": [("Topology and propagation", r"topolog|cascade|network structure|society|societies|swarm|scale"),
               ("Roles and trust boundaries", r"trust boundar|who (?:speaks|acts)|authori[sz]|role|authority|"
                                              r"security tax|delegat"),
               ("Peer influence and composition", r"multi-agent|multiagent|\bMAS\b|inter-agent|agent-to-agent|"
                                                  r"infect|spread|contagio|propagat|communication|collu|byzantine|"
                                                  r"conjunctive|planning-phase|message"),
               ("State and discovery", r"memory|retriev|\bRAG\b|knowledge base|tool selection|registr|discover|"
                                       r"\bMCP\b|model context protocol|tool description|marketplace|skill"),
               ("Execution and disclosure", r"exfiltrat|leak|disclos|privacy|code execution|remote code|"
                                            r"privilege escalation|data|unauthori[sz]ed"),
               ("Shared and deployed workflows", r"real-world|deploy|case study|software development|enterprise|"
                                                 r"framework|workflow|cloud"),
               ("Content and interpretation", r".")],
}


def classify(c: dict) -> tuple[str, float, str]:
    """Hierarchical codebook decision: contribution type, then leaf. Returns leaf, confidence and path."""
    title, abstract = c.get("title") or "", c.get("abstract") or ""
    ctype, src = None, ""
    for field, text in (("title", title), ("abstract", abstract)):
        for t, rx in TYPE_CUES:
            if re.search(rx, text, re.I):
                ctype, src = t, field
                break
        if ctype:
            break
    if not ctype:
        ctype, src = "attack", "default"
    for field, text in (("title", title), ("abstract", abstract)):
        for leaf, rx in LEAF_CUES[ctype]:
            if rx != "." and re.search(rx, text, re.I):
                conf = 1.0 if (src == "title" and field == "title") else 0.5
                return leaf, conf, f"type {ctype} ({src}); leaf cue ({field})"
    leaf = LEAF_CUES[ctype][-1][0]
    return leaf, 0.25, f"type {ctype} ({src}); default leaf"


# ------------------------------------------------------------------------------------------------ commands
def collect() -> tuple[list[dict], dict, dict, dict, dict, dict, dict, dict, dict]:
    seeds = resolve(corpus())
    back = backward(seeds)
    fwd, meta = forward(seeds)
    seed_ids = {s["paperId"] for s in seeds if s["paperId"]}
    missing = sorted(p for p in back if p not in meta and p not in seed_ids)
    meta.update(metadata(missing))
    sc_fwd, sc_search, sc_stats = scopus(seeds, meta)
    dl_hits, dl_stats = libraries(seeds, meta)
    return seeds, back, fwd, meta, sc_fwd, sc_search, sc_stats, dl_hits, dl_stats


def fetch() -> None:
    seeds, back, fwd, meta, sc_fwd, sc_search, st, dl_hits, dl_st = collect()
    print("route 4:", json.dumps(dl_st))
    print("resolved", sum(bool(s["paperId"]) for s in seeds), "of", len(seeds), "| backward", len(back),
          "| forward (OpenAlex)", len(fwd), "| forward (Scopus)", len(sc_fwd), "| Scopus search", len(sc_search),
          "| metadata", len(meta))


LIB_VIA = ("IEEE Xplore search", "Elsevier search", "ACM DL search")


def _lib_via(dl: str) -> str:
    """Library a route-4 record is credited to: IEEE Xplore, then Elsevier, then ACM DL (the order they were searched)."""
    return LIB_VIA[0] if "IEEE" in dl else LIB_VIA[1] if "Elsevier" in dl else LIB_VIA[2]


def run_screen() -> dict:
    seeds, back, fwd_oa, meta, sc_fwd, sc_search, sc_stats, dl_hits, dl_stats = collect()
    fwd = collections.defaultdict(set, {k: set(v) for k, v in fwd_oa.items()})
    for k, v in sc_fwd.items():
        fwd[k] |= v
    with (AUDIT / "12_seed_resolution.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["bibkey", "title", "openalex_id", "resolved_by", "title_similarity", "references",
                    "cited_by_count", "scopus_citing_records"])
        w.writerows([[s["key"], s["title"], s["paperId"], s["how"], s["similarity"],
                      len((s["work"] or {}).get("referenced_works") or []), (s["work"] or {}).get("cited_by_count", ""),
                      sc_stats["citing_per_seed"].get(s["key"], 0)]
                     for s in seeds])
    seed_ids = {s["paperId"] for s in seeds if s["paperId"]}
    seed_titles = {_norm(s["title"]) for s in seeds}
    cands = sorted(p for p in set(back) | set(fwd) | set(sc_search)
                   if p not in seed_ids and p in meta and _norm(meta[p]["title"]) not in seed_titles)
    n_cands_route23 = len(cands)
    route23 = set(cands)
    dl_abs = dl_stats.pop("abstracts")
    for p in dl_hits:  # a record only route 4 found is screened with the library's abstract if OpenAlex has none
        if p not in route23 and p in meta and not meta[p].get("abstract") and dl_abs.get(p):
            meta[p] = {**meta[p], "abstract": dl_abs[p]}  # routes 2 and 3, as published; route 4 records are added below
    dl_seed_dupes = sorted(p for p in dl_hits if p in seed_ids or _norm(meta.get(p, {}).get("title", "")) in seed_titles)
    cands = sorted(set(cands) | {p for p in dl_hits if p not in seed_ids and p in meta
                                 and _norm(meta[p]["title"]) not in seed_titles})
    rows, screened = [], []
    for p in cands:
        m = meta[p]
        nlinks = len(back[p] | fwd[p])
        srch = "+".join(sorted(sc_search.get(p, ())))
        dl = "+".join(sorted(dl_hits.get(p, ())))
        rows.append([p, m["title"], m["year"], len(back[p]), len(fwd_oa.get(p, ())), len(sc_fwd.get(p, ())),
                     nlinks, srch, dl])
        dec, why = screen(m)
        rule = dec
        via = "Scopus search" if srch and nlinks < LINK_THRESHOLD else "snowballing"
        if dec == "include" and srch:
            why += f" (Scopus search {srch})"
        elif dec == "include" and nlinks >= LINK_THRESHOLD:
            pass
        elif dec == "include" and dl:
            via = _lib_via(dl)
            why += f" ({dl})"
        elif dec == "include":
            dec, why = "exclude", f"E4 linked to fewer than {LINK_THRESHOLD} seeds ({why.split(' ', 1)[0]} met)"
        elif not srch and nlinks < LINK_THRESHOLD and dl:
            via = _lib_via(dl)
        screened.append({"id": p, "title": m["title"], "year": m["year"], "venue": m["venue"], "doi": m["doi"],
                         "links": nlinks, "backward": len(back[p]), "forward": len(fwd[p]), "rule": rule,
                         "search": srch, "dl": dl, "via": via,
                         "decision": dec, "criterion": why, "abstract": m["abstract"]})
    with (AUDIT / "13_snowball_candidates.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "title", "year", "cited_by_n_seeds", "cites_n_seeds_openalex", "cites_n_seeds_scopus",
                    "linked_seeds", "scopus_search_hit", "library_search_hit"])
        w.writerows(rows)
    with (AUDIT / "14_snowball_screening.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "title", "year", "venue", "doi", "linked_seeds", "backward_links",
                    "forward_links", "scopus_search_hit", "library_search_hit", "title_abstract_rule", "decision",
                    "criterion", "has_abstract"])
        w.writerows([[s["id"], s["title"], s["year"], s["venue"], s["doi"], s["links"], s["backward"],
                      s["forward"], s["search"], s["dl"], s["rule"], s["decision"], s["criterion"],
                      "yes" if s["abstract"] else "no"]
                     for s in screened])
    # stage 2: manual screening and classification of the rule-included candidates (coding spec, see README)
    manual = {r["openalex_id"]: r for r in csv.DictReader((WORK / "snowball" / "manual_screening.csv").open())}
    by_id_pre = {s["id"]: s for s in screened}
    seed_norm = [_norm(s["title"]) for s in seeds]
    for sc in screened:
        if sc["decision"] != "include":
            continue
        near = max((difflib.SequenceMatcher(None, _norm(sc["title"]), t).ratio() for t in seed_norm), default=0)
        if near >= 0.8:
            sc["decision"], sc["criterion"] = "exclude", "E5 already in the corpus under a variant title"
            continue
        m = manual.get(sc["id"])
        if m is None:
            sc["decision"], sc["criterion"] = "pending", "awaiting manual screening"
        elif m["decision"] == "exclude":
            sc["decision"], sc["criterion"] = "exclude", m["reason_if_excluded"] + " (manual)"
        else:
            sc["leaf"] = m["leaf"]
    # route 5: backward and forward snowballing of the route-4 studies, iterated until an iteration includes nothing new
    dl_inc = [s for s in screened if s["decision"] == "include" and s["via"] in LIB_VIA]
    known = seed_ids | {s["id"] for s in screened if s["decision"] == "include"}
    acc: dict[str, set[str]] = collections.defaultdict(set)  # candidate -> route-4/5 seeds it is linked to
    rows5: dict[str, dict] = {}
    frontier, iteration, it_stats = dl_inc, 2, []
    while frontier and iteration <= ROUTE5_LAST_ITERATION:
        links, meta2, st = iteration2([s["id"] for s in frontier], {s["id"]: s["title"] for s in frontier}, known)
        for q, ks in links.items():
            acc[q] |= ks
        newly = []
        for p in sorted(links):
            if p in known or (p in rows5 and rows5[p]["decision"] in ("include", "pending")):
                continue
            m = meta2.get(p) or meta.get(p) or (rows5.get(p) or {}).get("_meta")
            if not m or _norm(m["title"]) in seed_titles:
                continue
            old = by_id_pre.get(p)
            if old and old["rule"] == "include" and not old["criterion"].startswith("E4"):
                continue  # already decided by routes 2-4
            total = (old["links"] if old else 0) + len(acc[p])
            dec, why = screen(m)
            rule = dec
            if dec == "include" and total < LINK_THRESHOLD:
                dec, why = "exclude", f"E4 linked to fewer than {LINK_THRESHOLD} seeds ({why.split(' ', 1)[0]} met)"
            if dec == "include":
                near = max((difflib.SequenceMatcher(None, _norm(m["title"]), t).ratio() for t in seed_norm), default=0)
                mm = manual.get(p)
                if near >= 0.8:
                    dec, why = "exclude", "E5 already in the corpus under a variant title"
                elif mm is None:
                    dec, why = "pending", "awaiting manual screening"
                elif mm["decision"] == "exclude":
                    dec, why = "exclude", mm["reason_if_excluded"] + " (manual)"
            rows5[p] = {"id": p, "title": m["title"], "year": m["year"], "venue": m.get("venue", ""),
                        "doi": m.get("doi", ""), "links": total, "links_route4": len(acc[p]), "rule": rule,
                        "decision": dec, "criterion": why, "abstract": m.get("abstract", ""), "_meta": m,
                        "iteration": iteration, "via": "snowballing of route 4",
                        "leaf": (manual.get(p) or {}).get("leaf", "")}
            if dec == "include":
                newly.append(rows5[p])
        it_stats.append({"iteration": iteration, **st, "candidates": len(links),
                         "included": len(newly), "pending": sum(r["decision"] == "pending" for r in rows5.values()
                                                                 if r["iteration"] == iteration)})
        known |= {r["id"] for r in newly}
        frontier = newly
        iteration += 1
        if any(r["decision"] == "pending" for r in rows5.values()):
            break  # manual screening needed before the next iteration
    next_unscreened = 0
    if frontier:  # stopped by ROUTE5_LAST_ITERATION: count what the next iteration would send to manual screening
        links, meta2, _ = iteration2([s["id"] for s in frontier], {s["id"]: s["title"] for s in frontier}, known)
        for q, ks in links.items():
            old, m = by_id_pre.get(q), meta2.get(q) or meta.get(q)
            if (q in rows5 and not rows5[q]["criterion"].startswith("E4")) or not m or _norm(m["title"]) in seed_titles or (old and not old["criterion"].startswith("E4")
                                                                              and old["rule"] == "include"):
                continue
            if screen(m)[0] == "include" and (old["links"] if old else 0) + len(acc[q] | ks) >= LINK_THRESHOLD:
                next_unscreened += 1
    it2_rows = sorted(rows5.values(), key=lambda r: (r["iteration"], r["id"]))
    it2_stats = {"iterations": it_stats, "seeds": len(dl_inc), "last_iteration": ROUTE5_LAST_ITERATION,
                 "next_iteration_unscreened": next_unscreened}
    with (AUDIT / "16_route4_snowball_screening.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["id", "title", "year", "venue", "doi", "iteration", "linked_seeds_all", "linked_route45_seeds",
                    "title_abstract_rule", "decision", "criterion", "has_abstract"])
        w.writerows([[s["id"], s["title"], s["year"], s["venue"], s["doi"], s["iteration"], s["links"],
                      s["links_route4"], s["rule"], s["decision"], s["criterion"], "yes" if s["abstract"] else "no"]
                     for s in it2_rows])
    pend = [s for s in screened + it2_rows if s["decision"] == "pending"]
    with (WORK / "snowball" / "pending_manual.csv").open("w", newline="") as f:  # worklist for the manual step
        w = csv.writer(f)
        w.writerow(["openalex_id", "title", "year", "venue", "found_by", "linked_seeds", "abstract"])
        w.writerows([[s["id"], s["title"], s["year"], s["venue"], s["via"], s["links"], s["abstract"]] for s in pend])
    inc = [s for s in screened + it2_rows if s["decision"] == "include"]
    cls = []
    for s in inc:
        auto, conf, how = classify(s)
        leaf = s["leaf"]
        cat, sub = next((c, sb) for c, _, subs in tree for sb, leaves in subs for lf, _, _ in leaves if lf == leaf)
        cls.append([s["id"], s["title"], s["year"], cat, sub, leaf, "author (LLM-assisted), codebook", auto, conf,
                    "yes" if auto == leaf else "no", s["links"], s["via"]])
    with (AUDIT / "15_snowball_classification.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["openalex_id", "title", "year", "category", "subcategory", "leaf", "assigned_by", "keyword_leaf",
                    "keyword_confidence", "keyword_agrees", "linked_seeds", "found_by"])
        w.writerows(cls)
    sens = {t: sum(1 for s in screened if s["rule"] == "include" and s["links"] >= t) for t in range(1, 7)}
    dl_rule = [s for s in screened if s["dl"] and s["rule"] == "include"]
    dl_new = [s for s in dl_rule if s["via"] in LIB_VIA]
    libraries_summary = {
        "search_date": DL_SEARCH_DATE, **dl_stats, "already_seed": len(dl_seed_dupes),
        "candidates": sum(1 for s in screened if s["dl"]),
        "rule_met": len(dl_rule) + sum(1 for p in dl_seed_dupes), "rule_met_already_found": len(dl_rule) - len(dl_new)
        + len(dl_seed_dupes), "rule_met_new": len(dl_new),
        "rule_met_new_ieee": sum(s["via"] == "IEEE Xplore search" for s in dl_new),
        "rule_met_new_elsevier": sum(s["via"] == "Elsevier search" for s in dl_new),
        "rule_met_new_acm": sum(s["via"] == "ACM DL search" for s in dl_new),
        "included": len(dl_inc), "included_ieee": sum(s["via"] == "IEEE Xplore search" for s in dl_inc),
        "included_elsevier": sum(s["via"] == "Elsevier search" for s in dl_inc),
        "included_acm": sum(s["via"] == "ACM DL search" for s in dl_inc), "acm_search_date": ACM_SEARCH_DATE,
        "has_abstract_new": sum(bool(s["abstract"]) for s in dl_new)}
    it2_summary = {**it2_stats, "candidates": len(it2_rows),
                   "rule_met": sum(s["rule"] == "include" for s in it2_rows),
                   "at_threshold": sum(s["rule"] == "include" and s["links"] >= LINK_THRESHOLD for s in it2_rows),
                   "included": sum(s["decision"] == "include" for s in it2_rows)}
    reasons = collections.Counter(s["criterion"].split(" (")[0] for s in screened)
    # Scopus search as a completeness check: where did each record that meets the criteria end up?
    seed_of = {p for p in sc_search if p in seed_ids or _norm(meta.get(p, {}).get("title", "")) in seed_titles}
    by_id = {s["id"]: s for s in screened}
    sc_rule = [p for p in sc_search if p in seed_of or by_id.get(p, {}).get("rule") == "include"]
    sc_new = [p for p in sc_rule if p not in seed_of and by_id[p]["links"] < LINK_THRESHOLD]
    oa_fwd_ids, back_ids = set(fwd_oa), set(back)
    scopus_summary = {
        "citing_records": sc_stats["citing_records"], "search_records": sc_stats["search_records"],
        "records": sc_stats["records"], "mapped_to_openalex": sc_stats["mapped_to_openalex"],
        "forward_links": sum(len(v) for v in sc_fwd.values()),
        "candidates_only_via_scopus": len(set(sc_fwd) - oa_fwd_ids - back_ids - seed_ids),
        "unresolved_seeds_cited": sum(1 for s in seeds if not s["paperId"] and sc_stats["citing_per_seed"].get(s["key"])),
        "search_unique": len(sc_search), "search_rule_met": len(sc_rule),
        "search_rule_met_already_seed": len(seed_of & set(sc_rule)),
        "search_rule_met_already_snowball": len(sc_rule) - len(seed_of & set(sc_rule)) - len(sc_new),
        "search_rule_met_new": len(sc_new),
        "search_new_included": sum(1 for p in sc_new if by_id[p]["decision"] == "include"),
    }
    summary = {"search_date": SEARCH_DATE, "source": "OpenAlex and Scopus", "seeds": len(seeds),
               "scopus": scopus_summary, "libraries": libraries_summary, "iteration2": it2_summary,
               "included_snowballing": sum(1 for c in cls if c[11] == "snowballing"),
               "included_scopus_search": sum(1 for c in cls if c[11] == "Scopus search"),
               "seeds_resolved": len(seed_ids), "unresolved": [s["key"] for s in seeds if not s["paperId"]],
               "backward_links": sum(len(v) for v in back.values()), "forward_links": sum(len(v) for v in fwd.values()),
               "backward_candidates": len(set(back) - seed_ids), "forward_candidates": len(set(fwd) - seed_ids),
               "candidates": n_cands_route23, "included": len(inc), "link_threshold": LINK_THRESHOLD,
               "included_by_threshold": sens, "rule_met": sum(1 for s in screened if s["rule"] == "include"), "screening_reasons": dict(reasons),
               "by_leaf": dict(collections.Counter(c[5] for c in cls)),
               "pending_manual": len(pend),
               "keyword_classifier_agreement": round(sum(c[9] == "yes" for c in cls) / max(1, len(cls)), 3)}
    (AUDIT / "snowball_summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return summary


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "screen"
    if cmd == "fetch":
        fetch()
    else:
        run_screen()
