"""List the studies that directly support the channels, requirements and gaps of the manuscript.

The mapping corpus (797 studies) describes the field. Only a subset of it is used as direct
evidence when the injection channels, attack forms, requirements and gaps are derived. This script
makes that subset explicit: it collects every citation key in the manuscript's channel,
cross-cutting-dimension and requirements subsections (between the markers below), adds the
supporting studies of the channel tree (audit/06_channel_tree.csv) and checks each key against the
corpus by normalized title.

    python analysis/requirement_evidence.py   # writes relevant-work/audit/17_requirement_evidence.csv
"""
from __future__ import annotations

import csv
import re
from pathlib import Path

EMSE = Path("docs/paper/EMSE")
TEX = EMSE / "Springer-Nature-LaTeX-template" / "main.tex"
BIB = EMSE / "Springer-Nature-LaTeX-template" / "references.bib"
AUDIT = EMSE / "relevant-work" / "audit"
START, END = r"\label{sec:tax-unit}", r"\label{sec:threat}"


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def _cited(text: str) -> set[str]:
    keys: set[str] = set()
    for line in text.splitlines():
        if line.lstrip().startswith("%"):
            continue
        for group in re.findall(r"\\cite[pt]?\{([^}]*)\}", line):
            keys |= {k.strip() for k in group.split(",") if k.strip()}
    return keys


def main() -> None:
    tex = TEX.read_text(encoding="utf-8")
    section = tex[tex.index(START): tex.index(END)]
    keys = _cited(section)
    with (AUDIT / "06_channel_tree.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            keys |= {k for k in r["supporting_studies"].split(";") if k}

    titles: set[str] = set()
    seeds: set[str] = set()
    with (AUDIT / "05_classification.csv").open(encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            titles.add(_norm(r["title"]))
            seeds.add(r["bibkey"])
    with (AUDIT / "15_snowball_classification.csv").open(encoding="utf-8") as fh:
        titles |= {_norm(r["title"]) for r in csv.DictReader(fh)}

    bib: dict[str, tuple[str, str]] = {}
    for m in re.finditer(r"@\w+\{([^,]+),(.*?)\n\}", BIB.read_text(encoding="utf-8"), re.S):
        t = re.search(r"\btitle\s*=\s*[{\"](.*?)[}\"],\s*\n", m.group(2), re.S)
        y = re.search(r"year\s*=\s*[{\"]?(\d{4})", m.group(2))
        bib[m.group(1).strip()] = (t.group(1) if t else "", y.group(1) if y else "")

    out = AUDIT / "17_requirement_evidence.csv"
    n_in = 0
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["bibkey", "title", "year", "in_mapping_corpus"])
        for k in sorted(keys):
            title, year = bib.get(k, ("", ""))
            inside = k in seeds or _norm(title) in titles
            n_in += inside
            w.writerow([k, title, year, "yes" if inside else "not matched"])
    print(f"{len(keys)} studies used as direct evidence; {n_in} matched to the mapping corpus -> {out}")


if __name__ == "__main__":
    main()
