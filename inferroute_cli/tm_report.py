"""A name matter's trade mark searches, per name: for the matter page's cards and for the report the APP writes.

Both read the host's search log (tm_search.log_search), never the assistant's text: the marks a founder or a
trademark professional reads come from the search as it ran on this computer (design review, 15 Nov: "trademarks
and domains side by side per name, no combined signal anywhere, trade-mark-only documents").
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Sequence

from . import tm_search


def _key(name: str) -> str:
    # The search's own idea of one spelling: "Kwench", "kwench" and "K-wench" are one name, so they share a card.
    return tm_search.compact(str(name or ""))


def by_name(searches: Sequence[Dict[str, Any]], listed: Sequence[str]) -> List[Dict[str, Any]]:
    """One entry per searched name: {"name", "noted", "searches"}. The names in the founder's notes come first, in
    the notes' order, and are never ranked: an order by marks found is a grade under another name (15 Nov). Names
    searched but not in the notes (variants, suggestions) follow in the order they were first searched. A name in
    the notes that no search covered is kept, with no searches, so a card can say it was not searched."""
    cards: List[Dict[str, Any]] = []
    at: Dict[str, int] = {}
    for name in listed:
        k = _key(name)
        if k and k not in at:
            at[k] = len(cards)
            cards.append({"name": str(name).strip(), "noted": True, "searches": []})
    for s in searches:
        k = _key(s.get("name", ""))
        if not k:
            continue
        if k not in at:
            at[k] = len(cards)
            cards.append({"name": str(s.get("name") or "").strip(), "noted": False, "searches": []})
        cards[at[k]]["searches"].append(s)
    return cards


# ── the trade mark search report, written by the app ──
# A document a professional relies on is built from the search log, as the matter page's list is, and not retyped by
# a model: the check guarding name-check.md verifies numbers, statuses and classes only (design review, 15 Nov). It is
# trade marks only: no domain names, no prices, no lights. FORMAT is stated in the file so the format can change once
# our counsel has seen a sample (design §5.8); bump it when a reader of the old format would misread the new one.
REPORT_FILE = "trademark-search-report.md"
FORMAT = "anteriora.tm-search-report/1"
LIMIT_LINE = "A search, not a legal opinion or clearance."
# How a mark is retained, in the search's own reason words (tm_search._score); said once, in plain words.
METHOD = [
    "**same spelling**: the same letters and digits as the name, ignoring case, accents, punctuation and spacing.",
    "**sounds alike**: the same sound under a small rule set for English and French spellings (for example \"qu\", "
    "\"kw\" and \"ck\" sound like \"k\", \"ph\" like \"f\", doubled letters are one).",
    "**spelled closely** / **sounds close**: close to the name by edit distance, in spelling or in sound (a close "
    "sound counts only with at least half the spelling in common).",
    "**has your whole name inside it** / **is part of your name**: the name as whole words inside the mark, or the "
    "mark inside the name.",
    "**shares the word …**, **a word spelled closely**, **a word that starts the same**: one word of the name and "
    "one word of the mark.",
]


def _utc(at: str) -> str:
    """'2026-11-15T10:00:00Z' as '2026-11-15 10:00 UTC'; anything else as it was logged."""
    a = str(at or "")
    return f"{a[:10]} {a[11:16]} UTC" if len(a) >= 16 and a[10] == "T" else (a or "time not recorded")


def _classes(cs: Sequence[str]) -> str:
    return ", ".join(cs) or "none recorded"


def _unique(items) -> List[str]:
    out: List[str] = []
    for x in items:
        if x and x not in out:
            out.append(x)
    return out


# The pinned index's data line names every register the file holds, the optional ones included. A report whose
# searches never asked for an optional register must not list its data date beside the registers searched: the
# counsel sample (20 Nov) printed "Australian marks to 2026-11-08" under Data with Australia searched nowhere.
_OPTIONAL_DATA = {"AU": "Australian marks", "IT": "Italian marks"}


def _searched_data(data: str, searches: Sequence[Dict[str, Any]]) -> str:
    asked = {code for s in searches for code in (s.get("also") or [])}
    parts = [p for p in str(data).split(", ")
             if not any(p.startswith(label) and code not in asked for code, label in _OPTIONAL_DATA.items())]
    return ", ".join(parts)


def _own_overlap(mark: Dict[str, Any], searched: Sequence[str]) -> List[str]:
    """The searched classes THIS filing is in. tm_search.group_same_name merges the overlap of every copy into the
    entry (so the ordering never hides a copy in the founder's classes); a line that prints a filing's own classes
    must print that filing's own overlap, or "classes 42 … In the classes searched: 9, 42" reads as a contradiction
    (ANTERIOR US 98494819 in the counsel sample, 20 Nov)."""
    own = set(str(c) for c in mark.get("classes") or [])
    return sorted((c for c in {str(x) for x in searched} if c in own), key=lambda c: (len(c), c))


def _mark(n: int, h: Dict[str, Any], searched: Sequence[str] = ()) -> List[str]:
    out = [f"{n}. **{h.get('text', '')}**: {h.get('register', '')} {h.get('number', '')}, {h.get('status', '')}, "
           f"classes {_classes(h.get('classes') or [])}{tm_search.filing_date(h)}",
           f"    - Why retained: {'; '.join(h.get('reasons') or []) or 'not recorded'}"]
    own = _own_overlap(h, searched) if searched else list(h.get("overlapping_classes") or [])
    if own:
        out.append(f"    - In the classes searched: {', '.join(own)}")
    for a in h.get("also") or []:
        a_own = _own_overlap(a, searched) if searched else []
        out.append(f"    - Also filed as: {a.get('text', '')}, {a.get('register', '')} {a.get('number', '')}, "
                   f"{a.get('status', '')}, classes {_classes(a.get('classes') or [])}{tm_search.filing_date(a)}"
                   + (f"; in the classes searched: {', '.join(a_own)}" if a_own else ""))
    return out


def _search(s: Dict[str, Any]) -> List[str]:
    hits = s.get("hits") or []
    more = int(s.get("more") or 0)
    cls = f"classes {', '.join(s['classes'])}" if s.get("classes") else "all classes"
    also = f"; also searched: {', '.join(s['also'])} marks" if s.get("also") else ""
    out = [f"Searched as typed: “{s.get('name', '')}”; {cls}; {_utc(s.get('at', ''))}{also}.", ""]
    if not hits:
        out.append("No close registered word marks found in this data.")
    else:
        unit = "name" if "filings" in s else "mark"
        filings = s.get("filings")
        count = f"{len(hits) + more} close {unit}{'' if len(hits) + more == 1 else 's'}"
        if isinstance(filings, int) and filings > len(hits) + more:
            count += f" ({filings} filings)"
        out.append(f"{count}, closest first" + (f"; the {len(hits)} closest are listed." if more else ", all listed."))
        out.append("")
        for n, h in enumerate(hits, 1):
            out += _mark(n, h, s.get("classes") or [])
        if more:
            out += ["", f"{more} further {'name' if more == 1 else 'names'}, less close, {'is' if more == 1 else 'are'} "
                        f"not listed."]
    out += [""] + [f"Note: {c}" for c in s.get("cautions") or []]
    return out


def render(cards: Sequence[Dict[str, Any]], matter: str, app_version: str) -> str:
    """The report, from tm_report.by_name's cards. The same searches always give the same text: no clock is read."""
    searches = [s for c in cards for s in c["searches"]]
    times = sorted(str(s.get("at") or "") for s in searches if s.get("at"))
    covs = [tm_search.coverage(s.get("sources", ""), s.get("also") or []) for s in searches]
    out = ["# Trade mark search report", "",
           f"Matter: {matter}",
           f"Report format: {FORMAT}",
           f"Written by Anteriora {app_version} from the trade mark searches recorded on this computer. No part of it "
           f"was written by the AI assistant.",
           f"Searches: {len(searches)}" + (f", run between {_utc(times[0])} and {_utc(times[-1])}."
                                           if times and _utc(times[0]) != _utc(times[-1])
                                           else f", run {_utc(times[0])}." if times else "."),
           "", "## Scope", "",
           "Names searched, exactly as typed: " + "; ".join(_unique(f"“{s.get('name', '')}”" for s in searches)) + ".",
           "", "Registers searched (live word marks only):", ""]
    out += [f"- {x}" for x in _unique(x for c in covs for x in c["searched"])]
    out += ["", "Data:", ""]
    idents: List[tuple] = []                       # () for searches logged before the index was recorded: kept
    for s in searches:
        ident = tuple(sorted((s.get("index") or {}).items()))
        if ident not in idents:
            idents.append(ident)
    for ident in idents:
        d = dict(ident)
        out.append(f"- {_searched_data(d['data'], searches)}." if d.get("data") else
                   "- Data as of " + ", ".join(_unique(str(s.get("data_date") or "") for s in searches
                                                      if tuple(sorted((s.get("index") or {}).items())) == ident) or ["not recorded"])
                   + " (the date of each register was not recorded with these searches).")
        out.append(f"  Index: sha256 {d['sha256']}" + (f", built {d['built']}" if d.get("built") else "") + "."
                   if d.get("sha256") else
                   f"  Index: built {d['built']}; not the index pinned by the Anteriora release that searched it, so no sha256 is given."
                   if d.get("built") else
                   "  Index: not recorded (these searches were run before Anteriora 0.9.142 recorded it).")
    marks = _unique(f"{int(s['marks_searched']):,}" for s in searches if isinstance(s.get("marks_searched"), int))
    if marks:
        out += ["", f"Marks in the data searched: {' / '.join(marks)} live word marks."]
    out += ["", "Searched on this computer, in a copy of the registers kept on it; the names were not sent to any "
                "register, search engine or website.",
            "", "## Not searched", ""]
    out += [f"- {x}" for x in _unique(x for c in covs for x in c["not_searched"])]
    out += ["", "## Method", "", "A mark is retained for one or more of these reasons, given for each mark below:", ""]
    out += [f"- {m}" for m in METHOD]
    out += ["", f"Each search lists its closest names first. Marks in the classes searched are raised but not put "
                f"first: class lists in the register are often narrower than the goods an opposition turns on. Filings "
                f"of the same name (the same letters, again or in another register) are listed under the closest one "
                f"as \"also filed as\". The {tm_search.LOGGED_HITS} closest names of each search are listed; further, "
                f"less close names are counted and not listed.",
            "", "## Results", ""]
    for c in cards:
        out += [f"### {c['name']}", ""]
        if not c["noted"]:
            out += ["Searched by the assistant; not one of the names in the notes.", ""]
        if not c["searches"]:
            out += ["Not searched.", ""]
        for i, s in enumerate(c["searches"], 1):
            if len(c["searches"]) > 1:
                out += [f"#### Search {i} of {len(c['searches'])}", ""]
            out += _search(s)
    out += ["## Limits", "", LIMIT_LINE + " It lists registered marks that resemble each name and why. Whether a name "
            "can be used or registered is a legal judgement, and the rights listed under Not searched can still apply. "
            "It was produced by software and has not been reviewed by a trademark professional.", ""]
    credits = _unique(x for s in searches for x in s.get("attribution") or [])
    if credits:
        out += ["## Data credits", ""] + [f"- {x}" for x in credits] + [""]
    return "\n".join(out).rstrip("\n") + "\n"


def write(ws: Path, records: Path, listed: Sequence[str], matter: str, app_version: str) -> Dict[str, Any]:
    """Write (or refresh) the report in the matter folder from the matter's search log. ValueError when no search
    has been recorded: an empty report would read as a search that found nothing."""
    searches = tm_search.logged_searches(records)
    if not searches:
        raise ValueError("No trade mark search has been run in this matter yet, so there is nothing to export.")
    cards = by_name(searches, listed)
    text = render(cards, matter, app_version)
    path = Path(ws) / REPORT_FILE
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
    return {"file": str(path), "names": len(cards), "searches": len(searches),
            "marks": sum(len(s.get("hits") or []) for s in searches)}
