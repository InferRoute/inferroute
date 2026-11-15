"""A name matter's trade mark searches, per name: for the matter page's cards and for the report the APP writes.

Both read the host's search log (tm_search.log_search), never the assistant's text: the marks a founder or a
trademark professional reads come from the search as it ran on this computer (design review, 15 Nov: "trademarks
and domains side by side per name, no combined signal anywhere, trade-mark-only documents").
"""
from __future__ import annotations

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
