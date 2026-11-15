"""A name matter's trade mark searches per name (15 Nov design review): the matter page's cards and the report the
app writes for a trademark professional. Both come from the host's search log, never from the assistant's text."""
from inferroute_cli import tm_report as R


def _s(name, classes=(), at="2026-11-15T10:00:00Z", hits=(), more=0):
    return {"name": name, "classes": list(classes), "at": at, "hits": list(hits), "more": more}


def test_cards_follow_the_notes_order_and_are_never_ranked():
    searches = [_s("Aquelia", hits=[{"text": "AQUELIA"}] * 9), _s("Kwenched"), _s("kwench", ["32"]), _s("Kwench", ["9"])]
    cards = R.by_name(searches, ["Kwench", "Aquelia", "Tidal"])
    # The notes' order, whatever was searched first or found most; spellings that fold alike share a card.
    assert [c["name"] for c in cards] == ["Kwench", "Aquelia", "Tidal", "Kwenched"]
    assert [c["noted"] for c in cards] == [True, True, True, False]
    assert [s["classes"] for s in cards[0]["searches"]] == [["32"], ["9"]]
    assert cards[2]["searches"] == []                       # listed, not searched: the card says so
    assert [c["name"] for c in R.by_name(searches, [])] == ["Aquelia", "Kwenched", "kwench"]
