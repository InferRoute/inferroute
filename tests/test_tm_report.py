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


def _logged(tmp_path):
    """Two real searches through the host route, as a name session runs them, logged where the page reads them."""
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from inferroute_cli import tm_search as T
    rows = [("US", "1", "QUICK", "registered", ["29"], "2001-01-01"), ("FR", "2", "Kwik", "registered", ["29", "30"], "2012-05-04"),
            ("EU", "3", "KWIK", "registered", ["9"], "2015-06-01"), ("US", "4", "ANTERIOR", "pending", ["42"], "2024-01-01")]
    T.build(iter(rows), tmp_path / "tm.sqlite", "2026-09-30", ["USPTO (United States)", "INPI (France)"])
    app = FastAPI()
    T.install_route(app, tmp_path / "tm.sqlite", tmp_path / "records")
    c = TestClient(app)
    assert c.post("/probant/tm/search", json={"name": "Kwik", "classes": ["29"]}).status_code == 200
    assert c.post("/probant/tm/search", json={"name": "Anteriora"}).status_code == 200
    return T.logged_searches(tmp_path / "records")


def test_the_report_is_written_by_the_app_from_the_searches_with_every_listed_mark(tmp_path):
    from inferroute_cli import tm_search as T
    searches = _logged(tmp_path)
    cards = R.by_name(searches, ["Anteriora", "Kwik"])
    text = R.render(cards, "Personal/kettle-names", "0.9.142")
    assert text == R.render(R.by_name(searches, ["Anteriora", "Kwik"]), "Personal/kettle-names", "0.9.142")   # no clock
    heads = [line for line in text.splitlines() if line.startswith("#")]
    assert heads == ["# Trade mark search report", "## Scope", "## Not searched", "## Method", "## Results",
                     "### Anteriora", "### Kwik", "## Limits"]                                  # the notes' order
    assert f"Report format: {R.FORMAT}" in text and "Written by Anteriora 0.9.142" in text
    assert R.LIMIT_LINE in text
    # every mark each search kept, with the fields a professional needs, including the other filings of a name
    for s in searches:
        for h in s["hits"]:
            assert f"**{h['text']}**: {h['register']} {h['number']}, {h['status']}, classes {', '.join(h['classes'])}, filing date {h['filed']}" in text
            assert "Why retained: " + "; ".join(h["reasons"]) in text
            for a in h.get("also", []):
                assert f"Also filed as: {a['text']}, {a['register']} {a['number']}" in text
    assert "In the classes searched: 29" in text and "classes 29;" in text and "all classes;" in text
    # what was not searched: the tool's own list, in full
    for x in T.ALWAYS_UNCOVERED:
        assert f"- {x}" in text
    assert "- the US register (USPTO)" in text and "Data as of 2026-09-30" in text
    assert "Index: built " in text and "sha256" not in text.split("## Method")[0].replace("so no sha256 is given", "")
    # trade marks only: no lights, scores, prices or domain facts (domain names appear only as not searched)
    low = text.lower()
    for word in ("score", "light", "price", "available", "registrar", ".com"):
        assert word not in low, word
    assert low.count("domain") == 1


def test_the_report_names_the_pinned_index_and_each_registers_data_date(tmp_path, monkeypatch):
    from inferroute_cli import tm_install
    monkeypatch.setattr(tm_install, "installed", lambda path: True)
    text = R.render(R.by_name(_logged(tmp_path), []), "m", "v")
    # the pinned data line, less any optional register no search asked for (Australia here)
    shown = R._searched_data(tm_install.INDEX["data"], [])
    assert f"Index: sha256 {tm_install.INDEX['sha256']}, built " in text and f"- {shown}." in text
    assert "Australian marks" in tm_install.INDEX["data"] and "Australian marks" not in shown


def test_searches_logged_before_the_index_was_recorded_say_so(tmp_path):
    old = [{"name": "Kwik", "classes": [], "at": "2026-11-01T09:00:00Z", "data_date": "2026-09-30", "hits": [], "more": 0}]
    text = R.render(R.by_name(old, ["Kwik", "Tidal"]), "m", "v")
    assert "Index: not recorded (these searches were run before Anteriora 0.9.142 recorded it)." in text
    assert "No close registered word marks found in this data." in text
    assert "### Tidal\n\nNot searched." in text


def test_exporting_writes_the_report_into_the_matter_folder(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from inferroute_cli import probant as S
    from inferroute_cli import probant_home as H
    from inferroute_cli import tm_search as T
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    h = H.Home()
    h.port = 45679
    c = TestClient(h.app(), base_url="http://127.0.0.1:45679")
    c.headers.update({"authorization": f"Bearer {h.token}"})
    c.post("/api/matters", json={"client": "Acme", "matter": "brand", "kind": "name",
                                 "disclosure": "Names being considered (one per line):\n- Kwik\n"})
    r = c.post("/api/tm-report", json={"id": "Acme/brand"})
    assert r.status_code == 409 and "no trade mark search" in r.json()["error"].lower()     # nothing to export yet
    for s in _logged(tmp_path):
        T.log_search(S.records_dir("Acme", "brand"), s)
    r = c.post("/api/tm-report", json={"id": "Acme/brand"}).json()
    path = S.workspace_path("Acme", "brand") / R.REPORT_FILE
    assert r["ok"] and r["file"] == str(path) and path.read_text().startswith("# Trade mark search report")
    assert c.get("/api/name-check?id=Acme/brand").json()["tm_report"]["file"] == str(path)
    c.post("/api/matters", json={"client": "Acme", "matter": "gadget", "disclosure": "x"})
    assert c.post("/api/tm-report", json={"id": "Acme/gadget"}).status_code == 409             # a patent matter


def test_a_grouped_mark_shows_its_own_classes_searched_and_each_copy_its_own(tmp_path):
    """Counsel sample, 20 Nov: ANTERIOR US 98494819 (class 42) printed "In the classes searched: 9, 42" because the
    group's merged overlap (kept for the ordering) was printed as the filing's own. Each line now states its own."""
    head = {"text": "ANTERIOR", "register": "US", "number": "98494819", "status": "registered", "classes": ["42"],
            "filed": "2024-04-11", "reasons": ["spelled closely"], "overlapping_classes": ["9", "42"],
            "also": [{"text": "ANTERIOR", "register": "EU", "number": "13387808", "status": "registered",
                      "classes": ["10", "40", "41", "5", "9"], "filed": "2014-10-21", "overlapping_classes": ["9"]},
                     {"text": "ANTERIOR", "register": "US", "number": "99036445", "status": "registered",
                      "classes": ["35", "44"], "filed": "2025-02-11", "overlapping_classes": []}]}
    text = R.render(R.by_name([_s("Anteriora", ["9", "42"], hits=[head])], ["Anteriora"]), "M", "0.9.144")
    assert "    - In the classes searched: 42\n" in text
    assert "In the classes searched: 9, 42" not in text
    assert "EU 13387808, registered, classes 10, 40, 41, 5, 9, filing date 2014-10-21; in the classes searched: 9" in text
    assert "US 99036445, registered, classes 35, 44, filing date 2025-02-11\n" in text      # no overlap: nothing said
    # mutant guard: the merged list is still what the ordering used, untouched by the report
    assert head["overlapping_classes"] == ["9", "42"]


def test_classes_searched_sort_as_numbers_and_all_classes_says_nothing():
    h = {"text": "X", "register": "US", "number": "1", "status": "registered", "classes": ["42", "9", "35"],
         "reasons": ["same spelling"], "overlapping_classes": ["9", "35", "42"]}
    assert R._mark(1, h, ["42", "35", "9"])[2] == "    - In the classes searched: 9, 35, 42"
    assert not any("classes searched" in line for line in R._mark(1, dict(h, overlapping_classes=[]), []))


def test_the_data_line_names_an_optional_register_only_when_a_search_asked_for_it():
    data = ("US marks to 2026-09-30, French marks to 2026-10-16, EU marks to 2026-11-01, international "
            "registrations to 2026-10-22, Australian marks to 2026-11-08")
    plain = R._searched_data(data, [{"also": []}, {}])
    assert plain == ("US marks to 2026-09-30, French marks to 2026-10-16, EU marks to 2026-11-01, international "
                     "registrations to 2026-10-22")
    assert R._searched_data(data, [{}, {"also": ["AU"]}]) == data
    ident = {"sha256": "ab" * 32, "built": "2026-11-12T11:19:37Z", "data": data}
    text = R.render(R.by_name([dict(_s("Kwik"), index=ident)], ["Kwik"]), "M", "0.9.144")
    assert "Australian" not in text.split("## Not searched")[0]
    assert "- " + plain + "." in text
