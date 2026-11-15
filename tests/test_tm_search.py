"""Trademark name check (Anteriora, 19 Oct): what a founder relies on without being able to check it.

That a close mark is found whichever way it is spelled; that the reasons given are true of the pair; that a
long composite mark is not called close because of its length; that the same search returns the same list
every time; that the output never says a name is available or clear; and that the name is not sent to any register, search engine or website.
"""
import json
import socket

import pytest

from inferroute_cli import probant as S
from inferroute_cli import tm_search as T

ROWS = [
    ("US", "1", "QUICK", "registered", ["29"], "2001-01-01"),
    ("US", "2", "KWIK'PAK", "registered", ["29"], "2002-01-01"),
    ("US", "3", "ANTERIOR", "registered", ["42"], "2024-01-01"),
    ("US", "4", "ANTERION", "registered", ["9", "42"], "2019-01-01"),
    ("US", "5", "Anteriora Labs", "pending", ["42"], "2026-01-01"),
    ("US", "6", "SOUNDPAIR " + "ROYALTY FREE MUSIC MEETS PARODY LYRICS " * 20, "pending", ["42"], "2026-01-01"),
    ("US", "7", "ZEBRA", "registered", ["9"], "2010-01-01"),
    ("FR", "8", "Antériora", "registered", ["45"], "2025-01-01"),
    ("US", "9", "ANTERIOR", "registered", ["35"], "2024-02-01"),
]


@pytest.fixture
def index(tmp_path):
    path = tmp_path / "tm.sqlite"
    T.build(iter(ROWS), path, "2026-09-30", ["test register"])
    return T.Index(path)


def test_spelling_and_accents_and_spacing_do_not_hide_a_mark(index):
    r = index.search("anteriora")
    by_number = {h["number"]: h for h in r["hits"]}
    assert by_number["8"]["reasons"][0] == "same spelling"                 # Antériora, accent folded
    assert "shares the word “anteriora”" in "; ".join(by_number["5"]["reasons"])
    assert "spelled closely" in by_number["3"]["reasons"] and "is part of your name" in by_number["3"]["reasons"]
    assert "7" not in by_number                                             # ZEBRA is not close


def test_a_sound_alike_is_found_and_says_so(index):
    r = index.search("Kwik")
    by_number = {h["number"]: h for h in r["hits"]}
    assert "sounds alike" in by_number["1"]["reasons"]                      # QUICK
    assert any("kwik" in x for x in by_number["2"]["reasons"])              # KWIK'PAK shares the word


def test_a_long_composite_mark_is_not_close_because_it_is_long(index):
    assert "6" not in {h["number"] for h in index.search("Probant")["hits"]}
    assert "6" not in {h["number"] for h in index.search("Anteriora")["hits"]}
    assert T.similarity("anteriora", "x" * 900) == 0.0


def test_marks_in_the_classes_asked_about_rank_higher_but_not_above_the_same_spelling(index):
    r = index.search("Anteriora", ["9", "42"])
    order = [h["number"] for h in r["hits"]]
    overlapping = [h["number"] for h in r["hits"] if h["overlapping_classes"]]
    assert set(overlapping) == {"3", "4", "5"} and r["classes"] == ["9", "42"]
    # Antériora (same spelling, class 45) above the merely close marks in the founder's classes; Anteriora Labs
    # (the whole name inside it, class 42) above it.
    assert order.index("5") < order.index("8") < min(order.index("3"), order.index("4"))
    # ANTERIOR in class 35 is the same name as ANTERIOR in 42: one entry, led by the one in the founder's class.
    assert "9" not in order and [a["number"] for a in r["hits"][order.index("3")]["also"]] == ["9"]


def test_the_same_search_returns_the_same_list(index):
    first = index.search("Anteriora", ["42"])
    assert all(index.search("Anteriora", ["42"]) == first for _ in range(5))


def test_the_report_states_coverage_and_never_gives_a_verdict(index):
    text = "\n".join(T.report_lines(index.search("Anteriora", ["42"])))
    assert "data as of 2026-09-30" in text and "was not sent to any register, search engine or website" in text and "Not searched:" in text
    for word in ("available", "is clear", "cleared", "no risk", "likely to be confused", "safe to use"):
        assert word not in text.lower().replace("not an opinion on whether you can use", "")
    empty = "\n".join(T.report_lines(index.search("Xylophonique")))
    assert "No close registered word marks found in this data." in empty
    assert "does not mean the name is free to use" in empty                # an empty list is not a clearance


def test_every_register_not_in_the_data_is_named_as_not_searched():
    us_fr = T.coverage("USPTO (United States), live word marks; INPI (France), live word marks")
    assert len(us_fr["searched"]) == 2
    assert "EU trade marks (EUIPO)" in us_fr["not_searched"]
    assert any("WIPO Madrid" in x for x in us_fr["not_searched"])
    assert {"company and trading names", "domain names", "unregistered use of a name"} <= set(us_fr["not_searched"])
    # EU marks held from INPI's copy are named as that copy, never as the EUIPO register itself, and what the copy
    # lacks is named as not searched.
    with_eu = T.coverage("USPTO; INPI; EUIPO (EU trade marks, as republished in INPI open data)")
    assert "EU trade marks (EUIPO)" not in with_eu["searched"] + with_eu["not_searched"]
    assert any("INPI's open-data copy of the EUIPO register" in x and "missing" in x for x in with_eu["searched"])
    assert {"EU marks with no words in them (figurative only)", "EU marks missing from INPI's copy"} <= set(with_eu["not_searched"])
    assert T.coverage("")["searched"] == []


def test_a_search_opens_no_network_connection(index, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a name check tried to open a network connection")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    assert index.search("Anteriora")["hits"]


def test_the_sound_key_groups_the_spellings_it_should_and_not_others():
    assert T.sound("Kwik") == T.sound("Quick") == T.sound("Kwick")
    assert T.sound("Fone") == T.sound("Phone")
    assert T.sound("Chick") != T.sound("Kwik")
    assert T.sound("Christal") == T.sound("Kristal")


def test_the_command_prints_the_report_and_refuses_without_an_index(index, tmp_path, monkeypatch, capsys):
    path = tmp_path / "tm.sqlite"
    assert S.main(["names", "Anteriora", "--class", "42", "--index", str(path)]) == 0
    out = capsys.readouterr().out
    assert "ANTERIOR" in out and "[your classes: 42]" in out
    assert S.main(["names", "Anteriora", "--index", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["hits"]
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "nohome"))
    monkeypatch.delenv("IR_TM_INDEX", raising=False)
    rc = S.main(["names", "Anteriora"])
    assert rc != 0 and "no trademark index is installed" in capsys.readouterr().err


def test_a_name_made_of_common_fragments_is_still_found(tmp_path, monkeypatch):
    # On the 5.7M-mark index "ant", "ara" and friends are held by hundreds of thousands of marks. A version that
    # skipped such fragments, and still counted them in its threshold, returned nothing for "Anteriora".
    filler = [("US", str(100 + i), f"ANTARA{i:03d}X", "registered", ["1"], "") for i in range(60)]
    path = tmp_path / "busy.sqlite"
    T.build(iter(ROWS + filler), path, "2026-09-30", ["test"])
    monkeypatch.setattr(T, "MAX_CANDIDATES", 10)                 # the cap must keep the closest, not the first
    hits = {h["number"] for h in T.Index(path).search("Anteriora")["hits"]}
    assert {"3", "4"} <= hits                                        # ANTERIOR, ANTERION


def test_a_close_sound_key_alone_is_not_called_close():
    path_rows = [("FR", "1", "Annuaire EHRET", "registered", ["42"], "")]
    import tempfile, pathlib
    p = pathlib.Path(tempfile.mkdtemp()) / "x.sqlite"
    T.build(iter(path_rows), p, "d", ["t"])
    assert not T.Index(p).search("Antériorité")["hits"]


def test_the_fine_sound_key_hears_kw_and_keeps_vowels():
    # The index's key reads every vowel as "a" and "qu" as "k", so Kwik, Quick, Kick and Cake all read "kak";
    # on the real index KICK, KEEK and CAKE were reported as sounding like "Kwik".
    assert T.sound_fine("Kwik") == T.sound_fine("Quick") == T.sound_fine("Qwik") == T.sound_fine("Kwyk")
    assert T.sound_fine("Kick") != T.sound_fine("Kwik") != T.sound_fine("Cake")
    assert T.sound_fine("Zoum") == T.sound_fine("Zoom") and T.sound_fine("Konto") == T.sound_fine("Qonto")
    assert T.sound_fine("Danon") == T.sound_fine("Danone") and T.sound_fine("Stryp") == T.sound_fine("Stripe")


def _index_of(tmp_path, rows):
    path = tmp_path / "x.sqlite"
    T.build(iter(rows), path, "2026-09-30", ["test"])
    return T.Index(path)


def test_a_mark_that_sounds_the_same_ranks_above_one_that_only_contains_the_name(tmp_path):
    ix = _index_of(tmp_path, [("US", "1", "KWIK SEW", "registered", ["9"], ""),
                              ("US", "2", "QUICK", "registered", ["9"], ""),
                              ("US", "3", "KICK", "registered", ["9"], ""),
                              ("US", "4", "CAKE", "registered", ["9"], "")])
    hits = ix.search("Kwik", ["9"])["hits"]
    order = [h["number"] for h in hits]
    assert order.index("2") < order.index("1")                   # QUICK ranked 78th on the real index before
    reasons = {h["number"]: h["reasons"] for h in hits}
    assert reasons["2"] == ["sounds alike"]
    assert "sounds alike" not in reasons.get("3", []) and "4" not in reasons


def test_containing_the_name_means_containing_it_within_words(tmp_path):
    ix = _index_of(tmp_path, [("FR", "1", "Amplitude Anterior Approche", "registered", ["10"], ""),
                              ("US", "2", "AIR BNB", "registered", ["43"], ""),
                              ("US", "3", "ECHLORIAL", "registered", ["3"], ""),
                              ("US", "4", "L'OREAL", "registered", ["3"], "")])
    # The letters "anteriora" only run on across a space, so the mark does not contain the name; it is found for
    # its word one letter from the name, and says so.
    hits = ix.search("Anteriora")["hits"]
    assert [h["reasons"] for h in hits] == [["a word spelled closely (“anteriora” / “anterior”)"]]
    assert ix.search("Airbnb")["hits"][0]["number"] == "2"
    order = [h["number"] for h in ix.search("Lorial", ["3"])["hits"]]
    assert order.index("4") < order.index("3")               # the name inside a longer word ranks low


EVAL_INDEX = __import__("os").environ.get("IR_TM_EVAL_INDEX") or str(__import__("pathlib").Path.home() / "anteriora-tmdata" / "index-us-fr.sqlite")


@pytest.mark.skipif(not __import__("os").path.isfile(EVAL_INDEX), reason="needs a built index (IR_TM_EVAL_INDEX)")
def test_the_evaluation_set_on_the_built_index(capsys):
    """tests/data/tm_eval.json against the real index (about a minute and a half). Measured 2026-10-20 on the
    US+FR index of 5,741,201 marks: before tuning 49/52 obvious conflicts in the top 20 (Kwik/QUICK 78th,
    Picaro/PICASSO and Karfour/CARREFOUR never scored) and 5 false same-sound claims for
    invented names (OSCAR ONO, TRUE VILLAINS); after, 52/52 and none. Median search 1.1 s before, 1.5 s after."""
    import importlib.util
    import pathlib
    here = pathlib.Path(__file__).resolve().parent
    spec = importlib.util.spec_from_file_location("tm_eval", here.parent / "tools" / "tm_eval.py")
    tm_eval = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tm_eval)
    data = json.loads((here / "data" / "tm_eval.json").read_text())
    got = tm_eval.evaluate(T.Index(EVAL_INDEX), data)
    assert got["recall"] == got["of"], {k: v for k, v in got["ranks"].items() if not v or v > 20}
    assert not any(got["clean_strong"].values()), got["clean_strong"]


def test_searches_running_at_once_all_answer(index):
    # A name session searches its variants in parallel; one shared SQLite connection made most of them fail.
    from concurrent.futures import ThreadPoolExecutor
    names = ["Kwik", "Anteriora", "Quick", "Zebra", "Anterion", "Kwick", "Anteriore", "Zebras"] * 3
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda n: index.search(n, ["9", "42"]), names))
    assert all(r["name"] == n for r, n in zip(results, names))


def test_each_search_is_kept_where_the_matter_page_reads_it(index, tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    app = FastAPI()
    T.install_route(app, index.path, tmp_path / "records")
    c = TestClient(app)
    assert c.post("/probant/tm/search", json={"name": "Kwik", "classes": ["29"]}).status_code == 200
    assert c.post("/probant/tm/search", json={"name": "Anteriora"}).status_code == 200
    assert c.post("/probant/tm/search", json={"name": "Kwik", "classes": ["29"]}).status_code == 200
    assert c.post("/probant/tm/search", json={"name": "Kw ik", "classes": ["29"]}).status_code == 200
    got = T.logged_searches(tmp_path / "records")
    # latest per name as typed and classes, search order: "Kw ik" is its own search, as the report names it
    assert [g["name"] for g in got] == ["Kwik", "Anteriora", "Kw ik"]
    kwik = got[0]
    assert kwik["classes"] == ["29"] and kwik["data_date"] == "2026-09-30"
    assert {h["number"] for h in kwik["hits"]} >= {"1", "2"}           # QUICK, KWIK'PAK as the search returned them
    assert T.logged_searches(tmp_path / "nothing") == []


def test_the_assistant_reads_the_closest_few_and_every_same_word_mark():
    # Six searches of 25 marks each put ~150 marks in front of the model; it needs the closest few for a report
    # of three marks per name. A same-spelling mark outside the founder's classes sorts late and must not be cut.
    hits = [{"text": f"M{i}", "reasons": ["spelled closely"]} for i in range(30)]
    hits.insert(25, {"text": "KWENCH", "reasons": ["same spelling"]})
    got = T.for_the_assistant({"hits": hits, "more": 7}, limit=10)
    assert [h["text"] for h in got["hits"]] == [f"M{i}" for i in range(10)] + ["KWENCH"]
    assert got["more"] == 7 + 31 - 11


def test_the_page_keeps_more_marks_than_the_assistant_reads(index, tmp_path, monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    monkeypatch.setattr(T, "SHOWN_HITS", 1)
    app = FastAPI()
    T.install_route(app, index.path, tmp_path / "records")
    r = TestClient(app).post("/probant/tm/search", json={"name": "Kwik", "classes": ["29"]}).json()
    logged = T.logged_searches(tmp_path / "records")[0]
    assert len(logged["hits"]) > len(r["hits"])
    assert len(r["hits"]) + r["more"] == len(logged["hits"]) + logged["more"]


def test_containment_says_which_way_round(tmp_path):
    """0.9.124 report: "DEVEL … contains your name" for the name Tidevell, which is backwards. The two reasons are
    now worded so they cannot be swapped, and each points the right way."""
    rows = [("FR", "1", "DEVEL", "registered", ["9"], "2020-01-01"), ("US", "2", "TIDEVELL BOTTLES", "pending", ["21"], "2021-01-01")]
    path = tmp_path / "tm.sqlite"
    T.build(iter(rows), path, "2026-09-30", ["test register"])
    hits = {h["number"]: h["reasons"] for h in T.Index(path).search("Tidevell")["hits"]}
    assert "is part of your name" in hits["1"] and "has your whole name inside it" not in hits["1"]
    assert "has your whole name inside it" in hits["2"]


def test_a_mark_close_to_one_word_of_a_long_name_is_found_and_ranked_above_common_words(tmp_path):
    """INPI oppositions (Nov 2026): ERAM against "ETAM ON THE BEACH", CIEL against "Ingeciel", MILLENIUM against
    "MILLENNIUM ROBOTICS", MAGIMIX against "MAGIMAN". The fragment vote sums over the whole name, so a short mark
    close to one of its words never reached the floor, and the scorer had no reason for a word-to-word match."""
    rows = [("FR", "1", "ERAM", "registered", ["25"], ""), ("FR", "2", "CIEL", "registered", ["9"], ""),
            ("FR", "3", "MILLENIUM", "registered", ["7"], ""), ("FR", "4", "MAGIMIX", "registered", ["7"], "")]
    rows += [("US", str(100 + i), f"THE {w} BEACH", "registered", ["25"], "")
             for i, w in enumerate(["SUN", "SEA", "SAND", "SURF", "PALM", "WAVE", "BLUE", "GOLD", "PINK", "LONG"])]
    ix = _index_of(tmp_path, rows)
    def found(name, number):
        return next((k, h) for k, h in enumerate(ix.search(name)["hits"]) if h["number"] == number)
    rank, hit = found("ETAM ON THE BEACH", "1")
    assert hit["reasons"] == ["a word spelled closely (“etam” / “eram”)"] and rank == 0
    assert found("Ingeciel", "2")[1]["reasons"] == ["is part of your name"]
    assert "a word spelled closely (“millennium” / “millenium”)" in found("MILLENNIUM ROBOTICS", "3")[1]["reasons"]
    assert found("Magiman", "4")[1]["reasons"] == ["a word that starts the same (“magim…”)"]


def test_the_banded_distance_agrees_with_the_full_one():
    import random
    def full(a, b):
        prev = list(range(len(b) + 1))
        for i, ca in enumerate(a, 1):
            cur = [i]
            for j, cb in enumerate(b, 1):
                cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
            prev = cur
        return prev[-1]
    rnd = random.Random(7)
    for _ in range(20000):
        a = "".join(rnd.choice("abcd") for _ in range(rnd.randint(0, 9)))
        b = "".join(rnd.choice("abcd") for _ in range(rnd.randint(0, 9)))
        cap = rnd.randint(0, 10)
        assert min(T.distance(a, b, cap), cap + 1) == min(full(a, b), cap + 1)


def test_the_same_name_filed_again_is_one_entry_that_keeps_every_filing():
    # FESTO four times across US, FR and EU took four of the places a founder reads and pushed a different, closer
    # conflict past them. One entry per name, where its closest copy sat; every copy stays listed under "also",
    # and a copy in the founder's classes marks the entry as in their classes even when the closest copy is not.
    def hit(reg, num, text, overlap=()):
        return {"register": reg, "number": num, "text": text, "status": "registered", "classes": ["7"],
                "filed": "", "reasons": ["same spelling"], "score": 1.0,
                "class_overlap": 1 if overlap else 0, "overlapping_classes": list(overlap)}
    got = T.group_same_name([hit("US", "1", "FESTO"), hit("FR", "2", "Fésto"), hit("US", "3", "FESTOOL"),
                             hit("EU", "4", "festo", ["7"])])
    assert [h["number"] for h in got] == ["1", "3"]
    assert [(a["register"], a["number"]) for a in got[0]["also"]] == [("FR", "2"), ("EU", "4")]
    assert got[0]["overlapping_classes"] == ["7"] and got[0]["class_overlap"] == 1
    assert "also" not in got[1]
    lines = T.report_lines({"name": "Festo", "classes": [], "data_date": "d", "sources": "", "marks_searched": 4,
                            "hits": got, "more": 0})
    assert any(line.startswith("    also filed as: FR 2 (registered, classes 7); EU 4") for line in lines)


def test_a_search_that_fills_the_word_cache_is_scored_like_any_other(index, monkeypatch):
    # The rarity cache was trimmed before it was read, so the search that crossed its limit scored every word as
    # 1.0: about one search in 45 on a long-running host, and SUPERBIOTIX fell from 1st to 25th on one (9 Nov).
    def scores(ix):
        return [(h["number"], round(h["score"], 6)) for h in ix.search("Quench Anteriora Labs", ["42"])["hits"]]
    fresh = scores(T.Index(index.path))
    monkeypatch.setattr(T, "RARITY_CACHE_WORDS", 0)          # every search now crosses the limit
    full = T.Index(index.path)
    assert scores(full) == fresh and scores(full) == fresh


def test_a_search_counts_names_and_filings_each_in_one_unit(tmp_path):
    # Grouped, a hit is a name and "more" counts names; "filings" counts every filing under all of them, shown or
    # not, so a page can say "2 close names (4 filings)" instead of calling 4 registered marks 2.
    ix = _index_of(tmp_path, [("US", "1", "FESTO", "registered", ["7"], ""),
                              ("FR", "2", "Festo", "registered", ["7"], ""),
                              ("US", "3", "FESTO", "registered", ["9"], ""),
                              ("US", "4", "FESTOOL", "registered", ["7"], "")])
    r = ix.search("Festo", ["7"], limit=1)
    assert len(r["hits"]) == 1 and r["more"] == 1 and r["filings"] == 4
    assert r["hits"][0]["text"].upper() == "FESTO" and len(r["hits"][0]["also"]) == 2
    T.log_search(tmp_path, r)
    logged = __import__("json").loads((tmp_path / T.SEARCH_LOG).read_text())
    assert logged["filings"] == 4 and logged["more"] == 1
    assert "…and 1 more name, less close." in "\n".join(T.report_lines(r))


def test_the_candidate_caps_grow_with_the_index_and_only_above_us_fr(index):
    # Sized on US+FR (5,741,201 marks); with EU marks (7,467,187) the same caps left STILNOX ("Tinox") and ELIANCE
    # ("Hôtelliance") unscored. Unchanged at or below the size they were set on, so a US+FR search is the same search.
    assert index._cap(T.MAX_CANDIDATES) == T.MAX_CANDIDATES
    index.meta["marks"] = str(T.CAPS_SIZED_ON)
    assert index._cap(T.NEIGHBOURS) == T.NEIGHBOURS
    index.meta["marks"] = "7467187"
    assert index._cap(T.MAX_CANDIDATES) == 15607 and index._cap(T.MAX_CANDIDATES * T.POOL) == 124860


def test_irs_held_from_inpis_copy_are_named_as_that_copy_with_what_it_lacks():
    # INPI's copy of the Madrid register gives no status, so the searched line must say so, and the IRs it cannot
    # hold are named as not searched instead of the WIPO line disappearing.
    got = T.coverage("USPTO; INPI; EUIPO (EU …); WIPO (international registrations designating France or the EU, "
                     "as republished in INPI open data)")
    assert not any("WIPO Madrid" in x and "INPI" not in x for x in got["searched"] + got["not_searched"])
    assert any("INPI's open-data copy" in x and "no status" in x for x in got["searched"])
    assert any("missing from INPI's copy" in x for x in got["not_searched"])
    assert any("figurative only" in x and "international" in x for x in got["not_searched"])


def test_the_australian_register_is_named_only_when_held():
    # No French or EU filing can be opposed on an Australian mark, so an index without it does not list it as not
    # searched; one with it names it as searched.
    without = T.coverage("USPTO; INPI; EUIPO (EU …)")
    assert not any("Australia" in x for x in without["searched"] + without["not_searched"])
    held = T.coverage("USPTO; INPI; IP Australia (Australian trade marks, …)", ["AU"])
    assert not any("Australia" in x for x in T.coverage("IP Australia (…)")["searched"])   # held, not asked for
    assert any(x.startswith("the Australian register (IP Australia)") for x in held["searched"])


def test_an_optional_register_is_searched_only_when_asked_for(tmp_path):
    # Australian marks cannot be opposed to a French or EU filing: without also=["AU"] they are not candidates, not
    # counted and not named; with it they are found and the Australian register is named as searched.
    out = tmp_path / "au.sqlite"
    T.build([("FR", "1", "Festina", "registered", ["14"], "2001-01-01"),
             ("AU", "9", "Festino", "registered", ["14"], "2010-01-01"),
             ("AU", "8", "Festina", "registered", ["14"], "2010-01-01")], out, "x",
            ["INPI (France)", "IP Australia (Australian trade marks)"])
    ix = T.Index(out)
    plain = ix.search("Festina", ["14"])
    assert {h["register"] for h in plain["hits"]} | {a["register"] for h in plain["hits"] for a in h.get("also", [])} == {"FR"}
    assert plain["marks_searched"] == 1 and not any("Australia" in x for x in plain["searched"])
    au = ix.search("Festina", ["14"], also=["AU"])
    regs = {h["register"] for h in au["hits"]} | {a["register"] for h in au["hits"] for a in h.get("also", [])}
    assert regs == {"FR", "AU"} and au["marks_searched"] == 3
    assert any(x.startswith("the Australian register") for x in au["searched"])


def test_an_optional_register_left_out_is_not_named_among_the_sources(tmp_path):
    out = tmp_path / "au.sqlite"
    T.build([("FR", "1", "Festina", "registered", ["14"], "")], out, "x", ["INPI (France)", "IP Australia (AU)"])
    ix = T.Index(out)
    assert "Australia" not in ix.search("Festina")["sources"]
    assert "IP Australia" in ix.search("Festina", also=["AU"])["sources"]


def test_australian_marks_carry_their_licence_credit_wherever_searched(tmp_path):
    out = tmp_path / "au.sqlite"
    T.build([("AU", "9", "Festina", "registered", ["14"], "")], out, "x", ["IP Australia (AU)"])
    ix = T.Index(out)
    assert not ix.search("Festina")["attribution"]
    r = ix.search("Festina", also=["AU"])
    assert r["attribution"] == [T.ATTRIBUTION["AU"]] and "CC BY 4.0" in r["attribution"][0]
    assert r["cautions"] == T.CAUTION["AU"] and not ix.search("Festina")["cautions"]
    assert T.ATTRIBUTION["AU"] in "\n".join(T.report_lines(r))


def test_italian_marks_are_opt_in_and_name_what_uibms_data_lacks():
    off = T.coverage("INPI; UIBM (Italian national trade marks)")
    assert not any("Ital" in x for x in off["searched"] + off["not_searched"])
    on = T.coverage("INPI; UIBM (Italian national trade marks, filed since 2016-05-12)", ["IT"])
    assert on["searched"][-1] == ("the Italian register (UIBM): Italian national marks recorded as registered or "
                                  "pending, filed since 2016-05-12, by their words")
    assert "international registrations designating Italy" in on["not_searched"]
    assert "Italian marks filed before 2016-05-12 (UIBM's data does not show renewals)" in on["not_searched"]
    assert not any("live" in x for x in on["searched"] if "UIBM" in x)


def test_italian_results_carry_the_caution_and_the_dated_credit(tmp_path):
    out = tmp_path / "it.sqlite"
    T.build([("IT", "302024000030610", "Masifran", "registered (per UIBM)", [], "2024-01-31")], out, "x",
            ["UIBM (Italian national trade marks, filed since 2016-05-12)"])
    r = T.Index(out).search("Masifran", also=["IT"])
    assert r["hits"][0]["status"] == "registered (per UIBM)"
    assert r["cautions"] == T.CAUTION["IT"] and "filed since 2016-05-12" in r["attribution"][0]
    lines = "\n".join(T.report_lines(r))
    assert all(x in lines for x in T.CAUTION["IT"]) and r["attribution"][0] in lines


def test_results_with_optional_marks_left_out_are_exactly_those_of_an_index_without_them(tmp_path):
    # Rarity weights and caps count only the registers searched, and left-out ids are cut from every posting list,
    # so holding Australian marks in the file changes nothing for a search that does not ask for them.
    base = [("FR", str(i), t, "registered", ["9"], "") for i, t in enumerate(
        ["Festina", "Festino", "Fiesta", "Fest", "Festival Paris", "Le Festin", "Vesta", "Festo", "Festool"])]
    au = [("AU", str(100 + i), t, "registered", ["9"], "") for i, t in enumerate(
        ["Festina", "Fest", "Festo Australia", "Festal", "Festivo", "Festina Lotus"] * 3)]
    a, b = tmp_path / "a.sqlite", tmp_path / "b.sqlite"
    T.build(base, a, "x", ["INPI (France)"])
    T.build(base + au, b, "x", ["INPI (France)", "IP Australia (AU)"])
    ia, ib = T.Index(a), T.Index(b)
    for name in ("Festina", "Fest", "Festo", "Festival", "Vesta"):
        ra, rb = ia.search(name, ["9"]), ib.search(name, ["9"])
        assert rb["hits"] == ra["hits"] and rb["marks_searched"] == ra["marks_searched"], name
    assert any(h["register"] == "AU" for h in ib.search("Festina", ["9"], also=["AU"])["hits"] +
               [x for h in ib.search("Festina", ["9"], also=["AU"])["hits"] for x in h.get("also", [])])


def test_a_logged_search_keeps_its_optional_registers_caution_and_credit(tmp_path):
    out = tmp_path / "au.sqlite"
    T.build([("AU", "9", "Festina", "registered", ["14"], "")], out, "x", ["IP Australia (AU)"])
    T.log_search(tmp_path / "log", T.Index(out).search("Festina", also=["AU"]))
    T.log_search(tmp_path / "log", T.Index(out).search("Festina"))
    with_au, plain = T.logged_searches(tmp_path / "log")[-2:]
    assert with_au["also"] == ["AU"] and with_au["cautions"] == T.CAUTION["AU"] and with_au["attribution"]
    assert not {"also", "cautions", "attribution"} & set(plain)


def test_the_filing_date_is_shown_on_each_mark_and_its_other_filings(index):
    # Every hit has carried "filed" since the index was built; nothing showed it (15 Nov design review). It decides
    # which mark is earlier, so the plain-text result shows it, said "filing date" ("filed" is a status word).
    text = "\n".join(T.report_lines(index.search("Anteriora", ["42"])))
    assert "(FR 8, registered, classes 45, filing date 2025-01-01)" in text
    assert "US 9 (registered, classes 35, filing date 2024-02-01)" in text          # ANTERIOR again, under "also"
    assert T.filing_date({"filed": ""}) == "" and T.filing_date({}) == ""


def test_each_logged_search_names_the_index_that_answered_it(index, tmp_path, monkeypatch):
    # 15 Nov design review: the report for a trademark professional must say which data was searched. The log keeps
    # the index's build time, and its pinned sha256 and per-register data dates when it is the release's index;
    # what the assistant is sent does not change.
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from inferroute_cli import tm_install
    app = FastAPI()
    T.install_route(app, index.path, tmp_path / "records")
    sent = TestClient(app).post("/probant/tm/search", json={"name": "Kwik"}).json()
    assert "index" not in sent
    line = T.logged_searches(tmp_path / "records")[0]
    assert line["index"] == {"built": index.meta["built"]}                 # a test index: not the pinned file
    monkeypatch.setattr(tm_install, "installed", lambda path: True)
    assert T.index_identity(index) == {"built": index.meta["built"], "sha256": tm_install.INDEX["sha256"],
                                       "data": tm_install.INDEX["data"]}
