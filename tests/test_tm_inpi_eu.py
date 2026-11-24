"""EU marks from INPI's open data into index rows (tools/tm_inpi_eu.py). What the index depends on: the newest
revision of a number wins and repeats collapse; dead marks and marks with no word element stay out; classes
and dates come out in the index's form; and every status the pull carries is classified."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import tm_inpi_eu  # noqa: E402


def rec(number, text, status="Registered", classes="9,42", date="20180131", rev="202645"):
    return {"collection": "EU", "application_number": number, "mark_text": text, "status": status,
            "nice_classes": classes, "application_date": date, "designated_countries": "", "inpi_revision": rev}


def test_the_newest_revision_wins_and_repeats_collapse():
    state = tm_inpi_eu.merge([rec("1", "OLD", rev="202644"), rec("1", "NEW", rev="202645"),
                              rec("1", "STALE", rev="202644"), rec("2", "SAME"), rec("2", "SAME")])
    assert {n: r["mark_text"] for n, r in state.items()} == {"1": "NEW", "2": "SAME"}


def test_only_live_marks_with_words_become_rows_in_the_index_form():
    state = tm_inpi_eu.merge([rec("1", "PolyDigital", classes="42, 35"), rec("2", "Gone", status="Registration expired"),
                              rec("3", "", status="Registered"), rec("4", "Filed", status="Application filed", date="")])
    assert list(tm_inpi_eu.rows(state)) == [
        ("EU", "1", "PolyDigital", "registered", ["35", "42"], "2018-01-31"),
        ("EU", "4", "Filed", "pending", ["42", "9"], ""),
    ]


def test_every_status_is_either_live_or_dead():
    assert not tm_inpi_eu.LIVE & tm_inpi_eu.DEAD
    assert tm_inpi_eu.REGISTERED <= tm_inpi_eu.LIVE


def test_a_filing_later_than_its_fetch_does_not_set_the_data_date():
    # data_date goes onto a public page: one source typo (filed 2027) must not make it say "data up to 2027".
    good = dict(rec("1", "Real", date="20261115"), _fetched="20261124")
    bad = dict(rec("2", "Typo", date="20270115"), _fetched="20261124")
    state = tm_inpi_eu.merge([good, bad])
    assert tm_inpi_eu.data_date(state) == "2026-11-15"
    assert tm_inpi_eu.future_dated_count(state) == 1
    assert len(list(tm_inpi_eu.rows(state))) == 2  # the mark is still indexed; only its date is ignored
    # filed on the fetch day itself is not future-dated
    same_day = dict(rec("3", "Today", date="20261124"), _fetched="20261124")
    assert tm_inpi_eu.data_date(tm_inpi_eu.merge([good, same_day])) == "2026-11-24"


def test_read_stamps_every_record_with_its_files_fetch_day(tmp_path):
    import os
    import pyarrow as pa
    import pyarrow.parquet as pq
    f = tmp_path / "EU_202611.parquet"
    pq.write_table(pa.Table.from_pylist([rec("1", "X", date="20261115")]), f)
    os.utime(f, (1795000000, 1795000000))  # 2026-11-18 (UTC)
    (r,) = tm_inpi_eu.read(tmp_path)
    assert r[tm_inpi_eu.FETCHED] == "20261118"
