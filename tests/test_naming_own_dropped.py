from inferroute_cli.naming_demo.server import split_own


def test_every_left_out_name_has_a_reason():
    kept, dropped = split_own("Fieldtap, Tickrecorder, ab, fieldtap, Querytape Tapeside Whatheld Neartape Answertape")
    assert kept == ["Fieldtap", "Querytape", "Tapeside", "Whatheld", "Neartape"]
    assert {d["name"]: d["reason"] for d in dropped} == {
        "Tickrecorder": "over 11 letters: not screened",
        "ab": "under 4 letters",
        "fieldtap": "given twice",
        "Answertape": "over the 5-name limit",
    }


def test_empty_input():
    assert split_own("") == ([], [])
    assert split_own(" , ,") == ([], [])
