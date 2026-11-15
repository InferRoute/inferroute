"""The attorney-facing trust summary may only say what its checks proved.

Each test below is a sentence the card must NOT be able to say under the stated conditions, or a state it
must not report as better than it is. The summary is built from fixtures shaped like the real inputs: a
model receipt, the search verifier's /enclave answer, and the launcher's confinement label.
"""
import json
from types import SimpleNamespace

import pytest

from inferroute_cli import probant_trust as T
from inferroute_local import netns
from inferroute_local.confidential import attest

ADDRESS = netns.ADDRESS_LEVEL_LABEL


def _receipt(ok=True, limitations=(), verdict="confidential"):
    checks = {n: {"ok": ok, "why": "w", "label": n} for n in (*attest.REQUIRED, *attest.REQUIRED_ONLINE)}
    return SimpleNamespace(verdict=verdict, checks=checks, limitations=list(limitations),
                           verified_at="2026-09-17T14:58:28Z", started_at="2026-09-17T14:58:28Z", refusal="")


def _search(ok=True, reference=None, test_roots=False, refusal=None, identity=None):
    """`reference={"ok": True}` is the verifier's startup check of the signed file; `identity` is the live
    step comparing THIS enclave with it. By default a verified reference comes with a passing identity step."""
    steps = [{"ok": ok, "step": "hardware report", "detail": "version 3"}]
    if identity is None:
        identity = bool(reference and reference.get("ok"))
    if reference is not None:
        steps.append({"ok": identity, "step": "enclave identity (InferRoute's policy, index, encoders)", "detail": "d"})
    out = {"ok": ok, "test_roots": test_roots, "refusal": refusal, "steps": steps,
           "enclave": {"host_data": "380e3707bca09f61", "index_snapshot": "idx@1", "enclave_key": "f1416f1a"}}
    if reference is not None:
        out["reference"] = reference
    return out


def _text(summary) -> str:
    return json.dumps(summary, ensure_ascii=False)


def _item(summary, key):
    return next(i for i in summary["items"] if i["key"] == key)


def test_everything_verified_reads_private():
    s = T.build(_receipt(), _search(reference={"ok": True}), ADDRESS, matter="Acme/cooling", date_bound="2020-01-01")
    assert s["verdict"] == "private"
    # Three checks, each one a check that PASSED or did not. What the professional controls is not a fourth
    # item with a hollow dot beside them (20 Sep) — it is one line, and it is still said.
    assert [i["state"] for i in s["items"]] == [T.OK, T.OK, T.OK]
    assert [i["key"] for i in s["items"]] == ["ai", "search", "computer"]
    assert "your marks are yours alone" in s["control_note"]


def test_search_is_never_called_inferroutes_without_the_signed_reference():
    # A bare fingerprint pin says "the software this computer expects" — identity with InferRoute is a claim
    # only the signed reference, checked live, can earn. Neither the item nor the limits may make it.
    s = T.build(_receipt(), _search(), ADDRESS, date_bound="2020-01-01")
    search = _item(s, "search")
    assert search["state"] == T.OK
    assert "InferRoute" not in search["summary"] and "InferRoute" not in " ".join(search["points"])
    assert "matches InferRoute's signed reference" not in " ".join(s["limits"])
    signed = T.build(_receipt(), _search(reference={"ok": True}), ADDRESS, date_bound="2020-01-01")
    assert "run by InferRoute" in _item(signed, "search")["summary"]
    assert "matches InferRoute's signed reference" in " ".join(signed["limits"])


def test_an_authentic_reference_alone_does_not_earn_the_identity_line():
    # The reference file verified, but nothing compared THIS enclave with it: no "run by InferRoute".
    s = T.build(_receipt(), _search(reference={"ok": True}, identity=False), ADDRESS)
    assert "run by InferRoute" not in _item(s, "search")["summary"]
    assert "InferRoute's own" not in " ".join(s["limits"])
    assert T.search_is_inferroutes(_search(reference={"ok": True}, identity=True))


def test_a_failed_reference_does_not_earn_the_identity_line():
    s = T.build(_receipt(), _search(reference={"ok": False}), ADDRESS)
    assert "run by InferRoute" not in _item(s, "search")["summary"]


def test_an_unverified_ai_machine_blocks_and_says_nothing_was_sent():
    s = T.build(_receipt(ok=False), _search(reference={"ok": True}), ADDRESS)
    assert s["verdict"] == "blocked"
    assert _item(s, "ai")["state"] == T.FAIL
    assert "nothing was sent" in s["headline"]


def test_a_refused_session_is_blocked_even_if_every_check_row_passed():
    s = T.build(_receipt(verdict="refused"), _search(), ADDRESS)
    assert s["verdict"] == "blocked"


def test_a_missing_check_row_is_not_read_as_a_pass():
    r = _receipt()
    r.checks = {}
    assert T.build(r, _search(), ADDRESS)["verdict"] == "blocked"


@pytest.mark.parametrize("search,state", [
    (_search(ok=False, refusal="the enclave did not answer"), T.FAIL),
    (_search(test_roots=True), T.WARN),
])
def test_a_search_machine_that_FAILED_a_check_is_never_private(search, state):
    """A search machine that was checked and fell short is a real weakening: it exists, it is reachable, and
    something about it did not verify. That is "Partly protected". An ABSENT search is a different thing —
    see the test below, which this parametrise used to contradict."""
    s = T.build(_receipt(), search, ADDRESS)
    assert _item(s, "search")["state"] == state
    assert s["verdict"] == "limited"


def test_no_search_at_all_is_MORE_private_and_must_not_read_as_degraded():
    """Henry, 22 Sep, using the product: "if this is just the mcp not being up why do we need to tell the
    user 'Partly protected'". He was right, and it was a logic error rather than wording: OFF was folded in
    with FAIL and WARN. With no search machine there is no second machine and no route off this computer at
    all — strictly MORE confidentiality — and telling a professional their client's invention is only partly
    protected, when nothing can leave the building, is the most damaging thing this panel can get wrong.
    search_item()'s intake branch already made exactly this argument; this path contradicted it."""
    s = T.build(_receipt(), None, ADDRESS)
    assert _item(s, "search")["state"] == T.OFF
    assert s["verdict"] == "private"
    assert "Partly checked" not in _text(s)
    head = s["headline"]
    assert "the AI model" in head and "the patent search service" not in head   # never claim a machine we did not check
    assert "so this session sends nothing to a search machine" in head
    # The item itself leads with what it protects, not with what is absent.
    assert "nothing is sent to a search machine" in _item(s, "search")["summary"]
    # Precise, never absolute (claims-v3; rc 0.9.125 D10): no "nothing can leave this computer".
    assert "can leave" not in _text(s) and "leave this computer" not in head


def test_reading_a_document_offers_no_search_and_says_so_without_alarm():
    """Intake mode has no search TOOL at all. It was already worded correctly and was still being counted as
    a degraded state in the verdict — and it would have claimed "two sealed machines" when one was checked."""
    s = T.build(_receipt(), None, ADDRESS, mode="intake")
    assert _item(s, "search")["state"] == T.INFO
    assert s["verdict"] == "private"
    assert "the AI model" in s["headline"]
    assert "while reading a document" in s["headline"]


def test_a_verified_search_machine_is_the_only_thing_that_earns_two_machines():
    s = T.build(_receipt(), _search(), ADDRESS)
    assert s["verdict"] == "private" and "the patent search service" in s["headline"]


def test_an_unreachable_search_machine_is_said_plainly():
    s = T.build(_receipt(), _search(ok=False, refusal="the enclave did not answer"), ADDRESS)
    assert "isn't answering" in _item(s, "search")["points"][0]


def test_test_roots_are_named_as_a_test():
    s = T.build(_receipt(), _search(test_roots=True, reference={"ok": True}), ADDRESS)
    assert "TEST" in _item(s, "search")["summary"]


@pytest.mark.parametrize("label,state", [
    ("unconfined (developer override)", T.FAIL),
    ("not confined", T.FAIL),
    ("best-effort (port-level; not required)", T.WARN),
    ("require (address-level egress enforced or the session does not start)", T.WARN),
])
def test_anything_short_of_the_address_level_box_is_not_private(label, state):
    s = T.build(_receipt(), _search(reference={"ok": True}), label)
    assert _item(s, "computer")["state"] == state
    assert s["verdict"] == "limited"


def test_a_new_or_pending_build_caveat_reaches_the_card():
    lim = {"id": "new-build", "text": "This build is new to InferRoute."}
    s = T.build(_receipt(limitations=[lim]), _search(reference={"ok": True}), ADDRESS)
    ai = _item(s, "ai")
    assert ai["state"] == T.WARN and lim["text"] in ai["points"]
    assert s["verdict"] == "limited"


def test_the_date_bound_is_stated_when_the_matter_has_one():
    s = T.build(_receipt(), _search(), ADDRESS, date_bound="2020-01-01")
    assert any("2020-01-01" in p for p in _item(s, "search")["points"])


def test_it_never_claims_more_than_the_hardware_can_show():
    # NVIDIA does not report a GPU's confidential-computing mode, and no attestation proves what software kept.
    s = _text(T.build(_receipt(), _search(reference={"ok": True}), ADDRESS, date_bound="2020-01-01")).lower()
    for claim in ("confidential mode", "keeps nothing", "retains nothing", "guarantee", "proves novelty", "cannot be hacked"):
        assert claim not in s
    assert "doesn't prove novelty" in s


def test_it_names_no_model_provider_and_prints_no_host():
    s = _text(T.build(_receipt(), _search(reference={"ok": True}), ADDRESS)).lower()
    assert "operator.example" not in s and "http" not in s


def test_the_card_renders_every_state_without_error():
    from rich.console import Console
    c = Console(width=100, record=True)
    for summary in (T.build(_receipt(), _search(reference={"ok": True}), ADDRESS, matter="A/b"),
                    T.build(_receipt(ok=False), None, "not confined", matter="A/b"),
                    T.build(_receipt(), _search(ok=False, refusal="x"), "best-effort (port-level; not required)")):
        T.render_card(summary, c)
    out = c.export_text()
    assert "What this can't prove" in out and "anteriora proof A/b" in out


def test_a_failed_technical_row_is_never_under_connections_checked():
    """The panel's verdict is derived from every check it shows. A search answer that says ok while one of
    its own steps failed (the panel draws that step with a red cross under "More") must not read as checked."""
    search = _search(reference={"ok": True})
    search["steps"].append({"ok": False, "step": "index snapshot", "detail": "does not match"})
    s = T.build(_receipt(), search, ADDRESS)
    item = _item(s, "search")
    assert item["state"] == T.WARN and "did not pass" in item["summary"]
    assert s["verdict"] == "limited" and "Partly checked" in s["headline"]



@pytest.mark.parametrize("search,mode", [(_search(reference={"ok": True}), "matter"), (None, "matter"),
                                         (None, "intake"), (None, "names")])
def test_the_headline_does_not_sell_on_encryption(search, mode):
    """Henry, 22 Oct: "encrypted" as a selling point reads weaker than what the app does. The approved wording
    says what it is sealed TO: the machine this computer verified. "Encrypted" stays in the technical
    explanation one level down."""
    s = T.build(_receipt(), search, ADDRESS, mode=mode)
    assert s["verdict"] == "private"
    assert "encrypt" not in s["headline"].lower()
    assert "sealed on this computer to the verified machine" in s["headline"]
    assert not any("encrypt" in p.lower() for p in _item(s, "ai")["points"])


def test_the_page_does_not_sell_on_encryption():
    """User-facing selling lines in the page and the home page. Technical explanations keep the word."""
    from pathlib import Path
    web = Path(T.__file__).resolve().parent / "probant_web"
    for name in ("index.html", "app.js", "home.js"):
        text = (web / name).read_text()
        for old in ("Everything you type is encrypted", "The AI receives text encrypted", "sealed searches leave, encrypted",
                    "encrypted here ·", "then encrypts your text", "is encrypted on this computer to a machine",
                    "then sent encrypted to", "Encrypted to their key"):
            assert old not in text, f"{name}: {old}"


def _verifier_answer(detail, step="search enclave reachable"):
    """The verifier's /enclave answer when its first step fails, exactly as search_verifier builds it."""
    return {"ok": False, "test_roots": False, "enclave": {}, "refusal": f"{step}: {detail}",
            "steps": [{"ok": False, "step": step, "detail": detail}]}


NOTHING_ANSWERED = ("nothing answered — no connection. The search machine is probably not running; "
                    "this is a connection failure, NOT a failed verification")


def test_a_search_machine_that_is_switched_off_reads_as_an_outage_not_a_trust_failure():
    """0.9.124 end-to-end test: the search machine's name did not resolve, and the panel showed a red cross,
    "Could not be verified", and "Partly checked". An outage is neutral, and says nothing was sent."""
    s = T.build(_receipt(), _verifier_answer(NOTHING_ANSWERED), ADDRESS, matter="A/b")
    item = _item(s, "search")
    assert item["state"] == T.OFF and item.get("offline") is True
    assert item["summary"] == "Not available right now, nothing was sent to it."
    assert "verif" not in item["summary"].lower()
    assert not any(not r["ok"] for r in item["technical"])          # no red cross one level down either
    assert s["verdict"] == "private" and "Partly checked" not in s["headline"]
    assert "offline right now" in s["headline"] and "the patent search service" not in s["headline"]


@pytest.mark.parametrize("detail", [
    "answered 500, not with an offer — something is listening there, but it is not serving a sealed search",
    "answered, but not with a usable offer (ValueError) — something is listening there",
])
def test_something_answering_wrongly_stays_a_failed_verification(detail):
    """Reached, but not a sealed search: that IS trust-relevant and keeps its red cross."""
    s = T.build(_receipt(), _verifier_answer(detail), ADDRESS)
    assert _item(s, "search")["state"] == T.FAIL
    assert not _item(s, "search").get("offline")
    assert s["verdict"] == "limited"


def test_a_failed_check_after_the_machine_answered_is_never_an_outage():
    answer = _verifier_answer(NOTHING_ANSWERED)
    answer["steps"].insert(0, {"ok": True, "step": "search enclave reachable", "detail": "offer received"})
    answer["steps"].append({"ok": False, "step": "hardware report", "detail": "bad signature"})
    assert not T.search_offline(answer)
    assert _item(T.build(_receipt(), answer, ADDRESS), "search")["state"] == T.FAIL


def test_no_panel_or_session_end_makes_an_absolute_claim_about_this_computer():
    """rc 0.9.125 e2e (D10): "plaintext that left this computer: 0 bytes" at session end and "nothing can leave this
    computer for a search machine at all" in the reading panel. claims-v3: no absolute claims, never "nothing leaves
    your computer"."""
    from pathlib import Path
    for mode in ("intake", "matter", "names"):
        s = T.build(_receipt(), None, ADDRESS, mode=mode)
        text = _text(s) + s["headline"]
        assert "can leave" not in text and "at all" not in s["headline"], (mode, text)
    web = Path(T.__file__).resolve().parent / "probant_web"
    for name in ("app.js", "home.js"):
        js = (web / name).read_text()
        assert "plaintext that left this computer" not in js and "Nothing can leave this computer" not in js


def _tdx(**kw):
    s = _search(**kw)
    s["enclave"] = {**s["enclave"], "tee": "intel-tdx"}
    return s


def test_the_tdx_search_machine_is_named_as_what_it_is_not_the_retired_azure_lane():
    # 0.9.135 described the live Intel TDX / Google Cloud machine as "AMD SEV-SNP on Microsoft Azure".
    t = _text(T.build(_receipt(), _tdx(reference={"ok": True}), ADDRESS))
    assert "Intel TDX on Google Cloud" in t and "Intel's and Google's own keys" in t
    assert "SEV-SNP" not in t and "Azure" not in t
    assert "Not InferRoute, not Google, can read it" in t
    assert T.TDX_CAVEAT in t


def test_the_outside_check_is_said_to_be_requested_not_done():
    t = _text(T.build(_receipt(), _tdx(reference={"ok": True}), ADDRESS)).lower()
    assert "no one outside inferroute has completed it yet" in t
    assert "no one outside inferroute has rebuilt it yet" in t
    for claim in ("independently confirmed", "independently verified", "has been audited", "audit confirmed"):
        assert claim not in t


def test_an_azure_offer_keeps_the_azure_wording():
    t = _text(T.build(_receipt(), _search(reference={"ok": True}), ADDRESS))
    assert "SEV-SNP on Microsoft Azure" in t and "Intel TDX on Google Cloud" not in t


def test_the_tdx_panel_says_the_reference_is_on_the_public_log():
    t = _text(T.build(_receipt(), _tdx(reference={"ok": True}), ADDRESS))
    assert T.TDX_PUBLIC_LOG in t
    t = _text(T.build(_receipt(), _search(reference={"ok": True}), ADDRESS))
    assert T.TDX_PUBLIC_LOG not in t


def test_the_card_summaries_say_the_check_ran_locally():
    # 15 Nov copy change (cleared by privacy and Henry): "checked at HH:MM" left open WHO checked; the check
    # runs on this computer, so the three summaries say "checked locally at". Nothing else on the cards moves.
    signed = T.build(_receipt(), _search(reference={"ok": True}), ADDRESS, date_bound="2020-01-01")
    plain = T.build(_receipt(), _search(), ADDRESS, date_bound="2020-01-01")
    assert _item(signed, "ai")["summary"].startswith("Sealed machine, checked locally at ")
    assert _item(signed, "search")["summary"].startswith("Sealed machine run by InferRoute, checked locally at ")
    assert _item(plain, "search")["summary"].startswith("Sealed machine, checked locally at ")
    for s in (signed, plain):
        for key in ("ai", "search"):
            assert "checked at" not in _item(s, key)["summary"]


def test_a_genuine_machine_with_an_unknown_contract_tells_the_person_to_update():
    """15 Nov 2026, the v19 switch: 0.9.139 met InferRoute's machine with a contract it did not know and said only
    "plaintext-handling contract … refusing to seal". Now: still refused, and the first point says to update. An
    UNIDENTIFIED machine with an unknown contract never gets that advice (updating would not make it trustworthy)."""
    from inferroute_cli import probant_trust as T
    ident = {"step": "enclave identity (InferRoute's policy, index, encoders)", "ok": True, "detail": ""}
    contract = {"step": "plaintext-handling contract is present", "ok": False,
                "detail": "missing or unrecognized plaintext-handling contract; refusing to seal"}
    newer = {"ok": False, "steps": [ident, contract],
             "refusal": "plaintext-handling contract is present: missing or unrecognized plaintext-handling contract; refusing to seal"}
    assert T.search_contract_too_new(newer)
    unknown = {**newer, "steps": [{**ident, "ok": False}, contract]}
    assert not T.search_contract_too_new(unknown)
    assert not T.search_contract_too_new({**newer, "steps": [contract]})
    assert not T.search_contract_too_new({"ok": True, "steps": [ident]})
    assert T.TOO_OLD_WORDS == ("This version of Anteriora is too old for the current search machine. "
                               "Run the install command again to update.")


def test_the_search_card_puts_the_update_advice_first_and_still_refuses():
    from inferroute_cli import probant_trust as T
    ident = {"step": "enclave identity (InferRoute's policy, index, encoders)", "ok": True, "detail": ""}
    contract = {"step": "plaintext-handling contract is present", "ok": False,
                "detail": "missing or unrecognized plaintext-handling contract; refusing to seal"}
    item = T.search_item({"ok": False, "steps": [ident, contract],
                          "refusal": "plaintext-handling contract is present: missing or unrecognized plaintext-handling contract; refusing to seal"})
    assert item["state"] == T.FAIL and item["summary"] == "Could not be verified, so no search will be sent."
    assert item["points"][0] == T.TOO_OLD_WORDS and "refusing to seal" in item["points"][1]


def test_the_help_page_and_the_export_never_claim_the_closed_box_unconditionally():
    """anteriora-privacy 15 Nov: a default Ubuntu 24.04 install has no AppArmor profile and gets PORT-level
    confinement. The help page said "closed box: no internet" to everyone, and the export coloured a port-level
    label green."""
    from pathlib import Path
    from inferroute_cli import probant_trust as T
    root = Path(T.__file__).parent
    js = (root / "probant_web" / "home.js").read_text()
    assert "The assistant works in a closed box: no internet, and no files beyond the matter's folder." not in js
    assert "The panel says which kind on this computer" in js
    exp = (root / "probant_export.py").read_text()
    assert 'else "ok" if probant_trust.closed_box(str(conf)) else "warn"' in exp
