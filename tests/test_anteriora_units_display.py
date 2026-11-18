"""The units DISPLAY (16 Nov, Henry's test): what the home page, the matter cards and pages and the session page say about
units. A display only: what a session may use is decided by the account service and the relay (see units_view)."""
import datetime as dt
import io
import json
import shutil
import subprocess
import urllib.error
from pathlib import Path

import pytest

from inferroute_cli import anteriora_billing as B
from inferroute_cli import probant_home as H

ROOT = Path(__file__).resolve().parents[1]
COMMON = ROOT / "inferroute_cli" / "probant_web" / "common.js"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


@pytest.fixture(autouse=True)
def _no_cache(monkeypatch):
    H.forget_units()
    monkeypatch.setattr(B, "_account_tag", lambda: "acct")
    yield
    H.forget_units()


def test_a_key_the_service_does_not_take_for_anteriora_is_said_not_hidden(monkeypatch):
    def refuse(_t):
        raise B.BillingError("HTTP Error 402", 402, "permit_wrong_product")
    monkeypatch.setattr(B, "balance", refuse)
    monkeypatch.delenv("IR_ANTERIORA_BILLING", raising=False)
    assert H.units_view() == {"billing": "key", "code": "permit_wrong_product"}


def test_any_other_refusal_still_shows_nothing(monkeypatch):
    def refuse(_t):
        raise B.BillingError("could not reach", 0)
    monkeypatch.setattr(B, "balance", refuse)
    monkeypatch.delenv("IR_ANTERIORA_BILLING", raising=False)
    assert H.units_view() == {"billing": "unknown"}


def test_the_balance_call_keeps_the_sites_refusal_code(monkeypatch):
    body = json.dumps({"error": {"type": "billing_error", "code": "permit_wrong_product",
                                 "message": "This is not an Anteriora key."}}).encode()

    def opener(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", {}, io.BytesIO(body))
    monkeypatch.setattr(B, "_open", opener)
    monkeypatch.setattr(B, "_key", lambda: "inf_x")
    with pytest.raises(B.BillingError) as e:
        B._get("/api/anteriora/balance")
    assert (e.value.status, e.value.code) == (402, "permit_wrong_product")


def test_an_unlisted_code_is_not_kept(monkeypatch):
    body = json.dumps({"error": {"code": "something_new"}}).encode()
    monkeypatch.setattr(B, "_open", lambda req, timeout: (_ for _ in ()).throw(
        urllib.error.HTTPError(req.full_url, 402, "x", {}, io.BytesIO(body))))
    monkeypatch.setattr(B, "_key", lambda: "inf_x")
    with pytest.raises(B.BillingError) as e:
        B._get("/x")
    assert e.value.code == ""


def matter(state="delivered", at=None, kind="invention", **extra):
    return {"client": "Personal", "matter": "m", "kind": kind,
            "permit": {"id": "p1", "state": state, "at": iso(at or NOW - dt.timedelta(days=1)), "account": "acct", **extra}}


def test_a_matter_with_no_unit_says_its_next_session_takes_one():
    assert H.unit_info({"client": "Personal", "matter": "m"}) == {"unit": "search", "kind": "matter", "state": "none"}
    assert H.unit_info({"client": "P", "matter": "n", "kind": "name"})["unit"] == "name_check"


def test_a_delivered_unit_covers_the_matter_for_30_days_from_when_it_was_taken():
    taken = NOW - dt.timedelta(days=2)
    got = H.unit_info(matter(at=taken))
    assert got["state"] == "covered"
    assert got["taken_at"] == iso(taken) and got["covers_until"] == iso(taken + dt.timedelta(days=30))
    assert "left" not in got


def test_an_unsettled_unit_is_pending_and_one_past_its_window_covers_nothing():
    assert H.unit_info(matter(state="issued", at=NOW - dt.timedelta(minutes=5)))["state"] == "pending"
    assert H.unit_info(matter(state="issued", at=NOW - dt.timedelta(hours=7)))["state"] == "none"
    assert H.unit_info(matter(at=NOW - dt.timedelta(days=31)))["state"] == "none"


def test_a_used_up_unit_and_another_accounts_unit_are_said_as_such():
    assert H.unit_info(matter(used_up=True))["state"] == "used_up"
    rec = matter()
    rec["permit"]["account"] = "someone-else"
    assert H.unit_info(rec)["state"] == "none"


def test_what_is_left_comes_from_the_service_matched_by_unit_kind_and_cover_end():
    taken = NOW - dt.timedelta(days=3)
    site_until = taken + dt.timedelta(days=30, minutes=2)          # the site's clock, two minutes off
    units = {"billing": "units", "open": [
        {"unit": "name_check", "kind": "matter", "covers_until": iso(site_until), "left": 0.5},   # wrong unit
        {"unit": "search", "kind": "matter", "covers_until": iso(site_until), "left": 0.1}]}
    got = H.unit_info(matter(at=taken), units)
    assert got["left"] == 0.1 and got["covers_until"] == iso(site_until)
    far = {"billing": "units", "open": [{"unit": "search", "kind": "matter",
                                          "covers_until": iso(taken + dt.timedelta(days=31)), "left": 0.1}]}
    assert "left" not in H.unit_info(matter(at=taken), far)


def test_units_in_use_name_the_matter_on_this_computer_and_only_once(monkeypatch):
    taken = NOW - dt.timedelta(days=1)
    rec = matter(at=taken)
    monkeypatch.setattr(H, "_local_permits", lambda: [{"id": "Personal/m", "rec": rec}])
    raw = [{"unit": "search", "kind": "matter", "coversUntil": iso(taken + dt.timedelta(days=30)), "left": 0.99},
           {"unit": "search", "kind": "matter", "coversUntil": iso(taken + dt.timedelta(days=30)), "left": 0.5},
           {"unit": "search", "kind": "reading", "coversUntil": iso(NOW + dt.timedelta(hours=2)), "left": 1},
           {"unit": "bogus", "coversUntil": iso(NOW)}, "junk"]
    got = H._open_with_matters(raw)
    assert [o.get("matter") for o in got] == ["Personal/m", None, None]
    assert got[2]["kind"] == "reading"


def test_the_matter_list_and_the_session_page_carry_the_unit(monkeypatch, tmp_path):
    monkeypatch.setattr(H, "units_view", lambda: {"billing": "units", "search": {"left": 3, "plan_left": None},
                                                  "name_check": {"left": 1, "plan_left": None}, "open": []})
    monkeypatch.setattr(H.S, "load_record", lambda c, m: matter())
    got = H.session_unit("Personal", "m")
    assert got["units"]["search"]["left"] == 3 and got["unit"]["state"] == "covered"
    assert H.session_unit("", "", "")["unit"] is None


def _js(expr):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    src = ("const window = {}; const document = {createElement: (t) => ({tag: t, children: [], append(...c) "
           "{ this.children.push(...c); }}), createTextNode: (t) => t, createDocumentFragment: () => ({append() {}})};\n"
           + COMMON.read_text() + f"\nconst U = window.ProbantUI;\nconsole.log(JSON.stringify({expr}));")
    out = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_words_for_each_state():
    taken, until = "2026-11-15T14:12:38Z", "2026-12-15T14:12:38Z"
    words = _js("[U.unitStateText({unit: 'search', kind: 'matter', state: 'none'}, false),"
                " U.unitStateText({unit: 'search', kind: 'matter', state: 'none'}, true),"
                f" U.unitStateText({{unit: 'search', kind: 'matter', state: 'covered', taken_at: '{taken}', covers_until: '{until}'}}, false),"
                f" U.unitStateText({{unit: 'search', kind: 'matter', state: 'covered', taken_at: '{taken}', covers_until: '{until}', left: 0.1}}, true),"
                " U.unitStateText({unit: 'name_check', kind: 'matter', state: 'used_up'}, false),"
                f" U.unitStateText({{unit: 'name_check', kind: 'matter', state: 'pending', taken_at: '{taken}'}}, false),"
                " U.unitsSummary({search: {left: 1}, name_check: {left: 0, plan_left: 2}})]")
    assert words[0] == "The next session on this matter uses 1 search."
    assert words[1] == "next session uses 1 search"
    assert words[2].startswith("This matter is covered by 1 search taken on 15 Nov: its sessions run without another unit until 15 Dec")
    assert words[3] == "unit nearly used up"
    assert words[4] == "This matter's unit is used up. The next session uses 1 name check."
    assert "If that session fails before it starts work, the unit is given back." in words[5]
    assert words[6] == "1 search · 0 name checks · plan: 2 name checks left this period"


def test_the_explanation_never_shows_a_permit_id_or_a_count_of_what_is_left():
    src = COMMON.read_text()
    block = src[src.index("function unitsState"):src.index("return { el, clear")]
    assert "permit" not in block.lower().replace("// ", "")
    assert "o.left)" in block and "Math.round" not in block      # left is only ever said in words


def test_units_in_use_carry_a_noun():
    got = _js("[U.inUseText([{unit: 'search'}]), U.inUseText([{unit: 'name_check'}, {unit: 'name_check'}]),"
              " U.inUseText([{unit: 'search'}, {unit: 'name_check'}]), U.inUseText([])]")
    assert got == ["1 search in use", "2 name checks in use", "2 in use", ""]


def test_the_explanation_says_what_the_app_does_when_a_unit_runs_out():
    block = COMMON.read_text()
    assert "If a matter reaches it, the next session takes another unit." in block
    assert "says so before" not in block.replace("// Not \"Anteriora says so before\"", "")
    assert "checking its names again" not in block


def test_the_dialog_promises_what_the_pricing_page_does():
    src = COMMON.read_text()
    assert "up to 25 patent searches" in src and "up to 50" not in src
    assert "Or one reading of a document or repository, within 6 hours." in src and "up to 15 searches" not in src


def _js_dom(expr):
    """_js with a fake DOM that has text, classes and attributes: enough for fillUnitsChip."""
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not installed")
    dom = """
const mkNode = (tag) => {
  const n = { tag, children: [], cls: new Set(), attrs: {}, title: "",
    append(...c) { for (const x of c) if (x !== "" && x != null) this.children.push(typeof x === "string" ? { text: x } : x); },
    get firstChild() { return this.children[0] || null; },
    removeChild(c) { this.children.splice(this.children.indexOf(c), 1); },
    setAttribute(k, v) { this.attrs[k] = v; },
    get textContent() { return this.text !== undefined ? this.text : this.children.map((c) => c.textContent !== undefined ? c.textContent : c.text).join(""); },
    set textContent(v) { this.children = [{ text: String(v) }]; },
  };
  n.classList = { toggle: (c, on) => (on ? n.cls.add(c) : n.cls.delete(c)), contains: (c) => n.cls.has(c), add: (c) => n.cls.add(c) };
  Object.defineProperty(n, "className", { set(v) { for (const c of String(v).split(" ")) if (c) n.cls.add(c); } });
  return n;
};
const window = {};
const document = { createElement: mkNode, createTextNode: (t) => ({ text: t }), createDocumentFragment: () => mkNode("frag") };
"""
    src = dom + COMMON.read_text() + f"\nconst U = window.ProbantUI;\nconsole.log(JSON.stringify({expr}));"
    out = subprocess.run([node, "-e", src], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_the_units_button_in_the_top_bar():
    """17 Nov (Henry: the line under the bar looked odd): one button in the bar on both pages, the counts in bold,
    plan units counted as left, amber only when nothing is left; a session page names only its own kind of unit."""
    got = _js_dom("""(() => {
      const mk = () => document.createElement('button');
      const a = U.fillUnitsChip(mk(), {search: {left: 29}, name_check: {left: 1, plan_left: 2}}, '2 in use');
      const b = U.fillUnitsChip(mk(), {search: {left: 0}, name_check: {left: 0}}, '');
      const c = U.fillUnitsChip(mk(), {search: {left: 1}, name_check: {left: 0}}, 'covered until 15 Dec', 'search');
      const d = U.fillUnitsChip(mk(), {search: {left: 4}, name_check: {left: 0}}, '', 'name_check');
      return [a.textContent, a.classList.contains('units-chip-empty'), b.textContent, b.classList.contains('units-chip-empty'),
              c.textContent, d.textContent];
    })()""")
    assert got == ["29 searches · 3 name checks left · 2 in use", False, "No units left", True,
                   "1 search left · covered until 15 Dec", "No name checks left"]
    for page in ("home.html", "index.html"):
        html = (COMMON.parent / page).read_text()
        top = html[html.index('<header class="top">'):html.index("</header>")]
        assert 'id="units-chip"' in top, page
    assert "session-units" not in (COMMON.parent / "index.html").read_text()
