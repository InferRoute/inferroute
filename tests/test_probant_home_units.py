"""Anteriora units on the home page: the /api/units route, the line at the top, and the check before a session.

The route asks the account service's balance (GET /api/anteriora/balance, through anteriora_billing.balance) at most
once a minute and never fails: no answer is {billing: "unknown"}, and the page then shows nothing. The page shows the
line only when billing is "units", and stops a session that would need a unit the account no longer has, saying so
where it was pressed. Ported 15 Nov from c2096f4 (22 Oct) onto today's code.

BALANCE below is the site's answer as its handler builds it (site-product src/app/api/anteriora/balance/route.ts):
`subscription.allowance` is already multiplied by the seats, and `used` is this period's use per unit — the same
two fields the account page prints as "{used} of {allowance} searches used this period", next to "{balances[unit]}
searches to use".
"""
import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from inferroute_cli import anteriora_billing as B
from inferroute_cli import probant_home as H

STATIC = Path(H.__file__).resolve().parent / "probant_web"

BALANCE = {"billing": "units", "balances": {"search": 12, "name_check": 5},
           "subscription": {"plan": "founder", "seats": 1, "status": "active",
                            "allowance": {"search": 15, "name_check": 40}, "used": {"search": 1}},
           "bought": True, "open": [{"unit": "search", "kind": "matter", "coversUntil": "2026-12-12T10:00:00.000Z",
                                     "left": 0.8}]}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    monkeypatch.delenv("IR_ANTERIORA_BILLING", raising=False)
    monkeypatch.setattr(B, "_answer", None)
    from inferroute_cli import config
    config.save("inf_" + "t" * 40, config.load().api_url)        # conftest's per-test credentials file
    from fastapi.testclient import TestClient
    h = H.Home()
    h.port = 45678
    c = TestClient(h.app(), base_url="http://127.0.0.1:45678")
    c.headers.update({"authorization": f"Bearer {h.token}"})
    return h, c


def _answers(monkeypatch, answer):
    calls = []

    def fake_get(path):
        calls.append(path)
        if isinstance(answer, Exception):
            raise answer
        return json.loads(json.dumps(answer))
    monkeypatch.setattr(B, "_get", fake_get)
    return calls


# ── the route ──

def test_billing_on_gives_units_left_and_the_plan_allowance_left(home, monkeypatch):
    _h, c = home
    calls = _answers(monkeypatch, BALANCE)
    got = c.get("/api/units").json()
    assert calls == ["/api/anteriora/balance"]
    assert got["billing"] == "units"
    assert got["search"] == {"left": 12, "plan_left": 14}          # 15 allowance - 1 used: "1 of 15 used" there
    assert got["name_check"] == {"left": 5, "plan_left": 40}       # nothing used yet this period
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", got["checked_at"])
    # Nothing else of the answer goes on; `plan` (a live plan or not) and `open` (units in use, 16 Nov) are derived.
    assert set(got) == {"billing", "checked_at", "search", "name_check", "plan", "open"}
    assert got["plan"] is True
    assert got["open"] == [{"unit": "search", "kind": "matter", "covers_until": "2026-12-12T10:00:00Z", "left": 0.8}]


def test_the_seats_are_already_in_the_sites_allowance_and_are_not_counted_twice(home, monkeypatch):
    _h, c = home
    two = {**BALANCE, "subscription": {**BALANCE["subscription"], "seats": 2,
                                       "allowance": {"search": 30, "name_check": 80}, "used": {"search": 7}}}
    _answers(monkeypatch, two)
    got = c.get("/api/units").json()
    assert got["search"] == {"left": 12, "plan_left": 23} and got["name_check"] == {"left": 5, "plan_left": 80}


def test_the_answer_also_refreshes_whether_sessions_need_a_unit(home, monkeypatch):
    _h, c = home
    _answers(monkeypatch, BALANCE)
    c.get("/api/units")
    assert B._answer is not None and B._answer[1] is True and B._cached()[1] is True


def test_no_live_subscription_means_no_plan_allowance(home, monkeypatch):
    _h, c = home
    lapsed = {**BALANCE, "subscription": {**BALANCE["subscription"], "status": "canceled"}}
    _answers(monkeypatch, lapsed)
    got = c.get("/api/units").json()
    assert got["search"] == {"left": 12, "plan_left": None} and got["name_check"] == {"left": 5, "plan_left": None}


def test_a_plan_without_an_allowance_for_a_unit_has_none_for_it(home, monkeypatch):
    _h, c = home
    names_only = {"billing": "units", "balances": {}, "subscription": {"plan": "names", "seats": 1, "status": "trialing",
                                                                         "allowance": {"name_check": 10}, "used": {}}}
    _answers(monkeypatch, names_only)
    got = c.get("/api/units").json()
    assert got["search"] == {"left": 0, "plan_left": None} and got["name_check"] == {"left": 0, "plan_left": 10}


def test_no_subscription_and_a_used_up_allowance(home, monkeypatch):
    _h, c = home
    _answers(monkeypatch, {"billing": "units", "balances": {"name_check": 1}, "subscription": None})
    got = c.get("/api/units").json()
    assert got["search"] == {"left": 0, "plan_left": None} and got["name_check"] == {"left": 1, "plan_left": None}


def test_billing_off_says_off_and_nothing_else(home, monkeypatch):
    _h, c = home
    _answers(monkeypatch, {"billing": "off", "balances": {"search": 3}, "subscription": None})
    got = c.get("/api/units").json()
    assert got["billing"] == "off" and "search" not in got and "name_check" not in got


@pytest.mark.parametrize("failure", [B.BillingError("no key"), B.BillingError("HTTP Error 401", 401),
                                     RuntimeError("boom")])
def test_no_answer_is_unknown_and_never_an_error(home, monkeypatch, failure):
    _h, c = home
    _answers(monkeypatch, failure)
    r = c.get("/api/units")
    assert r.status_code == 200 and r.json() == {"billing": "unknown"}


def test_a_slow_service_is_unknown_within_the_time_box(home, monkeypatch):
    _h, c = home
    monkeypatch.setattr(H, "UNITS_TIMEOUT", 0.2)

    def slow(path):
        time.sleep(2)
        return BALANCE
    monkeypatch.setattr(B, "_get", slow)
    t0 = time.monotonic()
    assert c.get("/api/units").json() == {"billing": "unknown"}
    assert time.monotonic() - t0 < 1.5


def test_the_answer_is_kept_for_a_minute_then_asked_again(home, monkeypatch):
    h, c = home
    calls = _answers(monkeypatch, BALANCE)
    first = c.get("/api/units").json()
    assert c.get("/api/units").json() == first and len(calls) == 1
    held_at, view = h.units
    h.units = (held_at - H.UNITS_TTL - 1, view)              # a minute later
    c.get("/api/units")
    assert len(calls) == 2
    assert H.UNITS_TTL == 60


def test_no_answer_is_kept_too_so_an_offline_page_does_not_ask_on_every_view(home, monkeypatch):
    _h, c = home
    calls = _answers(monkeypatch, B.BillingError("offline"))
    c.get("/api/units"), c.get("/api/units")
    assert len(calls) == 1


def test_a_new_key_asks_again(home, monkeypatch):
    h, c = home
    calls = _answers(monkeypatch, BALANCE)
    c.get("/api/units")
    from inferroute_cli import login
    monkeypatch.setattr(login, "_verify", lambda url, key: ("ok", 3))
    assert c.post("/api/key", json={"key": "inf_" + "u" * 40}).status_code == 200
    assert h.units is None
    c.get("/api/units")
    assert len(calls) == 2


def test_the_route_is_behind_the_page_key(home):
    _h, c = home
    assert c.get("/api/units", headers={"authorization": ""}).status_code == 401


def test_the_test_override_off_asks_nobody(home, monkeypatch):
    _h, c = home
    calls = _answers(monkeypatch, BALANCE)
    monkeypatch.setenv("IR_ANTERIORA_BILLING", "0")
    assert c.get("/api/units").json()["billing"] == "off" and calls == []


def _stamp(days_ago: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400 * days_ago))


def test_a_matter_says_whether_its_permit_still_covers_a_session(home, monkeypatch):
    _h, c = home
    from inferroute_cli import probant as S
    r = c.post("/api/matters", json={"client": "Acme", "matter": "cooling", "priority_date": "2020-01-01"})
    assert r.status_code == 200
    assert c.get("/api/matter?id=Acme/cooling").json()["unit_covered"] is False
    assert c.get("/api/overview").json()["matters"][0]["unit_covered"] is False
    rec = S.load_record("Acme", "cooling")
    rec["permit"] = {"id": "p1", "unit": "search", "state": "delivered", "at": _stamp(10), "account": B._account_tag()}
    S._write_record("Acme", "cooling", rec)
    assert c.get("/api/matter?id=Acme/cooling").json()["unit_covered"] is True
    assert c.get("/api/overview").json()["matters"][0]["unit_covered"] is True
    # Past PERMIT_DAYS; used up; taken under another key's account: each needs a new unit (before_session's rule).
    for change in ({"at": _stamp(31)}, {"used_up": True}, {"account": "0" * 16}):
        S._write_record("Acme", "cooling", {**rec, "permit": {**rec["permit"], **change}})
        assert c.get("/api/matter?id=Acme/cooling").json()["unit_covered"] is False, change
        assert c.get("/api/overview").json()["matters"][0]["unit_covered"] is False, change


# ── the page ──

JS = (STATIC / "home.js").read_text()


def test_the_page_words_and_the_buy_link():
    block = JS[JS.index("// ── Anteriora units"):JS.index("const localTime")]
    assert '"You have no searches left. Buy units at anteriora.inferroute.ai/account, then start again."' in block
    assert '"You have no name checks left. Buy units at anteriora.inferroute.ai/account, then start again."' in block
    # the no-units note's link, and the units dialog's main button (17 Nov: the bar's button opens the dialog)
    assert block.count('button("Buy units", "link", () => openLocal("https://anteriora.inferroute.ai/account/buy"))') == 1
    assert block.count('button("Buy units", "primary", () => openLocal("https://anteriora.inferroute.ai/account/buy"))') == 1
    assert 'u.billing === "units"' in block                   # "off" and "unknown" show nothing
    assert 'id="units"' in (STATIC / "home.html").read_text()
    assert "inferroute.ai/anteriora" not in JS


def test_the_page_never_waits_on_the_units_call():
    route = JS[JS.index("async function route()"):JS.index("function showNoKey")]
    assert "refreshUnits();" in route and "await refreshUnits" not in JS


def test_every_way_a_session_starts_checks_units_first():
    """Start a session and Check the names (card, matter page, session page), Continue, the names dialog, and
    Read it / Read these files: each asks unitsAllow before the request that starts the session."""
    start = JS[JS.index("async function startSession"):JS.index("function legalFooter")]
    assert start.index("unitsAllow(") < start.index("searchOfflineNow()") < start.index('api("/api/sessions"')
    assert JS.count('startSession(m.id, open, m.kind || "invention", { covered: m.unit_covered, at: ev.currentTarget })') == 1
    assert JS.count('startSession(m.id, refresh, isName ? "name" : "invention", { covered: m.unit_covered, at: ev.currentTarget })') == 1
    assert '"name", { covered, at: ev.currentTarget }' in JS                                           # check again
    cont = JS[JS.index('button("Continue from this session"'):]
    assert cont.index("unitsAllow(") < cont.index('api("/api/sessions"')
    names = JS[JS.index("function newMatterDialog"):]
    assert names.index('unitsAllow("name_check", false') < names.index('api("/api/matters"')
    doc = JS[JS.index("function readDocumentDialog"):]
    assert doc.index('unitsAllow("search", false') < doc.index('api("/api/intake", {')
    repo = JS[JS.index("function readRepoDialog"):]
    assert repo.index('unitsAllow("search", false') < repo.index("confirm: true")
    # Every request that starts a session is one of those (the two `auto` starts follow the names dialog's check).
    assert len(re.findall(r'api\("/api/sessions"', JS)) == 4


def _run_units_block(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    block = JS[JS.index("// ── Anteriora units"):JS.index("const localTime")]
    harness = """
const shown = { toasts: [], line: null, hidden: true };
const classes = () => ({ toggle() {} });
const box = { hidden: true, kids: [], classList: classes(), append(...k) { this.kids.push(...k); } };
const chip = { hidden: true, text: "", classList: classes(), addEventListener() {} };
const $ = (id) => (id === "units" ? box : id === "units-chip" ? chip : { hidden: true });
const document = { body: { classList: classes() } };
const dialog = () => {}, closeDialog = () => {};
const button = (label) => ({ tag: "button", label, setAttribute() {} });
// The shared words, as common.js defines them (16 Nov: the line reads them from there).
const count = (n, u) => `${n} ${u === "search" ? (n === 1 ? "search" : "searches") : (n === 1 ? "name check" : "name checks")}`;
const unitsSummary = (u) => {
  const n = (b) => Number((b || {}).left) || 0;
  const parts = [`${count(n(u.search), "search")} · ${count(n(u.name_check), "name_check")}`];
  const plan = [];
  if (u.search && u.search.plan_left != null) plan.push(count(Number(u.search.plan_left) || 0, "search"));
  if (u.name_check && u.name_check.plan_left != null) plan.push(count(Number(u.name_check.plan_left) || 0, "name_check"));
  if (plan.length) parts.push(`plan: ${plan.join(", ")} left this period`);
  return parts.join(" · ");
};
const inUseText = () => "", unitsExplained = () => [];
const fillUnitsChip = (b, u) => { b.text = unitsSummary(u); return b; };
const clear = (n) => { n.kids = []; };
const el = (tag, cls, ...kids) => ({ tag, cls, kids, text: kids.filter((k) => typeof k === "string").join("") });
const openLocal = () => {};
const toast = (t, l) => shown.toasts.push([l, t]);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
let answer = null;
const api = async () => answer;
""" + block + script
    r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


def test_the_line_and_the_pre_session_check_in_node():
    out = _run_units_block("""
(async () => {
  const res = {};
  answer = { billing: "units", search: { left: 12, plan_left: 14 }, name_check: { left: 5, plan_left: null } };
  await refreshUnits();
  res.line = chip.hidden ? null : chip.text;
  res.allowSearch = await unitsAllow("search", false, () => {});
  answer = { billing: "units", search: { left: 0, plan_left: 0 }, name_check: { left: 1, plan_left: null } };
  await refreshUnits();
  let msg = "";
  res.blockedUncovered = !(await unitsAllow("search", false, (t) => { msg = t; }));
  res.msg = msg;
  res.coveredStarts = await unitsAllow("search", true, () => {});
  res.unknownStartsWithWarning = await unitsAllow("search", undefined, () => {});
  res.toasts = shown.toasts;
  res.namesOk = await unitsAllow("name_check", false, () => {});
  answer = { billing: "units", search: { left: 0, plan_left: 3 }, name_check: { left: 0, plan_left: null } };
  await refreshUnits();
  res.planCounts = await unitsAllow("search", false, () => {});
  let nmsg = "";
  res.namesBlocked = !(await unitsAllow("name_check", false, (t) => { nmsg = t; }));
  res.nmsg = nmsg;
  for (const b of ["off", "unknown"]) {
    answer = { billing: b };
    await refreshUnits();
    res[b] = { hidden: box.hidden && chip.hidden, starts: await unitsAllow("search", false, () => {}) };
  }
  console.log(JSON.stringify(res));
})();
""")
    assert out["line"] == "12 searches · 5 name checks · plan: 14 searches left this period"   # the stub's words
    assert out["allowSearch"] is True
    assert out["blockedUncovered"] is True
    assert out["msg"] == "You have no searches left. Buy units at anteriora.inferroute.ai/account, then start again."
    assert out["coveredStarts"] is True                       # a matter whose permit is still valid needs no unit
    assert out["unknownStartsWithWarning"] is True and out["toasts"]
    assert out["toasts"][0] == ["info", "You have no searches left. A matter searched in the last 30 days needs none; "
                                        "otherwise buy units at anteriora.inferroute.ai/account."]
    assert out["namesOk"] is True and out["planCounts"] is True
    assert out["namesBlocked"] is True
    assert out["nmsg"] == "You have no name checks left. Buy units at anteriora.inferroute.ai/account, then start again."
    assert out["off"] == {"hidden": True, "starts": True} and out["unknown"] == {"hidden": True, "starts": True}


def test_the_30_days_in_the_warning_is_the_permit_lifetime():
    assert B.PERMIT_DAYS == 30 and "in the last 30 days" in JS
