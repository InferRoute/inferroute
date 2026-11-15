"""A session ends after a while with nothing happening, and an ended session can be continued (Henry, 15 Nov).

An open session holds the matter's one-session lock, the assistant program and an unsettled billing permit. It now
ends after probant_web.IDLE_MINUTES with no message, no answer and no tool call, the way the home page's End ends it,
never mid-turn or with a search in flight; the page warns first, with "Keep it open". Name checks get the same
"Continue from this session" as invention sessions.
"""
import asyncio
import collections
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from inferroute_cli import probant as S
from inferroute_cli import probant_home as H
from inferroute_cli import probant_web as W

STATIC = Path(W.__file__).resolve().parent / "probant_web"
NAME_SID = "20261023T160900Z-0a1b2c3d"


class _Stdin:
    def __init__(self):
        self.closed = False
        self.written = []

    def write(self, b):
        self.written.append(b)

    async def drain(self):
        return None

    def is_closing(self):
        return self.closed

    def close(self):
        self.closed = True


def _bridge(tmp_path, mode="matter"):
    (tmp_path / "disclosure.md").write_text("# Disclosure\n\nA kettle.\n")
    b = W.Bridge(matter="Acme/kettle", date_bound="2020-01-01", workspace=tmp_path,
                 summary={"verdict": "private", "items": [], "limits": []}, search_endpoint=None,
                 receipt=lambda: SimpleNamespace(counters={}), rebuild_summary=lambda: {},
                 export=lambda: tmp_path / "record", mode=mode,
                 conversation_file=tmp_path / f"{NAME_SID}.conversation.jsonl")
    b.port = 43210
    b.idle_seconds, b.idle_warn_seconds = 0.6, 0.3
    return b


def _proc(b):
    """An agent that exits when its input is closed (stop_agent's polite end)."""
    done = asyncio.get_running_loop().create_future()
    stdin = _Stdin()
    orig = stdin.close

    def close():
        orig()
        proc.returncode = 0
        if not done.done():
            done.set_result(0)
    stdin.close = close

    async def wait():
        return proc.returncode if proc.returncode is not None else await done
    proc = SimpleNamespace(stdin=stdin, returncode=None, wait=wait, terminate=lambda: None, kill=lambda: None)
    b.proc = proc
    return proc


@pytest.fixture(autouse=True)
def _fast(monkeypatch):
    monkeypatch.setattr(W, "IDLE_CLOSE_DELAY", 0.01)


def test_the_window_is_one_constant_thirty_minutes_unless_overridden():
    assert W.IDLE_MINUTES == float(os.environ.get("IR_SESSION_IDLE_MINUTES", "30"))
    assert W.IDLE_WARN_MINUTES == 5.0
    src = (Path(W.__file__)).read_text()
    assert src.count('"IR_SESSION_IDLE_MINUTES"') == 1


def test_an_idle_session_warns_then_ends_for_inactivity(tmp_path):
    b = _bridge(tmp_path)

    async def run():
        _proc(b)
        b.last_activity = time.monotonic()
        assert await b.idle_tick() is False and not b.idle_warned
        await asyncio.sleep(0.35)
        assert await b.idle_tick() is False
        assert b.idle_warned and b.idle_view()["warn"] is True                      # the 5-minute warning is up
        await asyncio.sleep(0.3)
        assert await b.idle_tick() is True
    asyncio.run(run())
    assert b.ended_reason == "idle" and b.stop_requested and b.closed.is_set()
    assert b.proc.returncode == 0                                                  # the agent was stopped
    warned = [e for e in b.history if e["kind"] == "idle"]
    assert warned and warned[0]["value"] is True and warned[0]["ends_at"] > 0
    end = b.session_end()
    assert end["reason"] == "idle" and "failed" not in end                          # ended, not a failure


@pytest.mark.parametrize("outstanding", ["busy", "tool", "queued"])
def test_never_ended_mid_turn_or_with_a_search_in_flight(tmp_path, outstanding):
    b = _bridge(tmp_path)

    async def run():
        _proc(b)
        b.last_activity = time.monotonic() - 10                                     # long past the window
        if outstanding == "busy":
            b.busy = True
        elif outstanding == "tool":
            b.running_tools["c1"] = "prior_art_search"
        else:
            b.pending_prompts.append("and then?")
        for _ in range(3):
            assert await b.idle_tick() is False
            await asyncio.sleep(0.25)
        assert not b.ended_reason and not b.closed.is_set() and b.proc.returncode is None
        # The window counts from when the work finished, not from before it.
        b.busy, b.running_tools, b.dialogs, b.pending_prompts = False, {}, {}, []
        assert await b.idle_tick() is False
    asyncio.run(run())


def test_an_approval_prompt_left_unanswered_ends_the_session_and_the_search_is_declined(tmp_path):
    """anteriora-lead 15 Nov: an approval prompt is the person's turn, not work in flight. Left unanswered for the
    window, the session ends like any idle one, and the pending search is DECLINED (never run) before the agent stops,
    even though the search tool is formally in flight while it waits for the answer."""
    import json as _json
    b = _bridge(tmp_path)

    async def run():
        _proc(b)
        b.busy = True
        b.running_tools["c1"] = "prior_art_search"                     # waiting at its approval step
        b.dialogs["d1"] = {"method": "confirm", "id": "d1"}
        b.last_activity = time.monotonic() - 10                         # long past the window
        assert await b.idle_tick() is True
        assert b.ended_reason == "idle" and b.dialogs == {}
        sent = [_json.loads(x) for x in b.proc.stdin.written if x.strip()] if hasattr(b.proc.stdin, "written") else []
        assert {"type": "extension_ui_response", "id": "d1", "confirmed": False} in sent, sent
    asyncio.run(run())


def test_the_conversation_and_keep_open_reset_the_window_but_a_status_line_does_not(tmp_path):
    from fastapi.testclient import TestClient
    b = _bridge(tmp_path)
    c = TestClient(b.app(), base_url="http://127.0.0.1:43210")
    c.headers.update({"authorization": f"Bearer {b.token}"})
    b.last_activity -= 100
    b.publish({"kind": "status", "key": "ir-search-enclave", "text": "ready"}, agent=True)
    b.publish({"kind": "notify", "level": "info", "message": "x"}, agent=True)
    assert b.idle_left() < 0                                                         # the extension's own chatter
    b.publish({"kind": "assistant_end", "text": "Done."}, agent=True)
    assert b.idle_left() > 0.5
    b.last_activity -= 100
    b.publish({"kind": "user", "text": "hello"})
    assert b.idle_left() > 0.5
    # "Keep it open" withdraws the warning and starts the window again.
    b.last_activity = time.monotonic() - 0.4
    b.idle_warned = True
    r = c.post("/api/keep-open")
    assert r.status_code == 200 and r.json()["idle"] == {"warn": False}
    assert not b.idle_warned and b.idle_left() > 0.5
    assert b.history[-1]["kind"] == "idle" and b.history[-1]["value"] is False
    assert c.get("/api/session").json()["sid"] == NAME_SID


def test_the_watcher_runs_with_the_pump_and_only_for_matter_and_name_sessions(tmp_path):
    for mode, applies in (("matter", True), ("names", True), ("intake", False)):
        assert _bridge(tmp_path, mode).idle_applies() is applies
    b = _bridge(tmp_path)
    b.oneshot = True
    assert not b.idle_applies()
    b = _bridge(tmp_path)
    b.idle_seconds = 0
    assert not b.idle_applies()                                                     # 0 turns it off

    async def run():
        b2 = _bridge(tmp_path)
        b2.idle_seconds, b2.idle_warn_seconds = 0.3, 0.1
        proc = _proc(b2)

        class Out:
            async def read(self, n):
                await asyncio.sleep(0.05)
                return b"" if proc.returncode is not None else b"\n"
        proc.stdout = Out()
        rc = await asyncio.wait_for(b2.pump(proc), 5)
        await asyncio.wait_for(b2.closed.wait(), 2)
        return b2, rc
    b2, rc = asyncio.run(run())
    assert rc == 0 and b2.ended_reason == "idle" and b2.ended["reason"] == "idle"


def test_the_launcher_records_why_and_the_home_page_reads_it():
    src = (Path(W.__file__).resolve().parent / "confidential.py").read_text()
    assert 'ending.update(ended_by="idle", idle_minutes=probant_web.IDLE_MINUTES)' in src
    assert "console.print(probant_web.IDLE_MARK)" in src
    L = H.Launches()
    lines = ["Open this session in your browser:  http://127.0.0.1:40123/#k=" + "k" * 43 + "\n",
             W.IDLE_MARK + "\n", W.ENDED_MARK + " Press Enter here to close it\n"]
    it = {"id": "x", "matter": "Acme/kettle", "intake_id": "", "started": time.time(), "state": "starting", "url": None,
          "message": "", "tail": collections.deque(maxlen=60),
          "proc": SimpleNamespace(stdout=iter(lines), wait=lambda: 0, poll=lambda: 0)}
    L.items["x"] = it
    L._follow(it)
    v = L.view(it)
    assert v["state"] == "ended" and v["ended_reason"] == "idle" and "with no activity" in v["message"]
    assert H.session_failure({"exit_code": 0, "turns": 0, "ended_by": "idle"}) == ""


def test_billing_settles_once_by_the_same_rule_however_the_session_ended(tmp_path, monkeypatch):
    from inferroute_cli import anteriora_billing as B, confidential as C
    rec = {"kind": "invention"}
    calls = []
    rdir = tmp_path / "records"
    rdir.mkdir()
    monkeypatch.setattr(B, "before_session", lambda r, sid: {"id": "permit-1"})
    monkeypatch.setattr(B, "end_session", lambda r, sid, d: calls.append((sid, d)) or None)
    monkeypatch.setattr(S, "_write_record", lambda *a: None)
    monkeypatch.setattr(S, "load_record", lambda *a: rec)
    monkeypatch.setattr(S, "records_dir", lambda *a: rdir)

    def session(ended_by, searched):
        def launch(args, agent, probant):
            if searched:
                (rdir / f"{ended_by}.searches.jsonl").write_text(json.dumps({"statement": {"sig": "s", "kind": "search"}}) + "\n")
            return 0
        return launch
    for ended_by in ("idle", "person"):
        for searched in (True, False):
            calls.clear()
            for f in rdir.glob("*"):
                f.unlink()
            monkeypatch.setattr(C, "launch", session(ended_by, searched))
            S._launch_with_permit("Acme", "kettle", rec, tmp_path, {})
            assert len(calls) == 1 and calls[0][1] is searched, (ended_by, searched)


def test_the_pages_warn_and_offer_continue():
    app = (STATIC / "app.js").read_text()
    html = (STATIC / "index.html").read_text()
    assert '<div id="idle" class="stalled idle" hidden></div>' in html
    assert "This session ends in ${mins} minute${mins === 1 ? \"\" : \"s\"} unless you keep it open." in app
    assert '"Keep it open"' in app and 'api("/api/keep-open", {})' in app
    assert 'summary.reason === "idle"' in app and "goHome(`/continue/" in app
    home = (STATIC / "home.js").read_text()
    assert 'parts[0] === "continue"' in home and "autoContinue: true" in home
    assert 's.ended_reason === "idle"' in home and "with no activity. You can continue from it." in home


# ── Continue for a name check ──

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    monkeypatch.setattr(H, "key_status", lambda: {"present": True})
    from fastapi.testclient import TestClient
    h = H.Home()
    h.port = 45678
    c = TestClient(h.app(), base_url="http://127.0.0.1:45678")
    c.headers.update({"authorization": f"Bearer {h.token}"})
    return h, c, tmp_path


def _name_session(ended_by="idle"):
    rdir = S.records_dir("Acme", "names")
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / f"{NAME_SID}.json").write_text(json.dumps({
        "schema": "inferroute.attested-session/1", "mode": "names", "surface": "browser",
        "started_at": "2026-10-23T16:09:00Z", "ended_at": "2026-10-23T16:45:00Z", "exit_code": 0, "turns": 2,
        "ended_by": ended_by, "idle_minutes": 30,
        "model_lane": {"verified": True, "checks": "16/16", "model": "kimi-k2.6"}}))
    (rdir / f"{NAME_SID}.conversation.jsonl").write_text("\n".join(json.dumps(x) for x in [
        {"kind": "user", "text": "Check the names in my notes"},
        {"kind": "assistant", "text": "Lumora is crowded in class 11; Tidevell is clear."}]) + "\n")
    from inferroute_cli import tm_search
    with (rdir / tm_search.SEARCH_LOG).open("a") as fh:
        fh.write(json.dumps({"at": "2026-10-23T16:12:00Z", "session_id": NAME_SID, "name": "Tidevell",
                             "classes": ["11"], "hits": [], "more": 0}) + "\n")
    ws = S.workspace_path("Acme", "names")
    report = ws / S.NAME_CHECK
    report.write_text("# Name check\n\nTidevell: no close marks in class 11.\n")
    import calendar
    t = calendar.timegm(time.strptime("2026-10-23T16:40:00", "%Y-%m-%dT%H:%M:%S"))
    os.utime(report, (t, t))
    return ws


def test_a_name_check_continues_with_its_conversation_searches_and_report(home, monkeypatch):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "names", "kind": "name"})
    ws = _name_session()
    detail = c.get("/api/session", params={"id": "Acme/names", "sid": NAME_SID}).json()
    assert detail["kind"] == "names" and detail["ended_reason"] == "idle" and detail["idle_minutes"] == 30
    seen = {}

    class P:
        stdout = iter([])

        def poll(self):
            return 0

        def wait(self, timeout=None):
            return 0
    monkeypatch.setattr(H.subprocess, "Popen", lambda argv, **kw: seen.update(env=kw["env"]) or P())
    r = c.post("/api/sessions", json={"id": "Acme/names", "continue_from": NAME_SID})
    assert r.status_code == 200, r.text
    rel = f"previous-sessions/{NAME_SID[:13]}.md"
    assert seen["env"]["IR_ATTESTED_READABLE"].endswith(rel)
    msg = seen["env"]["IR_PROBANT_DRAFT"]
    assert msg.startswith("Continue the name check of") and rel in msg
    assert "IR_PROBANT_AUTOSEND" not in seen["env"]                                 # a continuation is never auto-sent
    notes = (ws / rel).read_text()
    assert "**The professional:** Check the names in my notes" in notes and "Tidevell is clear" in notes
    assert "## The trademark searches" in notes and "1. Tidevell — classes 11" in notes
    assert "Tidevell: no close marks in class 11." in notes                       # the report, in full
    assert "## The searches" not in notes                                          # no patent-search section


def test_a_name_check_that_wrote_no_report_says_so(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "names", "kind": "name"})
    ws = _name_session()
    (ws / S.NAME_CHECK).unlink()
    notes = H.continue_notes("Acme", "names", NAME_SID)["markdown"]
    assert "That session wrote no report." in notes


def test_the_name_session_page_offers_continue_first_and_a_new_check_second():
    js = (STATIC / "home.js").read_text()
    body = js[js.index("async function renderSession("):js.index('p.append(el("h2", "section", "Conversation"));')]
    assert "keeps no conversation" not in body                                      # the stale comment is gone
    assert body.index('button("Continue from this session", "primary"') < body.index('button("Check the names again", "ghost"')
    assert 'unitsAllow(isName ? "name_check" : "search", covered' in body          # the same unit rule as a start
