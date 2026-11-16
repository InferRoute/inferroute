"""The Probant home page: what its server refuses, what it reads and writes, and what its page never does.

Same rules as a session's page (install_guard), plus the home page's own: it writes only a new matter, the
disclosure and an export, each on request; it opens only links this computer made; a past session is read
from the host-side records and the conversation kept beside them.
"""
import json
import re
import stat
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from inferroute_cli import probant as S
from inferroute_cli import probant_home as H

STATIC = Path(H.__file__).resolve().parent / "probant_web"
SID = "20260917T163734Z-f973d8c0"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    # A session starts only with a key on this computer. These tests used to pass on the developer's real key
    # (~/.config/inferroute/credentials); conftest now gives every test its own credentials file.
    from inferroute_cli import config
    config.save("inf_" + "t" * 40, config.load().api_url)
    from fastapi.testclient import TestClient
    h = H.Home()
    h.port = 45678
    c = TestClient(h.app(), base_url="http://127.0.0.1:45678")
    c.headers.update({"authorization": f"Bearer {h.token}"})
    return h, c, tmp_path


def _session_fixture(client="Acme", matter="cooling", *, conversation=True, surface="browser"):
    rdir = S.records_dir(client, matter)
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / f"{SID}.json").write_text(json.dumps({
        "session_id": "pi-1", "surface": surface, "confinement": "require, address-level (empty network namespace)",
        "model_lane": {"verified": True, "checks": "15/15", "model": "kimi-k2.6"}}))
    hit = lambda k: {"key": k, "year": 2019, "title": f"Title of {k}"}   # noqa: E731
    (rdir / f"{SID}.searches.jsonl").write_text("\n".join(json.dumps(x) for x in [
        {"at": "2026-09-17T16:38:00Z", "query_text": "a wrist device", "statement": {"sig": "aa", "cutoff_date": 20200101},
         "result": {"hits": [hit("WO-1-A1"), hit("US-2-B2")]}},
        {"kind": "unanswered", "at": "2026-09-17T16:39:00Z"},
        {"at": "2026-09-17T16:40:00Z", "query_text": "unsigned", "statement": {}, "result": {"hits": [hit("EP-9-A1")]}},
    ]) + "\n")
    if conversation:
        (rdir / f"{SID}.conversation.jsonl").write_text("\n".join(json.dumps(x) for x in [
            {"kind": "user", "text": "Run a survey"}, {"kind": "search", "ok": True, "search_no": 1, "documents": 2},
            {"kind": "assistant", "text": "**Two** documents."}]) + "\n")


# ── who may talk to it ──

def test_the_home_page_follows_the_session_page_rules(home):
    h, c, _ = home
    assert c.get("/api/overview", headers={"authorization": ""}).status_code == 401
    assert c.get("/api/overview", headers={"host": "evil.example:45678"}).status_code == 421
    assert c.post("/api/matters", json={"client": "A", "matter": "b"}, headers={"origin": "https://evil.example"}).status_code == 403
    r = c.get("/", headers={"authorization": ""})
    assert r.status_code == 200 and "default-src 'none'" in r.headers["content-security-policy"]


def test_no_route_beyond_what_the_page_needs(home):
    h, c, _ = home
    paths = {r.path for r in h.app().routes}
    assert paths == {"/", "/home.js", "/common.js", "/app.css", *(f"/{f}" for f in __import__("inferroute_cli.probant_web", fromlist=["x"]).BRAND_FONTS), "/api/overview", "/api/matters", "/api/matter",
                     # Folder NAMES for the read-a-repository picker (19 Oct): the page cannot see the disk.
                     "/api/fs/dirs",
                     # A repository chosen from GitHub through the read-only Anteriora App (19 Oct).
                     "/api/github", "/api/github/connect", "/api/github/poll", "/api/github/repos",
                     "/api/github/disconnect",
                     "/api/disclosure", "/api/sessions",
                     # Ending a session FROM HERE (1 Oct): without it a session could only be stopped from
                     # inside its own tab, so one whose page was unreachable left its matter undeletable
                     # and the refusal named a remedy the reader could not reach.
                     "/api/sessions/end",
                     # Quit Anteriora from the page (0.9.142): started from the Linux app menu there is no terminal
                     # to press Ctrl+C in. GET says whether it is offered and how many sessions it would end.
                     "/api/quit",
                     "/api/launch", "/api/session", "/api/export",
                     "/api/check", "/record",
                     # deleting a matter (19 Sep): restorable for 30 days, then erased
                     "/api/matter/delete", "/api/deleted", "/api/deleted/restore", "/api/deleted/erase",
                     # reading a document and proposing matters from it (20 Sep)
                     "/api/intake", "/api/intakes", "/api/intake/create", "/api/intake/review",
                     # reading one commit of a git repository: preview the file list, then stage it (19 Oct)
                     "/api/intake/repo",
                     # the trademark index a name matter searches: status and install (19 Oct)
                     "/api/tm-index", "/api/tm-index/install", "/api/name-check",
                     # Export for a trademark professional: the app writes trademark-search-report.md (15 Nov)
                     "/api/tm-report",
                     # Folders (1 Oct): organising matters, and the unit a corpus is sealed from. The
                     # sharing a corpus of matters with another Probant user (20 Sep)
                     "/api/sharing", "/api/sharing/contact", "/api/sharing/share", "/api/sharing/open",
                     # telling a pasted key apart from a typo before anything is recorded (24 Sep)
                     "/api/sharing/contact/preview", "/api/sharing/contact/remove",
                     # whether the scheduled search machine is up (24 Sep)
                     "/api/search-status",
                     # asking for the search machine to be started (0.9.129): it sends the saved key to the wake
                     # service named in search.json, accepted only on InferRoute's own hosts
                     "/api/search-start",
                     # the InferRoute key: whether one is held, and taking one from the page (3 Oct), so a
                     # computer without one is asked FIRST instead of failing at the first session
                     "/api/key",
                     # what the account has left in Anteriora units, for one line at the top (22 Oct, ported 15 Nov)
                     "/api/units"}


# ── matters ──

def test_create_a_matter_with_its_disclosure_and_list_it(home):
    h, c, tmp = home
    r = c.post("/api/matters", json={"client": "Acme", "matter": "cooling", "priority_date": "2020-01-01",
                                     "disclosure": "A wrist device measuring glucose with light."})
    assert r.json() == {"ok": True, "id": "Acme/cooling"}
    ws = S.workspace_path("Acme", "cooling")
    assert (ws / "disclosure.md").read_text().startswith("# Disclosure\n\nA wrist device")
    assert stat.S_IMODE(ws.stat().st_mode) == 0o700
    m = c.get("/api/overview").json()["matters"][0]
    assert m["id"] == "Acme/cooling" and m["date_bound"] == "2020-01-01" and m["disclosure_words"] == 7


@pytest.mark.parametrize("client,matter,date", [("../x", "m", ""), ("A", "a/b", ""), (".hidden", "m", ""), ("A", "m", "01/02/2020")])
def test_bad_names_and_dates_are_refused_before_any_path_is_built(home, client, matter, date):
    h, c, tmp = home
    r = c.post("/api/matters", json={"client": client, "matter": matter, "priority_date": date})
    assert r.status_code == 400
    assert not (tmp / "Probant").exists() or not any((tmp / "Probant").rglob("disclosure.md"))


def test_the_disclosure_round_trips_without_the_template(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    assert c.get("/api/disclosure", params={"id": "Acme/cooling"}).json()["text"] == ""
    assert c.post("/api/disclosure", json={"id": "Acme/cooling", "text": "Light through tissue."}).json()["words"] == 3
    assert c.get("/api/disclosure", params={"id": "Acme/cooling"}).json()["text"] == "Light through tissue."


# ── past sessions ──

def test_a_past_session_shows_signed_searches_marks_and_the_kept_conversation(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    S.state_path("Acme", "cooling").write_text(json.dumps({"marks": {"WO-1-A1": {"latest": {"value": "relevant"}}}}))
    m = c.get("/api/matter", params={"id": "Acme/cooling"}).json()
    assert m["sessions"][0] == {"id": SID, "started_at": "2026-09-17T16:37:34Z", "surface": "browser", "searches": 1,
                                "documents": 2, "ai_verified": True, "boxed": True, "unanswered": 1,
                                "failed": False, "failure": "", "checked": False, "conversation": True}
    d = c.get("/api/session", params={"id": "Acme/cooling", "sid": SID}).json()
    assert [x["query"] for x in d["searches"]] == ["a wrist device"]          # the unsigned row is not a search
    assert d["unanswered"] == 1 and d["marks"] == {"WO-1-A1": "relevant"}
    assert [r["kind"] for r in d["conversation"]] == ["user", "search", "assistant"]


def test_a_terminal_session_has_no_conversation_and_says_so(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture(conversation=False, surface="terminal")
    d = c.get("/api/session", params={"id": "Acme/cooling", "sid": SID}).json()
    assert d["conversation"] is None and d["surface"] == "terminal"


@pytest.mark.parametrize("sid", ["../../etc/passwd", "20260917T163734Z-f973d8c0.json", "x"])
def test_a_session_id_that_is_not_a_session_id_reads_nothing(home, sid):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    assert c.get("/api/session", params={"id": "Acme/cooling", "sid": sid}).status_code == 404


# ── starting a session ──

class FakeProc:
    def __init__(self, lines, rc=0):
        self.stdout = iter(lines)
        self.rc = rc
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self):
        self.returncode = self.rc
        return self.rc


def test_start_runs_the_same_open_command_and_offers_its_link(home, monkeypatch):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    seen = {}
    url = "http://127.0.0.1:40123/#k=" + "k" * 43

    def fake_popen(argv, **kw):
        seen["argv"], seen["env"] = argv, kw["env"]
        p = FakeProc([f"Open this session in your browser:  {url}\n"])
        p.wait = lambda: time.sleep(0.5) or 0                               # still running when polled
        return p
    monkeypatch.setattr(H.subprocess, "Popen", fake_popen)
    first = c.post("/api/sessions", json={"id": "Acme/cooling"}).json()
    assert seen["argv"][-4:] == ["probant", "open", "Acme/cooling", "--web"] and seen["env"]["IR_PROBANT_NO_BROWSER"] == "1"
    for _ in range(40):
        v = c.get("/api/launch", params={"id": first["id"]}).json()
        if v["state"] == "ready":
            break
        time.sleep(0.05)
    assert v["state"] == "ready" and v["url"] == url


def test_a_session_that_fails_to_open_is_explained_plainly(home, monkeypatch):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    monkeypatch.setattr(H.subprocess, "Popen", lambda argv, **kw: FakeProc(["│ This session was NOT opened. Nothing was sent. │\n"], rc=3))
    first = c.post("/api/sessions", json={"id": "Acme/cooling"}).json()
    for _ in range(40):
        v = c.get("/api/launch", params={"id": first["id"]}).json()
        if v["state"] == "failed":
            break
        time.sleep(0.05)
    assert v["state"] == "failed" and "could not be verified" in v["message"] and "nothing was sent" in v["message"]


# ── records ──

def test_a_record_opens_only_with_its_own_link_and_sandboxed(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    d = S.probant_root() / "Acme" / "exports" / "cooling-prior-art-record-20260917T160005Z"
    d.mkdir(parents=True)
    (d / "record.html").write_text("<h1>record</h1>")
    e = c.get("/api/matter", params={"id": "Acme/cooling"}).json()["exports"][0]
    r = c.get(e["view"], headers={"authorization": ""})
    assert r.status_code == 200 and "sandbox" in r.headers["content-security-policy"] and "record" in r.text
    assert c.get(e["view"].replace("&v=", "&v=0"), headers={"authorization": ""}).status_code == 403
    other = e["view"].replace("cooling-prior-art-record-20260917T160005Z", "cooling-prior-art-record-20990101T000000Z")
    assert c.get(other, headers={"authorization": ""}).status_code == 403


def test_a_record_can_be_checked_from_the_page_and_only_a_real_one(home, monkeypatch):
    h, c, tmp_path = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    d = S.probant_root() / "Acme" / "exports" / "cooling-prior-art-record-20260917T160005Z"
    d.mkdir(parents=True)
    (d / "record.html").write_text("<h1>record</h1>")
    # The bundle's OWN verifier is what runs — the same file a stranger would run, not a copy of the verdict.
    (d / "verify_record.py").write_text("import sys\nprint('  PASS MANIFEST.json: 1 file')\n"
                                        "print('RESULT: every check PASSED under production roots')\nsys.exit(0)\n")
    from inferroute_cli import pi_attested
    monkeypatch.setattr(pi_attested, "search_config_path", lambda: tmp_path / "none.json")
    r = c.post("/api/check", json={"id": "Acme/cooling", "name": d.name})
    assert r.status_code == 200 and r.json()["verdict"] == "passed"
    assert r.json()["groups"][0]["question"].startswith("Is the record whole")
    assert c.post("/api/check", json={"id": "Acme/cooling", "name": "../../etc"}).status_code == 404
    assert c.post("/api/check", json={"id": "Acme/nope", "name": d.name}).status_code == 404
    assert c.post("/api/check", json={"id": "Acme/cooling", "name": d.name},
                  headers={"authorization": ""}).status_code == 401


# ── the bridge keeps the conversation ──

def test_the_session_page_keeps_its_conversation_privately(tmp_path):
    from inferroute_cli import probant_web as W
    f = tmp_path / f"{SID}.conversation.jsonl"
    b = W.Bridge(matter="A/b", date_bound="", workspace=tmp_path, summary={}, search_endpoint=None,
                 receipt=lambda: SimpleNamespace(counters={}), rebuild_summary=dict, export=lambda: tmp_path,
                 conversation_file=f)
    b.publish({"kind": "user", "text": "hello"})
    b.publish({"kind": "assistant_delta", "text": "he"})
    b.publish({"kind": "assistant_end", "text": "hi there"})
    b.publish({"kind": "status", "key": "k", "text": "🔒"})
    b.publish({"kind": "tool_end", "tool": "prior_art_search", "ok": True, "details": {"ok": True, "searchNo": 2, "feature": "light", "docs": [{}, {}]}})
    rows = [json.loads(x) for x in f.read_text().splitlines()]
    assert [r["kind"] for r in rows] == ["user", "assistant", "search"]
    assert rows[2]["search_no"] == 2 and rows[2]["feature"] == "light" and rows[2]["documents"] == 2
    assert stat.S_IMODE(f.stat().st_mode) == 0o600


# ── the page's code ──

def test_the_home_page_builds_text_only_and_opens_only_links_this_computer_made():
    """Besides this computer's own links, only pages fixed in the code: two GitHub pages (20 Oct), and
    InferRoute's terms of sale and privacy pages for the footer (22 Oct, before the first paid pilot), and the
    Anteriora front door's page where units are bought, for the units line (22 Oct, ported 15 Nov)."""
    js = (STATIC / "home.js").read_text()
    # Comments out, addresses kept: a bare "//" also cut every "https://…" to "https:", which left the fixed-address
    # check below comparing nothing (found 16 Nov: an /account/key link the opener refuses went unnoticed).
    code = re.sub(r"(?<![:\"'])//[^\n]*", "", js)
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function",
                      "DOMParser", "srcdoc", ".href", ".src", "location.assign", "location.href ="):
        assert forbidden not in code, forbidden
    for tag in ("a", "img", "iframe", "script", "link", "object", "embed"):
        assert f'createElement("{tag}")' not in code and f'el("{tag}"' not in code, tag
    # The one other opener is a mark's outside link (privacy P10, 15 Nov), built in the code from the register and a
    # digits-only number, or DuckDuckGo with the mark's text: no opener, no referrer (tests/mark_links_sim.js).
    outside = code[code.index("function openOutside"):code.index("function markLinks")]
    assert outside.count('window.open(url, "_blank", "noopener,noreferrer")') == 1
    assert code.replace(outside, "").count("window.open(") == 1
    opener = code[code.index("function openLocal"):code.index("function toast")]
    assert "window.open(" in opener and "SESSION_LINK.test(url)" in opener and "RECORD_LINK.test(url)" in opener
    # Besides this computer's own links, exactly two GitHub pages, fixed in the code (20 Oct).
    pages = re.search(r"GITHUB_PAGES = new Set\(\[([^\]]*)\]\)", js).group(1)
    assert sorted(re.findall(r'"([^"]+)"', pages)) == ["https://github.com/apps/anteriora/installations/new",
                                                        "https://github.com/login/device"]
    site = re.search(r"SITE_PAGES = new Set\(\[([^\]]*)\]\)", js).group(1)
    assert sorted(re.findall(r'"([^"]+)"', site)) == ["https://anteriora.inferroute.ai/account/buy",
                                                       "https://anteriora.inferroute.ai/account/key",
                                                       "https://inferroute.ai/privacy", "https://inferroute.ai/terms"]
    assert 'const SUPPORT_PAGE = "https://anteriora.inferroute.ai/account/support";' in js and "SUPPORT_PAGE]);" in js
    assert "SITE_PAGES.has(url)" in opener
    # Every fixed address the page passes to openLocal is one of those.
    fixed = set(re.findall(r'openLocal\("([^"]+)"\)', code))
    assert fixed <= {"https://anteriora.inferroute.ai/account/buy", "https://anteriora.inferroute.ai/account/key",
                     "https://inferroute.ai/privacy", "https://inferroute.ai/terms"}, fixed
    assert fixed, "the address check compared nothing"
    assert set(re.findall(r"openLocal\(([A-Z_]+)\)", code)) <= {"SUPPORT_PAGE"}


def test_the_matters_page_and_help_carry_terms_privacy_and_support():
    """22 Oct, before the first paid pilot: where the terms and the privacy notice are, who to write to, and that
    none of it is legal advice — under the Matters page and Help, the address as text a person can copy."""
    js = (STATIC / "home.js").read_text()
    footer = js[js.index("function legalFooter"):js.index("function keyCard")]
    for words in ("Terms of sale", "Privacy", "Support: support@inferroute.ai", "Not legal advice"):
        assert words in footer, words
    assert '"selectable", "Support: support@inferroute.ai"' in footer
    assert 'parts[0] === "" || parts[0] === "help"' in js
    assert 'id="legal"' in (STATIC / "home.html").read_text()


def test_the_help_page_covers_the_whole_path_and_the_limits():
    js = (STATIC / "home.js").read_text()
    # The three jobs a founder came for (21 Oct), the path through each, and the limits beside them.
    for heading in ("How Anteriora works", "What you can do", "Create a matter", "Start a session", "Prior-art survey",
                    "Name check", "Read a document or a repository", "Keep the record", "What stays private",
                    "What it can't prove", "Limits right now"):
        assert heading in js, heading
    html = (STATIC / "home.html").read_text()
    assert "http://" not in html and "https://" not in html and re.search(r"\son[a-z]+=", html) is None


# ── a start that fails says why, and the reason stays on screen ──
#
# 19 Sep: Henry clicked "Start a session" and saw "Starting a session…" for two seconds, then nothing. The
# child had printed "`pi` not found on PATH" (the home page ran as a service with a minimal PATH); the home
# page turned that into "The session did not start. See the terminal where Probant home runs" — a terminal
# that did not exist — and then refreshed the page, which dropped even that.

def test_the_agent_program_missing_from_path_is_named_plainly():
    msg = H.failure_message([" ❌ `pi` not found on PATH.", "    Pi is an open-source agent: `npm install -g …`",
                              "opening Demo/glucose — date bound 2020-01-01"])
    # Still names the program, but the answer is an install, never "open a terminal" (20 Sep).
    assert "is not installed on this computer" in msg and "Nothing was sent" in msg
    # …and an install the app does itself: a founder with no npm cannot follow an npm command (23 Oct).
    assert "npm" not in msg and "pi --version" not in msg and "Try again" in msg


def test_an_unrecognised_failure_is_plain_words_and_keeps_what_it_said_in_the_details():
    tail = ["opening Demo/glucose — date bound 2020-01-01", "something unexpected happened here"]
    msg = H.failure_message(tail)
    assert msg == H.GENERIC_FAILURE and "nothing was sent" in msg.lower() and "Technical details" in msg
    assert "something unexpected" not in msg                       # the launcher's words are not the message
    assert "something unexpected happened here" in H.failure_detail(tail)      # but they are not lost
    assert "See the terminal" not in msg                 # often there is no terminal: a service, a shortcut
    assert H.failure_message([]) == "It stopped before printing anything. Nothing was sent."


def test_a_failed_start_is_not_refreshed_off_the_screen():
    # The page re-renders from the server's one state, and the server keeps reporting a failed start until it is
    # dismissed (Launches.shown_for), so the reason no longer flashes and vanishes when the page refreshes.
    js = (STATIC / "home.js").read_text()
    assert "home.launches.shown_for(mid)" in (Path(H.__file__)).read_text()
    assert 'button("Try again", "primary"' in js and 'button("Dismiss", "ghost", () => { dismissLaunch(l.id)' in js


def test_the_card_the_matter_page_and_the_footer_count_one_session_the_same_way(home):
    """21 Oct audit: the session footer said "· 25 results" (the last search), the matter page "3 searches · 19
    documents", and the home card "0 sessions · Start a session" while that session ran. Now: a signed document READ
    is not a search; the card carries the running launch and counts the open session before its record is written;
    the footer counts searches and distinct documents, as the matter page does."""
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    rdir = S.records_dir("Acme", "cooling")
    with (rdir / f"{SID}.searches.jsonl").open("a") as f:
        f.write(json.dumps({"at": "2026-09-17T16:41:00Z", "key": "WO-1-A1", "statement": {"sig": "bb", "kind": "document"},
                            "result": {"kind": "document", "key": "WO-1-A1"}}) + "\n")
    assert c.get("/api/matter", params={"id": "Acme/cooling"}).json()["sessions"][0]["searches"] == 1
    m = c.get("/api/overview").json()["matters"][0]
    assert m["sessions"] == 1 and m["searches"] == 1 and "running" not in m
    alive = SimpleNamespace(poll=lambda: None)
    h.launches.items["x"] = {"id": "x", "matter": "Acme/cooling", "started": time.time(), "state": "ready",
                             "url": "http://127.0.0.1:41234/#k=" + "k" * 30, "message": "", "proc": alive}
    m = c.get("/api/overview").json()["matters"][0]
    assert m["running"]["state"] == "ready" and m["sessions"] == 2      # the open one, not yet recorded, is counted
    js = (STATIC / "home.js").read_text()
    assert 'button("Open the session", "primary start-session"' in js and "● session open now" in js
    assert "!rows.some((s) => sessionStartedAfter(s, live[m.id]))" in js
    ts = (Path(H.__file__).resolve().parent / "pi_attested" / "ir-attested.ts").read_text()
    assert "sessionTotals = { searches: searchNo, documents: firstSeen.size };" in ts
    assert "p.hits} results" not in ts.split("function searchStatus", 1)[1].split("\n}\n", 1)[0]


def test_a_session_that_has_ended_is_not_offered_as_open_and_does_not_block_a_new_one(tmp_path):
    """19 Sep: the home page listed two sessions with "Open the session"; both opened onto "Session closed".
    Their assistants had ended; only their pages stayed up, for exporting. The home page counted a session as
    running while its process lived — and so "Start a session" on those matters returned the ENDED one."""
    import io
    from rich.console import Console
    from inferroute_cli import probant_web as W
    # What a session really prints when it ends, through the same console, as a pipe sees it (80 columns).
    buf = io.StringIO()
    page = W.Page(SimpleNamespace(closed=None), SimpleNamespace(should_exit=False), None)
    console = Console(file=buf, width=80, force_terminal=True)
    async def run():
        import asyncio
        page.bridge.closed = asyncio.Event()
        page.bridge.stop_streams = lambda: None
        page.bridge.closed.set()                              # closes at once
        async def done():
            return None
        page.task = asyncio.ensure_future(done())
        await page.linger(console, seconds=0.01)
    import asyncio
    asyncio.run(run())
    printed = buf.getvalue()
    lines = ["opening Demo/glucose — date bound 2020-01-01\n",
             "Open this session in your browser:  http://127.0.0.1:41234/#k=" + "k" * 30 + "\n", *printed.splitlines(True)]
    L = H.Launches()
    it = {"id": "x", "matter": "Demo/glucose", "started": 0, "state": "starting", "url": None, "message": "",
          "tail": __import__("collections").deque(maxlen=60),
          "proc": SimpleNamespace(stdout=iter(lines), wait=lambda: None)}
    L.items["x"] = it
    # _follow reads to the end; the process "still lives" in reality — what matters is the state it reached
    # from the output alone, before exit is ever seen.
    real_wait = it["proc"].wait
    states = []
    it["proc"].wait = lambda: states.append(it["state"])
    L._follow(it)
    assert states == ["ended"], "the ended line must be recognised from the output, before the process exits"
    assert L.running_for("Demo/glucose") is None           # so "Start a session" starts a new one


def test_the_page_is_the_version_the_server_started_with_and_says_when_a_newer_one_waits(home, monkeypatch, tmp_path):
    """19 Sep: the home page read its JS fresh from disk, so after an update it showed "Delete matter" to a server
    started before that route existed, and the button failed with a bare 404. The page is now the snapshot taken
    when the server started, and the overview says when the installed code has changed since."""
    import shutil
    from fastapi.testclient import TestClient
    import inferroute_cli.probant_web as W
    static = tmp_path / "static"
    shutil.copytree(W.STATIC, static)
    monkeypatch.setattr(W, "STATIC", static)
    monkeypatch.setattr(H, "STATIC", static)                  # imported by name there too
    h = H.Home()
    h.port = 45678
    c = TestClient(h.app(), base_url="http://127.0.0.1:45678")
    c.headers.update({"authorization": f"Bearer {h.token}"})
    before = c.get("/home.js").content
    assert c.get("/api/overview").json()["update_waiting"] is False
    (static / "home.js").write_text("// a newer page, with a button this server has no route for\n")
    assert c.get("/home.js").content == before                    # still the page the server started with
    assert c.get("/api/overview").json()["update_waiting"] is True
    assert b"A newer version of Anteriora is installed." in before


def test_a_session_starts_from_a_page_whose_PATH_never_saw_node(monkeypatch, tmp_path):
    """Henry, 20 Sep: "I don't want the user to have to do anything in the terminal". A home page started as
    a service has a PATH that a terminal does not, and every session refused with advice to go and use a
    terminal. The launcher looks where these programs install instead."""
    from inferroute_cli import agents
    fake_nvm = tmp_path / ".nvm" / "versions" / "node"
    for version in ("v18.1.0", "v22.22.3"):
        b = fake_nvm / version / "bin"
        b.mkdir(parents=True)
        (b / "pi").write_text("#!/bin/sh\n")
        (b / "pi").chmod(0o755)
    monkeypatch.setenv("PATH", "/nonexistent")
    monkeypatch.setenv("NVM_DIR", str(tmp_path / ".nvm"))
    monkeypatch.setenv("IR_PI_RUNTIME_DIR", str(tmp_path / "no-private-runtime"))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    found = agents.find_agent("pi")
    assert found == str(fake_nvm / "v22.22.3" / "bin" / "pi")     # the newest install, not the first found
    assert agents.find_agent("definitely-not-installed") is None
    # An explicit override wins, for a machine that keeps it somewhere else entirely.
    other = tmp_path / "elsewhere" / "pi"
    other.parent.mkdir()
    other.write_text("#!/bin/sh\n")
    other.chmod(0o755)
    monkeypatch.setenv("IR_PI_BIN", str(other))
    assert agents.find_agent("pi") == str(other)


def test_the_private_pinned_pi_is_found_before_any_pi_on_path(monkeypatch, tmp_path):
    """Anteriora's own Pi (pi_runtime: pinned Pi on a pinned Node) wins over a global one, which may be another
    release on a Node too old to run it. Only a COMPLETE install counts: no stamp, no private Pi."""
    from inferroute_cli import agents, pi_runtime
    monkeypatch.setenv("IR_PI_RUNTIME_DIR", str(tmp_path / "rt"))
    monkeypatch.delenv("IR_PI_BIN", raising=False)
    on_path = tmp_path / "global" / "pi"
    on_path.parent.mkdir()
    on_path.write_text("#!/bin/sh\n")
    on_path.chmod(0o755)
    monkeypatch.setenv("PATH", str(on_path.parent))
    d = pi_runtime.install_dir()
    (d / "bin").mkdir(parents=True)
    (d / "node" / "bin").mkdir(parents=True)
    (d / "node" / "bin" / "node").write_text("")
    (d / "bin" / "pi").write_text("#!/bin/sh\n")
    (d / "bin" / "pi").chmod(0o755)
    assert agents.find_agent("pi") == str(on_path)                 # half-installed: not used
    (d / pi_runtime.STAMP).write_text(json.dumps({"pi": pi_runtime.PI_VERSION, "node": pi_runtime.NODE_VERSION}))
    assert agents.find_agent("pi") == str(d / "bin" / "pi")
    (d / pi_runtime.STAMP).write_text(json.dumps({"pi": "1.4.0", "node": pi_runtime.NODE_VERSION}))
    assert agents.find_agent("pi") == str(on_path)                 # another release is not the pinned one


def test_when_pi_really_is_absent_the_page_says_install_it_not_use_a_terminal():
    msg = H.failure_message(["`pi` is not installed on this computer (PATH and the usual install directories were checked)."])
    assert "npm" not in msg and "terminal" not in msg.lower()
    assert "Try again" in msg and "sets it up itself" in msg


def test_a_setup_that_failed_in_the_session_is_reported_in_its_own_plain_words():
    from inferroute_cli import pi_runtime
    msg = H.failure_message([" Setting up the assistant program on this computer (once; about 56 MB to download) ...",
                             f" ❌ assistant setup failed: {pi_runtime.NEEDS_CONNECTION_WORDS}",
                             "    (download of https://nodejs.org/dist/v24.22.1/node.tar.xz failed: timed out)"])
    assert msg.startswith(pi_runtime.NEEDS_CONNECTION_WORDS) and "Try again" in msg and "npm" not in msg


def test_the_page_says_when_a_start_is_setting_up_the_assistant_first():
    import collections
    L = H.Launches()
    it = {"id": "x", "matter": "m", "state": "starting", "url": None, "started": 0, "message": "",
          "tail": collections.deque([" Setting up the assistant program on this computer (once) ..."])}
    assert L.view(it)["phase"] == "setup"
    it["tail"] = collections.deque(["opening Demo/glucose"])
    assert L.view(it)["phase"] == ""


def test_sessions_start_isolated_so_the_current_folder_cannot_shadow_the_program():
    """Started from a folder holding an `inferroute_cli` directory, `python -m inferroute_cli` ran that copy."""
    import inspect
    src = inspect.getsource(H.Launches.start)
    assert src.count('sys.executable, "-I", "-m", "inferroute_cli"') == 2
    assert 'sys.executable, "-m"' not in src


def test_the_child_gets_the_node_that_sits_beside_its_agent(tmp_path):
    """`pi` is a node script; started with a service's PATH it found node 18 and died with a syntax error.
    The directory the command was FOUND in holds the right node — following the symlink does not."""
    from inferroute_cli import agents
    binary = tmp_path / "nvm" / "bin" / "pi"
    real = tmp_path / "nvm" / "lib" / "node_modules" / "pi" / "cli.js"
    real.parent.mkdir(parents=True)
    real.write_text("#!/usr/bin/env node\n")
    binary.parent.mkdir(parents=True)
    (binary.parent / "node").write_text("")
    binary.symlink_to(real)
    env = agents.put_agent_on_path(str(binary), {"PATH": "/usr/bin:/bin"})
    assert env["PATH"].split(":")[0] == str(binary.parent)          # where node is, not where the link goes
    assert str(real.parent) not in env["PATH"]
    assert agents.put_agent_on_path(str(binary), dict(env))["PATH"] == env["PATH"]   # not added twice


def test_the_page_shares_a_corpus_and_never_shows_a_secret(home, tmp_path):
    """The lawyer's side of this is a person who will not open a terminal. What the page may show is the
    public card and fingerprints; the secret keys must not appear in any response it makes."""
    h, c, tmp = home
    from inferroute_cli import probant_share as SH
    assert S.main(["new", "Acme", "battery"]) == 0
    assert S.main(["new", "Acme", "swelling"]) == 0
    mine = c.get("/api/sharing").json()
    # The page could seal a corpus and open one while showing no sign that either had happened.
    # A populated list on purpose: asserting `== []` is satisfied just as well by an API that never
    # carries deliveries at all, which is exactly what it was doing before.
    from pathlib import Path as _P
    SH.record_sent({"corpus": {"id": "cid-1", "name": "Acme cluster", "files": [{"name": "M.txt"}]},
                    "matters": [{"matter": "Acme/battery"}]}, "them", "ffff", _P("/tmp/x"))
    got = c.get("/api/sharing").json().get("corpora")
    assert got and got[0]["id"] == "cid-1" and got[0]["direction"] == "sent"
    assert mine["fingerprint"] and set(mine["card"]) == {"schema", "mlkem_pub", "ed_pub", "fingerprint"}
    body = json.dumps(mine)
    secrets = SH.identity()
    for key in ("mlkem_sk", "ed_sk", "mlkem_seed"):
        assert not secrets.get(key) or secrets[key] not in body
    # A contact whose card disagrees with its own keys is refused by the page, as by the command.
    bad = {**mine["card"], "fingerprint": "0000-0000-0000-0000"}
    assert c.post("/api/sharing/contact", json={"name": "impostor", "card": bad}).status_code == 400
    # Sharing to yourself is the honest test here: one installation, both ends.
    assert c.post("/api/sharing/contact", json={"name": "me", "card": mine["card"]}).json()["ok"]
    out = c.post("/api/sharing/share", json={"to": "me", "matters": ["Acme/battery", "Acme/swelling"],
                                             "note": "for review"}).json()
    assert out["matters"] == 2 and Path(out["path"]).is_file()
    assert b"battery" not in Path(out["path"]).read_bytes()          # nothing in the clear
    look = c.post("/api/sharing/open", json={"path": out["path"]}).json()
    assert look["preview"] is True and look["known"] is True
    assert sorted(m["matter"] for m in look["matters"]) == ["Acme/battery", "Acme/swelling"]
    made = c.post("/api/sharing/open", json={"path": out["path"], "client": "FromMe"}).json()
    assert made["opened"] == ["FromMe/battery", "FromMe/swelling"]
    again = c.post("/api/sharing/open", json={"path": out["path"], "client": "FromMe"})
    assert again.status_code == 409 and "already taken" in again.json()["error"]


def test_the_sharing_page_shows_a_fingerprint_and_a_public_card_and_never_a_key():
    """Henry, 20 Sep: "lets do the sharing now as well" — from the page, not the terminal. This drives the
    page's real renderSharing() (tests/sharing_sim.js) against a server stub that hands it MORE than it
    should: an identity with its secret keys attached. The page must put the fingerprint and the public card
    on screen and nothing else, because a key that reaches the screen reaches screenshots and support
    tickets. Both halves are inverted in the harness's own notes: rendering the whole identity object leaks
    all three secrets, and dropping the unknown-sender warning turns that flag false.
    """
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run([node, str(root / "tests" / "sharing_sim.js")], cwd=root, capture_output=True,
                       text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-800:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["leaked"] == []                       # no secret key material anywhere in the rendered tree
    assert out["showsFingerprint"] and out["showsPublicCard"]
    assert out["listsBothMatters"]                   # a corpus is chosen from the matters, not typed out
    # Sharing sends exactly what was ticked, to the contact chosen — never "all of them" by default.
    assert out["sent"]["to"] == "betrancourt" and out["sent"]["matters"] == ["Acme/battery-0"]
    assert out["sent"]["note"] == "" and out["sent"]["documents"] == []      # nothing ticked, nothing sent
    assert out["confirmed"] and out["pathShown"]     # where the file is, so it can actually be sent
    # A share signed by a fingerprint that is not a contact SAYS so: a signature proves the corpus is as that
    # key wrote it, never whose key it is.
    assert out["unknownWarned"]


def test_opening_a_corpus_from_the_page_does_not_drop_its_documents(home, tmp_path, monkeypatch):
    """The CLI wrote the corpus documents and the PAGE did not — it opened the matters and returned. The
    reading guide and matter list arrived sealed and were dropped in silence, which is the worst shape a
    loss can take: the delivery was made FOR those documents (Henry, 22 Sep: "did you integrate the corpus
    object in the client?" — the answer was no, and this is the half that mattered)."""
    from inferroute_cli import probant_share as SH
    _h, app_client, _tmp = home
    # Build a real sealed corpus from a second installation, addressed to this one.
    me = SH.identity()
    guide = tmp_path / "READING-GUIDE.txt"
    guide.write_text("READING GUIDE\n\nFR2609630-P1.txt  read: 5-29%\n")
    payload = SH.build_share([{"matter": "InferRoute/continuity", "date_bound": "2026-07-13",
                               "disclosure": "d", "marks": {}, "claims": [], "origin": "x"}],
                             note="the pre-work", files=SH.corpus_files([guide]),
                             corpus_name="InferRoute cluster")
    blob = SH.seal_to(SH.public_card(me), payload, me)
    share = tmp_path / "corpus.probant-share"
    share.write_bytes(blob)

    # A LOOK first: the preview must name the documents, or a reader cannot tell what they are accepting.
    r = app_client.post("/api/sharing/open", json={"path": str(share)})
    assert r.status_code == 200, r.text
    assert [f["name"] for f in r.json()["documents"]] == ["READING-GUIDE.txt"]
    assert r.json()["corpus"] == "InferRoute cluster"

    # …then opening it writes them, and SAYS where.
    r = app_client.post("/api/sharing/open", json={"path": str(share), "client": "FromHenry"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["opened"] == ["FromHenry/continuity"]
    assert body["documents"] == ["READING-GUIDE.txt"] and body["corpus_dir"]
    landed = SH.corpus_dir("FromHenry") / "READING-GUIDE.txt"
    assert landed.is_file() and "FR2609630-P1.txt" in landed.read_text()


def test_the_page_offers_corpus_documents_by_id_and_never_takes_a_path(home, tmp_path, monkeypatch):
    """A path from a browser page is a path someone can edit, and "seal this file to a stranger" is the last
    place to accept one. The page picks from what the server offers, by id."""
    from inferroute_cli import probant_cluster as PF
    from inferroute_cli import probant_share as SH
    _h, c, _tmp = home
    run = PF.cluster_root() / "20260920T151600Z-2695ad"
    run.mkdir(parents=True, exist_ok=True)
    (run / "MATTERS.txt").write_text("MATTERS\n\n1. CONTINUITY\n")
    secret = tmp_path / "not-offered.txt"
    secret.write_text("this file was never offered by the server")

    offered = c.get("/api/sharing").json()["documents"]
    assert [x["name"] for x in offered] == ["MATTERS.txt"]
    assert all("path" not in x for x in offered), "the page is never told a filesystem path"

    SH.add_contact("betrancourt", SH.public_card(SH.identity()))
    # A matter must EXIST or the share below never happens and every assertion after it is a no-op — which
    # is exactly how this test first passed under inversion.
    assert S.cmd_new("Acme", "cooling", "2026-01-01") == 0
    mid = "Acme/cooling"

    # An id the server did not offer is ignored rather than read: a path, a traversal, and a real id.
    r = c.post("/api/sharing/share", json={"to": "betrancourt", "matters": [mid],
                                           "documents": [str(secret), "../../etc/passwd", offered[0]["id"]]})
    assert r.status_code == 200, r.text
    assert r.json()["documents"] == ["MATTERS.txt"], r.json()
    sealed = Path(r.json()["path"]).read_bytes()
    assert b"never offered" not in sealed and b"root:" not in sealed


# ── the scheduled search machine (24 Sep) ──

def test_the_search_window_is_named_in_paris_hours_whatever_the_season():
    """The machine is scheduled 13:00-15:00 Europe/Paris. The window is derived once, server-side, and
    handed to the page as instants — so the page never has to get Paris's daylight saving right, and a
    reader in another timezone is told the same moment in their own. Both boundaries are checked: 13:00
    is open and 15:00 is already closed, which is where an off-by-one would live.

    Note for anyone mutating _search_window to check this test bites: the close boundary is guarded TWICE
    (the rollover's `now >= closes` and the final `now < closes`), so relaxing either one alone leaves 15:00
    correctly closed and this test correctly green. That is the code being doubly safe, not the test being
    toothless — it fails on the mutations that can actually move the answer: deriving the window in the
    server's timezone instead of Paris, dropping the rollover, or relaxing both close guards together."""
    import datetime as dt
    from zoneinfo import ZoneInfo
    paris = ZoneInfo("Europe/Paris")

    def at(y, m, d, hh, mm=0):
        # SCHEDULED explicitly: since 2026-10-01 an installation with no `availability` in its config is
        # always-on, which has no window. This test is about the window's arithmetic across DST, so it
        # names the mode it is testing rather than relying on what the default happens to be.
        return H._search_window(dt.datetime(y, m, d, hh, mm, tzinfo=paris).astimezone(dt.timezone.utc),
                                avail={"mode": "scheduled", "from_hour": H.SEARCH_WINDOW[0],
                                       "to_hour": H.SEARCH_WINDOW[1], "tz": H.SEARCH_WINDOW_TZ})

    def local(iso):
        return dt.datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).astimezone(paris)

    # Inside, in both halves of the year: the hours named are the Paris hours, not a fixed UTC offset.
    for month, day in ((7, 1), (1, 15)):
        w = at(2026, month, day, 14)
        assert w["open_now"] is True
        assert (local(w["opens_at"]).hour, local(w["closes_at"]).hour) == (13, 15)

    assert at(2026, 7, 1, 13, 0)["open_now"] is True          # the moment it opens
    assert at(2026, 7, 1, 14, 59)["open_now"] is True
    assert at(2026, 7, 1, 15, 0)["open_now"] is False         # closed ON the hour, not a minute later
    assert at(2026, 7, 1, 9, 0)["open_now"] is False

    # Before today's window the next opening is today; after it, tomorrow.
    assert local(at(2026, 7, 1, 9, 0)["opens_at"]).date() == dt.date(2026, 7, 1)
    assert local(at(2026, 7, 1, 20, 0)["opens_at"]).date() == dt.date(2026, 7, 2)

def test_every_class_the_home_page_uses_has_a_style():
    """The twin of the same check on the session page (test_probant_web), which the home page never had — and
    and that is why three classes added to this page on 1 Oct shipped with no rule at all: the elements
    rendered as bare divs and one of them sat flush against the card below it, which is how Henry found it.
    Every test passed, because each checked a selector it already knew about.
    """
    js = (STATIC / "home.js").read_text()
    html = (STATIC / "home.html").read_text()
    css = (STATIC / "app.css").read_text()
    used = set()
    for m in re.finditer(r'\bel\("[a-z0-9]+",\s*"([^"]+)"', js):
        used |= set(m.group(1).split())
    # button(label, classes, fn) carries classes too; some classes are declared only that way.
    for m in re.finditer(r'\bbutton\(\s*(?:"[^"]*"|`[^`]*`),\s*"([^"]+)"', js):
        used |= set(m.group(1).split())
    for m in re.finditer(r'class="([^"]+)"', html):
        used |= set(m.group(1).split())
    used = {c for c in used if not c.endswith("-")}
    styled = set(re.findall(r"\.([a-zA-Z][a-zA-Z0-9_-]*)", css))
    # Deliberately unstyled: positions in a session row (laid out by the grid on .session-row, not by class)
    # and the lock glyph, which inherits.
    allowed = {"when", "how", "lock"}
    missing = sorted(used - styled - allowed)
    assert not missing, f"classes the home page uses with no rule in app.css: {missing}"


def test_starting_home_inside_a_coding_assistant_says_so_before_handing_out_the_link(tmp_path, monkeypatch, capsys):
    """1 Oct: I started Probant home from my own tool and gave Henry the link. The page came up, looked
    healthy, listed his ten matters — and refused the one action it exists for, because every session it
    launches inherits CLAUDECODE=1 and `ir` will not nest agent sessions.

    The refusal was correct and its wording was right. What was wrong is WHERE it arrived: at the click,
    after a browser round-trip, rather than at the launch that caused it. Warn, don't refuse — reading
    records still works — but warn while the mistake is one Ctrl-C away.
    """
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.delenv("IR_ALLOW_NESTED", raising=False)
    # Stop at the point the banner is printed; serving forever is not what is under test.
    import uvicorn
    monkeypatch.setattr(uvicorn.Server, "run", lambda *a, **k: None)

    assert H.run(open_browser=False) == 0
    out = capsys.readouterr().out
    assert "Anteriora home:" in out                                   # the link is still given
    assert "CLAUDECODE=1" in out and "WILL BE REFUSED" in out
    assert "anteriora home` in an ordinary terminal" in out
    # The warning and the click-time refusal must agree, or the page tells two stories about one cause.
    assert "nest" in out.lower()
    assert "normal terminal" in H.failure_message(["ir: refusing to launch a nested agent session"])

    # Outside an assistant, nothing is said — a warning that always prints is not a warning.
    monkeypatch.delenv("CLAUDECODE")
    assert H.run(open_browser=False) == 0
    out = capsys.readouterr().out
    assert "Anteriora home:" in out and "WILL BE REFUSED" not in out

    # And the escape hatch the refusal itself documents silences it.
    monkeypatch.setenv("CLAUDECODE", "1")
    monkeypatch.setenv("IR_ALLOW_NESTED", "1")
    assert H.run(open_browser=False) == 0
    assert "WILL BE REFUSED" not in capsys.readouterr().out


def test_the_technical_details_hide_whose_computer_it_was_and_never_carry_a_key():
    tail = ["\x1b[31m/Users/arnaud/probant-vm-bringup/final-P/.intake/20261003T185326Z-8f48ac\x1b[0m",
            "no InferRoute key (run `ir login`) and no IR_OPERATOR_API_KEY for direct mode",
            "sent with Authorization: Bearer inf_ABCDEFGHIJKLMNOP and key inf_ZYXWVUTSRQPONM at "
            "http://127.0.0.1:49439/#k=SECRETTOKEN123",
            "opening Demo/x — date bound 2020-01-01"]
    d = H.failure_detail(tail)
    assert "/Users/arnaud" not in d and "final-P" not in d and "\x1b" not in d
    assert "…/20261003T185326Z-8f48ac" in d                          # the name that says what failed survives
    assert "inf_ABCDEFGH" not in d and "inf_ZYXWV" not in d and "SECRETTOKEN" not in d and "Bearer inf" not in d
    assert "opening Demo" not in d and len(d.splitlines()) <= 6


def test_a_failed_launch_view_carries_message_and_detail_apart(home):
    h, c, _ = home
    import subprocess, sys, time
    proc = subprocess.Popen([sys.executable, "-c", "import sys; print('boom at /Users/x/y/z.py'); sys.exit(3)"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    it = {"id": "t", "matter": "m", "state": "failed", "url": None, "started": time.time(), "message": H.GENERIC_FAILURE,
          "detail": H.failure_detail(["boom at /Users/x/y/z.py"]), "proc": proc}
    proc.wait()
    v = h.launches.view(it)
    assert v["message"] == H.GENERIC_FAILURE and v["detail"] == "boom at …/z.py"


def test_the_page_shows_failures_as_a_sentence_with_the_details_folded_away():
    js = (STATIC / "home.js").read_text()
    assert "function failureNote" in js and 'el("details", "failure-detail"' in js and "Technical details" in js
    assert js.count("failureNote(") >= 3                             # defined once, used for a session and for a reading
    assert "It stopped with:" not in js


def test_going_somewhere_never_opens_another_tab_per_click():
    """Henry, 3 Oct: "the client should not open a new tab everytime we click somewhere to another page".
    A session replaces the tab it was opened from; every record reuses ONE named tab. Checked in a browser:
    three record clicks left one extra tab, and 'Open the session' left the count unchanged."""
    home_js = (STATIC / "home.js").read_text()
    app_js = (STATIC / "app.js").read_text()
    for name, js in (("home.js", home_js), ("app.js", app_js)):
        if name == "home.js":   # except a mark's outside link: another site, opened with no opener (privacy P10)
            js = js[:js.index("function openOutside")] + js[js.index("function markLinks"):]
        assert "_blank" not in re.sub(r"//[^\n]*", "", js), name
    opener = home_js[home_js.index("function openLocal"):home_js.index("function toast")]
    assert 'SESSION_LINK.test(url) ? "_self" : "probant-record"' in opener
    assert "noopener" not in re.sub(r"//[^\n]*", "", opener)            # it would force a new tab each time
    back = app_js[app_js.index("function goHome"):app_js.index("function renderTrust")]
    assert 'window.open(url, "_self")' in back


def test_a_share_chosen_with_the_file_chooser_arrives_as_bytes_and_a_typed_path_still_works(home, tmp_path):
    """5 Oct, the first test on a second Mac: "a shame that we have to input a path manually". A page is never given a
    file's path, so the chooser sends the file's bytes (as the document dialog sends its text)."""
    import base64
    from inferroute_cli import probant_share as SH
    _h, c, _tmp = home
    me = SH.identity()
    payload = SH.build_share([{"matter": "Acme/bike", "date_bound": "2026-02-01", "disclosure": "a bike light",
                               "marks": {}, "claims": [], "origin": "x"}], note="n", files=[], corpus_name="Acme cluster")
    blob = SH.seal_to(SH.public_card(me), payload, me)
    b64 = base64.b64encode(blob).decode()
    look = c.post("/api/sharing/open", json={"data_b64": b64}).json()
    assert look["preview"] is True and [m["matter"] for m in look["matters"]] == ["Acme/bike"]
    made = c.post("/api/sharing/open", json={"data_b64": b64, "client": "FromChooser"}).json()
    assert made["opened"] == ["FromChooser/bike"]
    # the typed path is unchanged
    share = tmp_path / "x.probant-share"
    share.write_bytes(blob)
    assert c.post("/api/sharing/open", json={"path": str(share)}).json()["preview"] is True
    # what goes wrong is said in words
    assert "did not arrive intact" in c.post("/api/sharing/open", json={"data_b64": "not base64!!"}).json()["error"]
    assert "choose the file" in c.post("/api/sharing/open", json={}).json()["error"]
    assert c.post("/api/sharing/open", json={"data_b64": base64.b64encode(b"junk").decode()}).status_code == 400


def test_the_share_dialog_offers_a_file_chooser_and_sends_the_files_bytes_not_a_path():
    js = (Path(__file__).resolve().parents[1] / "inferroute_cli" / "probant_web" / "home.js").read_text()
    body = js[js.index("function openShareDialog()"):js.index("// ── routing ──")]
    assert "Choose the file" in body and 'picker.type = "file"' in body and "readAsDataURL" in body
    assert "data_b64" in body and body.count("source(") >= 2          # both Look and Open use the chosen file
    # the typed path is out of sight until asked for, but still there
    assert "pathField.hidden = true" in body and "Type the file" in body and "pathField.hidden = false" in body



# ── continuing an earlier session, and the session that is still open ──

def test_a_continuation_puts_the_whole_earlier_session_in_the_matter_folder_and_a_short_message_in_the_box(home, monkeypatch):
    h, c, tmp = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    S.state_path("Acme", "cooling").write_text(json.dumps({"marks": {"WO-1-A1": {"latest": {"value": "relevant"}}}}))
    seen = {}
    url = "http://127.0.0.1:40123/#k=" + "k" * 43

    def fake_popen(argv, **kw):
        seen["env"] = kw["env"]
        p = FakeProc([f"Open this session in your browser:  {url}\n"])
        p.wait = lambda: time.sleep(0.5) or 0
        return p
    monkeypatch.setattr(H.subprocess, "Popen", fake_popen)
    r = c.post("/api/sessions", json={"id": "Acme/cooling", "continue_from": SID}).json()
    assert r["state"] in ("starting", "ready") and r["started_at"] > 0
    message = seen["env"]["IR_PROBANT_DRAFT"]
    # The notes file is NAMED for this session: the assistant's file tool refuses everything but the disclosure otherwise.
    assert seen["env"]["IR_ATTESTED_READABLE"] == f"previous-sessions/{SID[:13]}.md"
    assert message.startswith("Continue the session of") and f"previous-sessions/{SID[:13]}.md" in message
    assert "Read that file first" in message and len(message) < 600           # short: the box is for the person to edit
    ws = Path(S.load_record("Acme", "cooling")["workspace"])
    notes = (ws / "previous-sessions" / f"{SID[:13]}.md").read_text()
    assert "**The professional:** Run a survey" in notes and "**The assistant:** **Two** documents." in notes
    assert "> a wrist device" in notes                                         # the FULL query, not a cut-off one
    assert "1. WO-1-A1 (2019) — Title of WO-1-A1" in notes and "2. US-2-B2 (2019) — Title of US-2-B2" in notes
    assert "**relevant**" in notes and "- WO-1-A1 — Title of WO-1-A1" in notes
    assert "unsigned" not in notes                                              # an unsigned row is not a search
    assert not H.disclosure_info(ws)["files"] or "previous-sessions" not in [f["name"] for f in H.disclosure_info(ws)["files"]]


def test_a_long_query_is_kept_whole_in_the_notes(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    q = "word " * 200
    rdir = S.records_dir("Acme", "cooling")
    rows = [json.loads(ln) for ln in (rdir / f"{SID}.searches.jsonl").read_text().splitlines()]
    rows[0]["query_text"] = q.strip()
    (rdir / f"{SID}.searches.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    notes = H.continue_notes("Acme", "cooling", SID)["markdown"]
    assert q.strip() in notes and "…" not in notes


def test_a_continuation_of_something_that_is_not_a_session_of_this_matter_is_refused(home):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    assert c.post("/api/sessions", json={"id": "Acme/cooling", "continue_from": "../../etc/passwd"}).status_code == 404
    assert c.post("/api/sessions", json={"id": "Acme/cooling", "continue_from": "20260101T000000Z-deadbeef"}).status_code == 404


def test_a_continuation_does_not_rewrite_the_notes_a_live_session_is_reading(home, monkeypatch):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    url = "http://127.0.0.1:40123/#k=" + "k" * 43
    def live(argv, **kw):
        p = FakeProc([f"Open this session in your browser:  {url}\n"])
        p.poll = lambda: None                                    # still running
        p.wait = lambda: time.sleep(5) or 0
        return p
    monkeypatch.setattr(H.subprocess, "Popen", live)
    c.post("/api/sessions", json={"id": "Acme/cooling"})
    ws = Path(S.load_record("Acme", "cooling")["workspace"])
    for _ in range(40):
        if h.launches.running_for("Acme/cooling"):
            break
        time.sleep(0.05)
    c.post("/api/sessions", json={"id": "Acme/cooling", "continue_from": SID})
    assert not (ws / "previous-sessions").exists()


def test_an_ordinary_session_carries_no_draft(home, monkeypatch):
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    seen = {}
    monkeypatch.setattr(H.subprocess, "Popen", lambda argv, **kw: seen.update(env=kw["env"]) or FakeProc([]))
    monkeypatch.setenv("IR_PROBANT_DRAFT", "left over from a parent")
    c.post("/api/sessions", json={"id": "Acme/cooling"})
    assert "IR_PROBANT_DRAFT" not in seen["env"] and "IR_ATTESTED_READABLE" not in seen["env"]


def test_the_pages_return_to_a_running_session_and_offer_to_continue_a_finished_one():
    js = (STATIC / "home.js").read_text()
    app_js = (STATIC / "app.js").read_text()
    # A row that is the open session goes into it; anything else shows what it did.
    assert "if (s.__live) openLocal(s.__live.url);" in js and '"● open now"' in js
    # ...and a row is the open one only if it began after the launch did: the previous session is not it.
    assert "Date.parse(s.started_at) / 1000 >= (l.started_at || 0) - 5" in js
    assert 'button("Open your running session", "primary", () => openLocal(m.running.url))' in js
    assert 'button("Continue from this session", "primary"' in js and "continue_from: sid" in js

    # The session page puts the draft in the message box and sends nothing.
    assert "box.value = String(s.draft)" in app_js and "Nothing is sent until you press Send." in app_js
    assert 'send(String(s.draft))' not in app_js
    # The one exception (22 Oct, name checks started from the dialog): the app sends ONE fixed sentence, only on
    # a name session the home server started with auto=names, never a continuation's draft.
    # 15 Nov: or, for "Suggest names for me", the suggestion the page already offers: one of two fixed sentences.
    assert 'const NAMES_FIRST = "Check the names in my notes";' in app_js
    assert 'const NAMES_SUGGEST = "Suggest a few names and check each one";' in app_js
    assert "[NAMES_FIRST, NAMES_SUGGEST].find((t) => t === String(s.draft))" in app_js and "sendAuto(autoFirst)" in app_js
    home_py = (Path(__file__).resolve().parents[1] / "inferroute_cli" / "probant_home.py").read_text()
    assert 'NAMES_FIRST_MESSAGE = "Check the names in my notes"' in home_py
    assert 'autosend = auto in AUTO_FIRST and rec.get("kind") == "name" and not earlier' in home_py


def test_a_name_check_started_to_suggest_names_sends_the_suggestion_once(home, monkeypatch):
    """15 Nov: "Suggest names for me" creates a name check with no names, only the product and markets; its session's
    first message is the page's own suggestion sentence. Any other `auto` sends nothing, and a patent matter never
    gets one."""
    h, c, _ = home
    notes = ("Names being considered (one per line):\n\n\nThe product, in one or two sentences:\nA filter bottle.\n\n"
             "Where you will sell it (for example France, the EU, the US):\nFrance\n")
    assert c.post("/api/matters", json={"client": "Acme", "matter": "bottle", "kind": "name", "disclosure": notes}).json()["ok"]
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    seen = []
    monkeypatch.setattr(H.subprocess, "Popen", lambda argv, **kw: seen.append(kw["env"]) or FakeProc([]))
    c.post("/api/sessions", json={"id": "Acme/bottle", "auto": "suggest"})
    assert seen[-1]["IR_PROBANT_DRAFT"] == H.NAMES_SUGGEST_MESSAGE == "Suggest a few names and check each one"
    assert seen[-1]["IR_PROBANT_AUTOSEND"] == "1"
    app_js = (STATIC / "app.js").read_text()
    assert f'"{H.NAMES_SUGGEST_MESSAGE}"' in app_js                      # the very sentence the page offers
    for mid, auto in (("Acme/cooling", "suggest"), ("Acme/cooling", "names")):
        h.launches.items.clear()
        c.post("/api/sessions", json={"id": mid, "auto": auto})
        assert "IR_PROBANT_AUTOSEND" not in seen[-1] and "IR_PROBANT_DRAFT" not in seen[-1]


def test_a_past_sessions_searches_fold_and_use_their_own_columns():
    """Seen 5 Oct: opening a past session showed each document one letter wide. Its rows have three children, the
    live card's have four, and both used the four-column grid."""
    home_js, css = (STATIC / "home.js").read_text(), (STATIC / "app.css").read_text()
    assert 'el("details", "card")' in home_js and 'el("summary", "card-head"' in home_js
    assert 'el("li", "doc past"' in home_js
    assert ".doc.past { grid-template-columns: 26px minmax(0, 1fr) auto; }" in css
    assert "details.card > summary.card-head" in css


def test_inside_the_probant_app_the_banner_does_not_tell_the_person_to_keep_a_terminal_open(tmp_path, monkeypatch, capsys):
    """The app shows the page in its own window and hides the service's output: "Keep this terminal open" would
    refer to a terminal the person never sees. In a terminal, the old wording stays."""
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    monkeypatch.delenv("CLAUDECODE", raising=False)
    import uvicorn
    monkeypatch.setattr(uvicorn.Server, "run", lambda *a, **k: None)

    monkeypatch.setenv("IR_PROBANT_NO_BROWSER", "1")
    assert H.run(open_browser=False) == 0
    out = capsys.readouterr().out
    assert "Anteriora home:" in out and "terminal" not in out.lower() and "Quitting Anteriora" in out

    monkeypatch.delenv("IR_PROBANT_NO_BROWSER")
    assert H.run(open_browser=False) == 0
    assert "Keep this terminal open" in capsys.readouterr().out


def test_a_reading_session_can_be_ended_from_the_home_page():
    """22 Oct: a finished repository reading kept its session open and both End buttons answered 404, because the
    end route looked the id up as a matter and a reading has none ("repository · <name>")."""
    js = (STATIC / "home.js").read_text()
    assert 'await api("/api/sessions/end", { id: l.matter || matterId });' in js
    home_py = (Path(__file__).resolve().parents[1] / "inferroute_cli" / "probant_home.py").read_text()
    assert 'reading = any(it.get("intake_id") and it["matter"] == mid' in home_py


def test_a_first_name_check_continues_by_itself_after_the_trademark_data_is_installed():
    """0.9.122 test (22 Oct): a new founder pressed "Check the names" before the registers were on the computer and
    was left at the install card. The dialog now remembers the check, and a finished install starts it."""
    js = (STATIC / "home.js").read_text()
    assert 'sessionStorage.setItem("anteriora-auto-check", r.id)' in js
    assert 'if (pending && pending === m.id)' in js and 'await api("/api/sessions", { id: m.id, auto });' in js
    # 15 Nov: a check started to have names suggested continues as one (the kind is remembered beside the id)
    assert 'sessionStorage.setItem("anteriora-auto-kind", auto)' in js
    assert 'sessionStorage.getItem("anteriora-auto-kind") === "suggest" ? "suggest" : "names"' in js


def test_the_new_check_dialog_can_ask_for_names_to_be_suggested():
    """15 Nov: a founder with no names yet chooses "Suggest names for me": names are not required, the product is,
    and the check starts with auto "suggest" (the server turns that into the page's own suggestion sentence)."""
    js = (STATIC / "home.js").read_text()
    assert 'radio("have", "I have names to check"), sug = radio("suggest", "Suggest names for me")' in js
    assert "const nf = nameFields({}, { suggestable: true });" in js
    assert 'const auto = suggesting ? "suggest" : names.length ? "names" : "";' in js
    assert 'await api("/api/sessions", { id: r.id, auto });' in js


def test_the_key_card_says_who_to_ask_for_a_key():
    """22 Oct: the pilot is onboarded by hand, and the key card spoke of "the key InferRoute sent you" to people
    who had none. It now says where to ask, as text that can be copied."""
    js = (STATIC / "home.js").read_text()
    card = js[js.index("function keyCard"):js.index("// ── pages ──")]
    # Since the 13 Nov cut-over the key comes from the account page, not from support (15 Nov, cleared by lead).
    assert '"sub selectable", "No key yet? Make one at anteriora.inferroute.ai/account/key. A key made on inferroute.ai is a different key and does not work in Anteriora."' in card


def test_home_notices_are_shown_once_and_leave_with_their_page():
    """21 Oct audit: on the home page notices stacked, the same one twice, and stayed through route changes. Drives
    the page's real toast()/clearToasts(): a repeat is one notice; leaving a page clears its notices but keeps the
    one raised by the click that moved it, and keeps an error a few seconds more."""
    import shutil, subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    js = (STATIC / "home.js").read_text()
    start = js.index("  const shownToasts = new Map();")
    end = js.index("\n  }\n", js.index("  function clearToasts()")) + 4
    harness = """
let now = 1000; Date.now = () => now;
const timers = []; global.setTimeout = (f, ms) => { timers.push({ f, at: now + ms }); return timers.length; };
global.clearTimeout = (id) => { if (timers[id - 1]) timers[id - 1].f = null; };
const run = (to) => { now = to; for (const t of timers) if (t.f && t.at <= now) { const f = t.f; t.f = null; f(); } };
const box = []; const $ = () => ({ append: (n) => box.push(n) });
const el = (tag, cls, text) => ({ cls, text, remove() { const i = box.indexOf(this); if (i >= 0) box.splice(i, 1); } });
""" + js[start:end] + """
toast("Saved."); toast("Saved."); toast("Saved.", "error");
const once = box.length;
now = 5000; toast("Matter created.");
clearToasts();
const afterRoute = box.map((n) => n.text + "/" + n.cls);
run(7900); const errorLater = box.map((n) => n.text);
run(8100); const errorGone = box.map((n) => n.text);
console.log(JSON.stringify({ once, afterRoute, errorLater, errorGone }));
"""
    r = subprocess.run([node, "-e", harness], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-600:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["once"] == 2                                     # "Saved." once as info, once as an error
    assert out["afterRoute"] == ["Saved./toast error", "Matter created./toast info"]
    assert out["errorLater"] == ["Saved.", "Matter created."] and out["errorGone"] == ["Matter created."]
    assert "    clearToasts();" in js[js.index("async function route()"):]



def test_dialog_buttons_stay_in_view_while_the_dialog_scrolls():
    """21 Oct audit: "Create matter" sat below the fold of a 1280x800 screen in the new-matter dialog. The dialog's
    body scrolls and its card does not, so the buttons stay at the bottom of the card."""
    css = (STATIC / "app.css").read_text()
    assert "#dialog .modal-card { display: flex; flex-direction: column; overflow: hidden; }" in css
    assert re.search(r"#dialog \.dialog-body \{[^}]*min-height: 0; overflow-y: auto;", css)
    assert re.search(r"#dialog \.dialog-actions \{ flex: none;", css)


def test_the_review_draft_shows_the_markdown_as_it_reads_above_the_box():
    """21 Oct audit: the review-draft box showed raw Markdown ("#", "##", ">"). The box stays the thing edited and
    saved; above it, a folding view of the same text through common.js markdown(), which now shows a "> " passage
    as a quote."""
    import shutil, subprocess
    js = (STATIC / "home.js").read_text()
    review = js[js.index("async function reviewDraftDialog"):js.index("// ── starting a session ──")]
    assert 'const preview = el("details", "md-preview-fold", el("summary", "", "How it reads"), shown);' in review
    assert "shown.append(markdown(text.value))" in review and "preview.open = true;" in review
    assert review.index("      preview,\n") < review.index('field("Disclosure", text,')
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    harness = """
const made = []; global.document = { createElement: (t) => ({ t, kids: [], className: "", append(...c) { this.kids.push(...c); } }),
  createTextNode: (x) => ({ text: x }), createDocumentFragment: () => ({ kids: [], append(...c) { this.kids.push(...c); } }) };
global.window = {};
require(process.argv[1]);
const out = window.ProbantUI.markdown("# Routing\\n\\n> if allowed(user): route()\\n> second line\\n\\nAfter.");
console.log(JSON.stringify(out.kids.map((k) => k.t)));
"""
    r = subprocess.run([node, "-e", harness, str(STATIC / "common.js")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-600:]
    assert json.loads(r.stdout.strip().splitlines()[-1]) == ["h4", "blockquote", "p"]


def test_the_session_list_badge_reads_every_check_its_session_page_shows(home):
    """The session page shows "◐ 1 search was sent but never answered" under its checks; the list row for the
    same session said "✓ checked". One predicate, computed here, and the list badge reads it."""
    h, c, _ = home
    c.post("/api/matters", json={"client": "Acme", "matter": "cooling"})
    _session_fixture()
    row = c.get("/api/matter", params={"id": "Acme/cooling"}).json()["sessions"][0]
    assert row["ai_verified"] and row["boxed"] and row["unanswered"] == 1
    assert row["checked"] is False
    js = (Path(H.__file__).resolve().parent / "probant_web" / "home.js").read_text()
    assert "s.ai_verified && s.boxed ?" not in js and 's.checked ? "ok-text"' in js


def test_an_earlier_session_says_which_replies_were_cut_off(monkeypatch):
    """A reply that was stopped or cut by an error is kept as what was shown; continued from, it must not read as
    a finished answer (23 Oct: a cut paragraph followed by its rewrite)."""
    detail = {"started_at": 0, "searches": [], "marks": {}, "conversation": [
        {"kind": "user", "text": "List twelve features"},
        {"kind": "assistant", "text": "1. A sealed", "cut": "stopped"},
        {"kind": "assistant", "text": "the amount of", "cut": "error"},
        {"kind": "redone"},
        {"kind": "assistant", "text": "The whole answer."}]}
    monkeypatch.setattr(H, "session_detail", lambda *a: detail)
    notes = H.continue_notes("Acme", "cooling", "20261023T000000Z-x")["markdown"]
    assert "**The assistant:** 1. A sealed *(stopped by the professional here)*" in notes
    assert "**The assistant:** the amount of *(cut off here by an error)*" in notes
    assert "**The assistant:** The whole answer.\n" in notes


def test_the_home_page_says_an_offline_search_machine_is_offline_calmly():
    """0.9.124 end-to-end test: with the search machine's name not resolving, Home said it "cannot be found… It
    needs looking at", with no hours and nobody to ask. Runs the page's own searchStatusBar() over every state
    (tests/availability_mode_sim.js): offline is said as offline, with what still works, the hours when the
    service publishes them, and the support address otherwise."""
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    root = Path(__file__).resolve().parent.parent
    r = subprocess.run([node, str(root / "tests" / "availability_mode_sim.js")], cwd=root,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, (r.stdout + r.stderr)[-1200:]


def test_a_patent_session_asks_before_starting_while_search_is_offline():
    """The Home page asks before a prior-art session starts with search offline, and only for a patent matter."""
    src = (Path(__file__).resolve().parent.parent / "inferroute_cli" / "probant_web" / "home.js").read_text()
    fn = src[src.index("  async function startSession(matterId, onChange, kind, info) {"):src.index('await api("/api/sessions", { id: matterId })', src.index("  async function startSession("))]
    assert 'kind && kind !== "name" ? await searchOfflineNow() : null' in fn and "Patent search is offline right now" in fn
    # 0.9.129: a machine that starts on request is asked for (unless already starting), and the session opens at once
    assert 'if (off && off.startable)' in fn and 'api("/api/search-start", {})' in fn
    assert '} else if (off && !(await confirmBox("Patent search is offline right now"' in fn
    assert 'startSession(m.id, open, m.kind || "invention", {' in src
    assert 'startSession(m.id, refresh, isName ? "name" : "invention", {' in src


def test_opening_a_matter_starts_at_the_top_of_its_page():
    """0.9.124 end-to-end test: opening a matter from a scrolled list landed at the bottom of the matter page, because
    the page is one scrolling document and the router kept the list's position. A new route scrolls to the top
    (checked in a browser at 390 and 1280 px); a redraw of the same route keeps the reader's place."""
    src = (Path(__file__).resolve().parent.parent / "inferroute_cli" / "probant_web" / "home.js").read_text()
    fn = src[src.index("  async function route() {"):src.index("  function showNoKey()")]
    assert "if (h !== lastRoute) { lastRoute = h; window.scrollTo(0, 0); }" in fn
    assert fn.index("window.scrollTo(0, 0)") < fn.index("return renderMatter(")


def test_readings_and_drafts_are_named_for_what_they_are():
    """0.9.124 end-to-end test: a repository draft said "Created from your document"; a reading said "A session is
    open on this matter" and still looked at work once it had finished; the sessions list showed a bare "browser"."""
    src = (Path(__file__).resolve().parent.parent / "inferroute_cli" / "probant_web" / "home.js").read_text()
    assert "Created from your ${draftSource(m)}" in src
    assert 'o.source_kind === "repo" || o.repo ? "repository" : "document"' in src
    assert '"Reading done. " : "Reading in progress. "' in src
    assert "{ finished: Boolean(d.finished) }" in src
    assert '? "browser" :' not in src and '"in the browser"' in src


def test_rc125_d11_name_counts_key_card_and_crumbs():
    """rc 0.9.125 e2e (D11): a check of 2 names read "8 names" (every spelling searched was counted); the red "Press
    Replace key" card stayed after the key was replaced (shot 10); the reopened session's header read
    "← Matters / Personal/kettle-names"."""
    from inferroute_cli import probant_home as H
    searched = ["Brewlio", "Brew Lio", "Brewlyo", "Brewlios", "Teavora", "Tea Vora", "Teavore", "Teavoras"] * 2
    assert H.name_counts(searched, ["Brewlio", "Teavora"]) == {"names": 2, "spellings": 8}
    assert H.name_counts(["Kwench"], []) == {"names": 1, "spellings": 1}          # no notes: the searches are all there is
    js = (STATIC / "home.js").read_text()
    assert 'plural(s.spellings, "spelling", "spellings")' in js
    i = js.index("if (l.key_problem) box.append(replaceKeyButton(")
    assert "dismissLaunch(l.id); box.remove();" in js[i:i + 200]
    # 1 Nov 2026: the crumb names the matter as the home page does (no "Personal /"; an older client as "Acme · x")
    assert 'el("span", "sub", " / "),\n      button(matterId' not in js and 'matterLabel({ client: c, matter: m.join("/") })' in js


def test_a_trademark_server_that_never_answers_is_reported_not_waited_on(home, monkeypatch):
    # rc 0.9.125 re-test (N1): with the download host blocked the page said "Downloading and checking…" for over
    # ten minutes. Before the server answers, the install has a budget; after the budget, a plain error.
    import threading
    from inferroute_cli import tm_install
    h, c, _ = home
    release = threading.Event()

    def never_connects(target, url=None, progress=None, on_connect=None):
        release.wait(10)
        raise tm_install.InstallError("could not install the trademark index: timed out")
    monkeypatch.setattr(tm_install, "install", never_connects)
    monkeypatch.setattr("inferroute_cli.probant_home.TM_CONNECT_BUDGET_S", 0.5)
    r = c.post("/api/tm-index/install", json={})
    assert r.status_code == 504 and "could not be reached" in r.json()["error"], r.text
    # The abandoned attempt still holds the file: a second press waits for it instead of starting a second writer.
    assert c.post("/api/tm-index/install", json={}).status_code == 409
    release.set()


def test_a_slow_trademark_download_that_has_connected_is_waited_for(home, monkeypatch):
    import time
    from inferroute_cli import tm_install
    h, c, _ = home

    def slow(target, url=None, progress=None, on_connect=None):
        on_connect()
        time.sleep(1.5)
        return target
    monkeypatch.setattr(tm_install, "install", slow)
    monkeypatch.setattr("inferroute_cli.probant_home.TM_CONNECT_BUDGET_S", 0.5)
    r = c.post("/api/tm-index/install", json={})
    assert r.status_code == 200 and r.json() == {"ok": True}, r.text


# ── started on request (0.9.129) ─────────────────────────────────────────────────────────────────────────────────

def test_a_wake_address_is_accepted_only_on_inferroute_hosts():
    from inferroute_cli.probant_search_setup import published_wake
    ok = "https://ir-search-wake-851040540464.europe-west4.run.app"
    assert published_wake({"wake": ok}) == ok and published_wake({"wake": ok + "/"}) == ok
    for bad in ("https://wake.inferroute.ai",                                      # not listed: a subdomain is not enough
                "https://x.inferroute.ai:abc",                                     # a malformed port must not raise
                "http://ir-search-wake-851040540464.europe-west4.run.app",       # the key would travel in clear
                "https://evil-851040540464.europe-west4.run.app",                  # someone else's Cloud Run
                "https://inferroute.ai.evil.example", "https://evilinferroute.ai",
                ok + "/wake", ok + "?x=1", "https://u:p@wake.inferroute.ai", ok + ":8443", None, 5, ""):
        assert published_wake({"wake": bad}) is None, bad


def test_the_start_request_carries_the_saved_key_to_the_wake_service_only(monkeypatch, tmp_path):
    from inferroute_cli import probant_home as H, config
    seen = {}

    class R:
        def __init__(self, body): self.body = body
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return self.body

    def fake_open(req, timeout=0):
        seen["url"], seen["key"], seen["method"] = req.full_url, req.get_header("X-api-key"), req.get_method()
        return R(b'{"accepted": true, "state": "off"}')

    monkeypatch.setattr(config, "load", lambda: config.Credentials(api_key="ir-test-key", api_url="https://api.inferroute.ai"))
    monkeypatch.setattr(H._NO_REDIRECT, "open", fake_open)
    out = H._wake_request("https://wake.inferroute.ai")
    assert out["ok"] and seen == {"url": "https://wake.inferroute.ai/wake", "key": "ir-test-key", "method": "POST"}
    assert H._NO_REDIRECT.open is not None
    assert H._wake["requested_at"] > 0
    monkeypatch.setattr(config, "load", lambda: config.Credentials(api_key="", api_url="https://api.inferroute.ai"))
    seen.clear()
    out = H._wake_request("https://wake.inferroute.ai")
    assert not out["ok"] and "no Anteriora key" in out["reason"] and seen == {}


def test_a_wake_refused_for_no_search_unit_says_how_to_get_one(monkeypatch):
    """ir-search-wake answers 402 to an account that may not start the machine (wake/permit-required, Henry's C)."""
    import io, urllib.error
    from inferroute_cli import config, probant_home as H
    monkeypatch.setattr(config, "load", lambda: config.Credentials(api_key="k", api_url="https://api.inferroute.ai"))

    def refuse(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 402, "Payment Required", {}, io.BytesIO(b"{}"))
    monkeypatch.setattr(H._NO_REDIRECT, "open", refuse)
    out = H._wake_request("https://wake.inferroute.ai")
    assert not out["ok"] and "needs a search unit" in out["reason"] and "anteriora.inferroute.ai/account/buy" in out["reason"]


def test_the_wake_status_is_reduced_to_what_the_page_shows(monkeypatch):
    from inferroute_cli import probant_home as H

    class R:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1):
            return b'{"state": "starting", "ready_by": "2026-11-08 10:15:00Z", "until": "x", "anything": "else"}'

    monkeypatch.setattr(H._NO_REDIRECT, "open", lambda req, timeout=0: R())
    H._wake.update(at=0.0, status=None)
    assert H._wake_status("https://wake.inferroute.ai") == {"state": "starting", "ready_by": "2026-11-08T10:15:00Z"}
    H._wake.update(at=0.0, status=None)
    monkeypatch.setattr(H._NO_REDIRECT, "open", lambda req, timeout=0: (_ for _ in ()).throw(OSError("down")))
    assert H._wake_status("https://wake.inferroute.ai") == {"state": "unknown"}


def test_the_key_never_follows_a_redirect():
    """Review of 0.9.129 (H2): urllib follows a 302 on POST and copies x-api-key to the new host, even over http."""
    import io
    import urllib.error
    from inferroute_cli import probant_home as H
    h = H._NoRedirectHandler()
    assert h.redirect_request(None, io.BytesIO(), 302, "Found", {}, "http://evil.example/") is None
    # and the opener the wake calls use carries that handler
    assert any(isinstance(x, H._NoRedirectHandler) for x in H._NO_REDIRECT.handlers)


def test_the_matter_page_shows_each_marks_filing_date():
    """15 Nov design review: every search returned each mark's filing date and nothing showed it. The matter page
    shows it on each mark and on each other filing of the same name, worded as the assistant reads it."""
    js = (STATIC / "home.js").read_text()
    assert 'function filingDate(h) { return h && h.filed ? `, filing date ${h.filed}` : ""; }' in js
    assert js.count("${filingDate(h)}") >= 1 and js.count("${filingDate(a)}") >= 1


def test_a_name_matter_shows_one_card_per_name_with_a_trade_marks_block_and_no_grade():
    """15 Nov design review (approved by Henry): one card per searched name, in the order of the founder's notes, with
    a titled "Trade marks" block; no light, no score, no grade word. The Domains block comes with the names box and
    nothing stands in for it until then."""
    js = (STATIC / "home.js").read_text()
    fn = js[js.index("  // ── a name's card on a name matter's page ──"):js.index("  async function renderMatter(matterId) {")]
    assert 'el("h4", "", "Trade marks")' in fn and 'el("div", "name-card-blocks", tm)' in fn
    assert "Domains" not in fn.replace("a Domains block joins", "").replace('"Domains" block joins', "").replace('an empty "Domains" box', "")
    for word in ("score", "light", "risk", "clear", "available", "safe"):
        code = "\n".join(line.split("//")[0] for line in fn.splitlines())
        assert word not in code.lower(), word
    assert "${filingDate(h)}" in fn and "${filingDate(a)}" in fn
    assert "Every search the assistant ran" not in js and 'p.append(el("h2", "section", "Results for each name"))' in js
    css = (STATIC / "app.css").read_text()
    assert ".name-card-blocks { display: grid;" in css


def test_a_name_matter_offers_the_export_for_a_trademark_professional():
    """15 Nov: the button asks the app (not the assistant) to write trademark-search-report.md, then says where it is."""
    js = (STATIC / "home.js").read_text()
    i = js.index('button("Export for a trademark professional"')
    block = js[i:i + 700]
    assert 'api("/api/tm-report", { id: m.id })' in block and "tilde(r.file)" in block
    assert js.index("for (const card of cards) p.append(nameCard(card));") < i      # shown with the results it exports


# ── Quit Anteriora (0.9.142) ──

class _LiveProc:
    """A session process that is running until it is asked to end."""
    def __init__(self):
        self.returncode = None
        self.terminated = self.killed = False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


def _live_launch(h, matter="Acme/cooling", state="ready"):
    proc = _LiveProc()
    h.launches.items["x1"] = {"id": "x1", "matter": matter, "intake_id": "", "started": time.time(), "state": state,
                              "url": None, "message": "", "tail": [], "proc": proc}
    return proc


def test_quit_is_refused_without_the_page_key_and_from_another_origin(home):
    h, c, _ = home
    called = []
    h.quit = lambda: called.append(1)
    proc = _live_launch(h)
    assert c.post("/api/quit", json={}, headers={"authorization": ""}).status_code == 401
    assert c.post("/api/quit", json={}, headers={"authorization": "Bearer wrong"}).status_code == 401
    assert c.post("/api/quit", json={}, headers={"origin": "https://evil.example"}).status_code == 403
    assert c.post("/api/quit", json={}, headers={"host": "evil.example:45678"}).status_code == 421
    assert c.get("/api/quit", headers={"authorization": ""}).status_code == 401
    time.sleep(0.5)
    assert not called and not proc.terminated


def test_quit_ends_open_sessions_then_stops_the_server(home):
    from fastapi.testclient import TestClient
    h, _, _ = home
    called = []
    h.quit = lambda: called.append(1)
    running, lingering = _live_launch(h), _LiveProc()
    h.launches.items["x2"] = {"id": "x2", "matter": "Acme/other", "intake_id": "", "started": time.time(),
                              "state": "ended", "url": None, "message": "", "tail": [], "proc": lingering}
    # Inside `with`, so the server's event loop outlives the request and the stop scheduled after the answer runs.
    with TestClient(h.app(), base_url="http://127.0.0.1:45678") as c:
        c.headers.update({"authorization": f"Bearer {h.token}"})
        assert c.get("/api/quit").json() == {"offered": True, "open_sessions": 1}
        r = c.post("/api/quit", json={})
        assert r.status_code == 200 and r.json() == {"ok": True, "ended": 1}
        assert running.terminated and lingering.terminated            # the finished session's page process too
        assert h.launches.items["x1"]["state"] == "ended"
        for _ in range(40):
            if called:
                break
            time.sleep(0.05)
    assert called == [1]


def test_quit_is_not_offered_where_the_app_owns_the_server(home):
    h, c, _ = home                                    # h.quit stays None: what run() leaves inside the Mac app
    proc = _live_launch(h)
    assert c.get("/api/quit").json() == {"offered": False, "open_sessions": 1}
    assert c.post("/api/quit", json={}).status_code == 409
    assert not proc.terminated


def test_the_page_offers_quit_and_confirms_only_when_a_session_is_open():
    js = (STATIC / "home.js").read_text()
    html = (STATIC / "home.html").read_text()
    assert '<button id="quit" class="ghost" type="button" hidden>Quit Anteriora</button>' in html
    assert 'if (open > 0 && !(await confirmBox("Quit Anteriora?", "Open sessions end.", "Quit Anteriora"))) return;' in js
    assert '"Anteriora has stopped. You can close this tab."' in js
    assert 'await api("/api/quit", {});' in js


@pytest.mark.skipif(not __import__("sys").platform.startswith("linux"), reason="the running-home record is Linux only")
def test_a_second_start_reopens_the_running_home_page_and_quit_stops_it(tmp_path, monkeypatch, capsys):
    """S4: a second launch from the app menu must bring back the page already running, not start a second server.
    Then Quit, from the page's own route, stops the real server and removes its record."""
    import os
    import threading
    import urllib.request
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setenv("IR_PROBANT_ROOT", str(tmp_path / "Probant"))
    monkeypatch.delenv("IR_PROBANT_NO_BROWSER", raising=False)
    opened = []
    monkeypatch.setattr(H, "launch_browser", lambda url: opened.append(url) or True)
    first = threading.Thread(target=H.run, kwargs={"open_browser": False}, daemon=True)
    first.start()
    for _ in range(100):
        if H.running_file().exists():
            break
        time.sleep(0.05)
    rec = json.loads(H.running_file().read_text())
    assert stat.S_IMODE(H.running_file().stat().st_mode) == 0o600 and rec["pid"] == os.getpid()
    url = f"http://127.0.0.1:{rec['port']}/#k={rec['token']}"
    # A second start is a different process in real life; here the same one, so the pid check is set aside.
    monkeypatch.setattr(H.os, "getpid", lambda: -1)
    assert H.running_home() == url
    assert H.run(open_browser=True) == 0                       # returns at once: no second server
    assert opened == [url] and "already running" in capsys.readouterr().out
    req = urllib.request.Request(f"http://127.0.0.1:{rec['port']}/api/quit", data=b"{}", method="POST",
                                 headers={"authorization": f"Bearer {rec['token']}", "content-type": "application/json"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as r:
        assert json.loads(r.read()) == {"ok": True, "ended": 0}
    first.join(timeout=10)
    assert not first.is_alive() and not H.running_file().exists()
    assert H.running_home() is None


def test_a_record_left_by_a_dead_server_starts_a_new_one(tmp_path, monkeypatch):
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    H.running_file().parent.mkdir(parents=True)
    H.running_file().write_text(json.dumps({"pid": 2 ** 22 + 12345, "port": 1, "token": "t"}))
    assert H.running_home() is None
    H.running_file().write_text("not json")
    assert H.running_home() is None


def test_the_no_key_page_promises_the_reopen_only_where_it_is_built():
    """The second launch reopens the page on Linux only (0.9.142). In a Mac browser (the Mac app) the no-key heading
    says to close the tab and open Anteriora again instead (lead, 15 Nov)."""
    html = (STATIC / "home.html").read_text()
    assert "<h1>Open Anteriora again; it opens its page for you.</h1>" in html
    js = (STATIC / "home.js").read_text()
    nokey = js[js.index("function showNoKey"):js.index("function showNoKey") + 800]
    assert '/Mac/i.test(navigator.platform || navigator.userAgent || "")' in nokey
    assert '"Close this tab and open Anteriora again."' in nokey
