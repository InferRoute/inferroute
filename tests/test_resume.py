"""`ir --resume` resolution: argv parsing + the inferroute-aware session listing.

The menu (`resume._pick`) is a full-screen TUI and isn't unit-tested; the logic
that feeds it — parsing the resume flags, finding the cwd's transcripts, marking
YOUR inferroute sessions (from launch.launch_index) apart from native ones, and
annotating them with model/cost — is.
"""
import json
import os

import pytest

from inferroute_cli import resume


# ── argv parsing ──────────────────────────────────────────────────────────────

def test_parse_modes_and_ids():
    assert resume._parse(["--resume"]) == ("menu", None, [])
    assert resume._parse(["-r"]) == ("menu", None, [])
    assert resume._parse(["--continue"]) == ("continue", None, [])
    assert resume._parse(["-c"]) == ("continue", None, [])
    assert resume._parse(["--resume", "abc123"]) == ("menu", "abc123", [])
    assert resume._parse(["--resume=abc123"]) == ("menu", "abc123", [])
    # a following flag is NOT consumed as an id; other passthrough survives
    assert resume._parse(["--resume", "--verbose"]) == ("menu", None, ["--verbose"])
    assert resume._parse(["--foo", "-c", "bar"]) == ("continue", None, ["--foo", "bar"])


# ── session listing + IR/native classification ────────────────────────────────

def _write_transcript(d, sid, *, title=None, branch="main", model=None, user="hello"):
    rows = []
    rows.append({"type": "user", "sessionId": sid, "gitBranch": branch,
                 "message": {"role": "user", "content": user}})
    if model:
        rows.append({"type": "assistant", "message": {"role": "assistant", "model": model}})
    if title:
        rows.append({"type": "assistant", "aiTitle": title, "message": {}})
    (d / f"{sid}.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\n")


def _setup(tmp_path, monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    cwd = "/work/proj"
    proj = tmp_path / ".claude" / "projects" / cwd.replace("/", "-")
    proj.mkdir(parents=True)
    return cwd, proj


def test_list_marks_inferroute_sessions_and_reads_cost(tmp_path, monkeypatch):
    cwd, proj = _setup(tmp_path, monkeypatch)
    # one ir session (in the index + a cost file) and one native session
    _write_transcript(proj, "ir1", title="Fix the bug", model="moonshotai/Kimi-K2.6-TEE")
    _write_transcript(proj, "native1", title="Plain claude chat", model="claude-opus-4-8")
    # ir index entry for ir1 only
    idx = tmp_path / ".config" / "inferroute"
    idx.mkdir(parents=True)
    (idx / "launches.jsonl").write_text(
        json.dumps({"id": "ir1", "model": "moonshotai/Kimi-K2.6-TEE", "lane": "economy",
                    "cwd": cwd, "ts": 1.0}) + "\n")
    # cost file for ir1
    sess = tmp_path / ".inferroute" / "sessions"
    sess.mkdir(parents=True)
    (sess / "ir1.cost").write_text("0.413700")

    sessions = resume.list_sessions(cwd)
    by_id = {s.id: s for s in sessions}
    assert set(by_id) == {"ir1", "native1"}

    ir1 = by_id["ir1"]
    assert ir1.is_ir is True
    assert ir1.model == "moonshotai/Kimi-K2.6-TEE"
    assert ir1.lane == "economy"
    assert abs(ir1.cost_usd - 0.4137) < 1e-9
    assert ir1.title == "Fix the bug"

    nat = by_id["native1"]
    assert nat.is_ir is False
    assert nat.cost_usd is None
    assert nat.lane is None

    # inferroute sessions are grouped ahead of native ones
    assert sessions[0].is_ir and not sessions[-1].is_ir


def test_list_falls_back_to_first_user_message_for_title(tmp_path, monkeypatch):
    cwd, proj = _setup(tmp_path, monkeypatch)
    _write_transcript(proj, "s1", title=None, user="please refactor the parser")
    s = resume.list_sessions(cwd)[0]
    assert s.title == "please refactor the parser"


def test_newest_returns_most_recent(tmp_path, monkeypatch):
    cwd, proj = _setup(tmp_path, monkeypatch)
    _write_transcript(proj, "old", title="old")
    _write_transcript(proj, "new", title="new")
    os.utime(proj / "old.jsonl", (1000, 1000))
    os.utime(proj / "new.jsonl", (2000, 2000))
    assert resume.newest(cwd) == "new"


def test_empty_or_missing_project_dir(tmp_path, monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    assert resume.list_sessions("/nowhere/at/all") == []
    assert resume.newest("/nowhere/at/all") is None


# ── menu scrolls as the cursor moves (the bug: ListView was height:auto) ──────

def _mk(n):
    return [resume.Session(id=f"s{i}", title=f"Session {i}", mtime=float(1000 - i),
                           branch="main", is_ir=(i % 2 == 0),
                           model="moonshotai/Kimi-K2.6-TEE" if i % 2 == 0 else None,
                           lane="standard" if i % 2 == 0 else None,
                           cost_usd=0.12 if i % 2 == 0 else None)
            for i in range(n)]


def test_menu_scrolls_when_moving_past_the_fold():
    import asyncio

    async def drive():
        app = resume._build_resume_app(_mk(40))   # far more than fit on screen
        async with app.run_test(size=(100, 24)) as pilot:
            lv = app.query_one("#picker")
            assert lv.scroll_offset.y == 0          # starts at top
            await pilot.press(*(["down"] * 25))     # walk past the visible fold
            assert lv.index == 25                   # highlight advanced
            assert lv.scroll_offset.y > 0           # ...and the list scrolled to follow

    asyncio.run(drive())


def test_menu_enter_returns_chosen_session_id():
    import asyncio

    async def drive():
        app = resume._build_resume_app(_mk(40))
        async with app.run_test(size=(100, 24)) as pilot:
            await pilot.press("down", "down", "enter")  # pick the 3rd row
            return app.chosen

    assert asyncio.run(drive()) == "s2"


def test_a_confidential_session_resumes_on_the_confidential_lane(tmp_path, monkeypatch):
    """The resume path must never replay a sealed session's transcript through the plaintext
    lane: an index record with lane=confidential hands off to confidential.launch."""
    from inferroute_cli import resume, launch, confidential
    monkeypatch.setattr(launch, "launch_index", lambda: {"sess-1": {"model": "Kimi-K2.6", "lane": "confidential"}})
    called = {}
    monkeypatch.setattr(confidential, "launch", lambda args: (called.__setitem__("args", args), 0)[1])
    plain = {}
    monkeypatch.setattr(resume, "_launch", lambda *a, **k: (plain.__setitem__("hit", True), 0)[1])
    rc = resume.handle(["--resume", "sess-1", "--verbose"])
    assert rc == 0 and "hit" not in plain
    # the id's case depends on whether the cached catalog still lists this withdrawn model
    assert [a.lower() for a in called["args"]] == ["--model", "kimi-k2.6", "--verbose", "--resume", "sess-1"]


def test_confidential_status_line_names_the_lane_and_shows_live_privacy_figures(tmp_path):
    import json
    import subprocess
    from inferroute_cli import confidential as C
    from inferroute_local.confidential.receipt import Receipt
    r = Receipt(session_id="abcdef12", model_short="kimi-k2.6", upstream_model="m/Kimi-TEE", fleet_id="c", transport="t")
    r.instance = {"id": "d6af7f39-0000"}
    r.verified_at = "2026-09-12T01:04:38Z"
    r.verdict = "confidential"
    r.counters["plaintext_bytes_sealed_here"] = 401239
    r.counters["estimated_cost_usd"] = 0.1234
    r.path = str(tmp_path / "receipt.json")
    r.save()
    prefix = C._strip_prefix(r)
    assert prefix == "🔒 confidential · kimi-k2.6 · enclave verified 01:04Z"
    assert "d6af7f39" not in prefix, "no instance id on the status line"
    args = ["--settings", json.dumps({"statusLine": {"type": "command", "command": "printf '%s' 'X'"}})]
    C._attach_counter(args, r.path)
    cmd = json.loads(args[1])["statusLine"]["command"]
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    # "0 B in the clear" was a constant printed beside a real counter — the same thing render_summary
    # refuses to do forty lines away, with a comment explaining why. Nothing measures it.
    assert out.returncode == 0
    assert out.stdout == ("X · 391 KB sealed here · nothing in the clear (by construction, not a count)"
                          " │ $0.12")
    assert "0 B in the clear" not in out.stdout
    r.counters["plaintext_bytes_sealed_here"] = 3 * 1048576 + 524288
    r.save()
    out = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True)
    assert out.stdout == ("X · 3.5 MB sealed here · nothing in the clear (by construction, not a count)"
                          " │ $0.12")
    C._attach_counter(args := ["--settings", "{}"], r.path)   # malformed settings: untouched, no crash
    assert args[1] == "{}"


def _resume_with_no_index(monkeypatch, model="Kimi-K2.6"):
    """A resume whose launch-index row is gone — the file is best-effort (`_record_launch` swallows its
    write errors), unsigned, and outside INFERROUTE_HOME, so this is an ordinary state, not an exotic one."""
    from inferroute_cli import resume, launch, confidential
    monkeypatch.setattr(launch, "launch_index", lambda: {})
    monkeypatch.setattr(resume, "_transcript_models", lambda *a, **k: [model] if isinstance(model, str) else list(model))
    seen = {}
    monkeypatch.setattr(confidential, "launch", lambda args: (seen.__setitem__("confidential", args), 0)[1])
    monkeypatch.setattr(resume, "_launch", lambda *a, **k: (seen.__setitem__("standard", True), 0)[1])
    return resume, seen


def test_a_resume_with_no_recorded_lane_does_not_silently_drop_to_plaintext(tmp_path, monkeypatch, capsys):
    """An audit of 23 Sep: losing one line of an unprotected local file moved a session from the sealed
    lane to the one InferRoute can read, with nothing printed. A FRESH launch of an enclave-backed model
    takes the confidential lane, so a resume that cannot recall its lane takes it too — and says why."""
    resume, seen = _resume_with_no_index(monkeypatch)
    rc = resume.handle(["--resume", "sess-9"])
    assert rc == 0
    assert "standard" not in seen, "it fell to the plaintext lane with no record either way"
    assert [a.lower() for a in seen["confidential"][:2]] == ["--model", "kimi-k2.6"]
    assert "lane was not recorded" in capsys.readouterr().err


def test_plain_still_wins_when_the_lane_is_unknown(tmp_path, monkeypatch):
    """The default must not become a trap: someone who asked for the standard lane gets it."""
    resume, seen = _resume_with_no_index(monkeypatch)
    rc = resume.handle(["--resume", "sess-9"], plain=True)
    assert rc == 0 and "confidential" not in seen and seen.get("standard")


def test_a_model_that_is_not_enclave_backed_resumes_as_before(tmp_path, monkeypatch):
    """There is no confidential lane to default to, so nothing changes."""
    resume, seen = _resume_with_no_index(monkeypatch, model="claude-sonnet-5")
    rc = resume.handle(["--resume", "sess-9"])
    assert rc == 0 and "confidential" not in seen and seen.get("standard")


def test_claude_codes_own_error_lines_are_not_a_model(tmp_path, monkeypatch):
    """Dec 2026: 81 of 431 sealed transcripts on one machine read back as `<synthetic>`, the name Claude Code gives
    its own error lines. With the index row gone, those went to the lane InferRoute can read."""
    from inferroute_cli import resume
    cwd, proj = _setup(tmp_path, monkeypatch)
    _write_transcript(proj, "s", model="Kimi-K3")
    with (proj / "s.jsonl").open("a") as f:
        f.write("\n" * 300)  # past the menu's 200-line prefix: the lane is decided on the whole file
        f.write(json.dumps({"type": "assistant", "message": {"model": "minimax-m3"}}) + "\n")
        f.write(json.dumps({"type": "assistant", "message": {"model": "<synthetic>"}}) + "\n")
    assert resume._transcript_models("s", cwd) == ["Kimi-K3", "minimax-m3"]
    _write_transcript(proj, "t", model="<synthetic>")
    assert resume._transcript_models("t", cwd) == [] and resume._read_meta(proj / "t.jsonl")["model"] is None


def test_an_unrecorded_lane_fails_closed(tmp_path, monkeypatch, capsys):
    from inferroute_cli import confidential, launch
    monkeypatch.setattr(launch, "last_model", lambda: "claude-sonnet-5")  # another session's: must not decide
    for named, expect in (([], confidential.DEFAULT_MODEL),                 # nothing readable
                          (["kimi-k3", "claude-sonnet-5"], "kimi-k3"),      # one sealed turn is enough
                          (["glm-5.1 [confidential]"], "glm-5.1")):         # the name the sealed lane shows
        resume, seen = _resume_with_no_index(monkeypatch, model=named)
        assert resume.handle(["--resume", "sess-9"]) == 0
        assert "standard" not in seen and seen["confidential"][:2] == ["--model", expect], named
        assert "lane was not recorded" in capsys.readouterr().err
    # switching such a session to a readable model is refused by the sealed lane, not done quietly
    resume, seen = _resume_with_no_index(monkeypatch, model=["kimi-k3"])
    resume.handle(["--resume", "sess-9"], model_override="minimax-m3")
    assert "standard" not in seen and seen["confidential"][:2] == ["--model", "minimax-m3"]


def test_an_error_while_asking_about_the_model_means_sealed(monkeypatch):
    from inferroute_cli import main, resume
    def boom(_m):
        raise RuntimeError("catalog unreadable")
    monkeypatch.setattr(main, "_is_confidential_model", boom)
    assert resume._enclave_backed("anything") is True


def test_the_fallback_path_does_not_take_the_plaintext_lane_in_silence(tmp_path, monkeypatch, capsys):
    """`_fallback` sits UPSTREAM of handle's lane reasoning and consulted no model at all, so `ir -c`
    with nothing to resume — or any resume with no terminal (piped, CI, or run from inside another
    agent) — silently took the lane InferRoute can read. An audit reproduced all four cases, 23 Sep."""
    from inferroute_cli import resume, launch, confidential
    monkeypatch.setattr(launch, "last_model", lambda: "Kimi-K2.6")
    seen = {}
    monkeypatch.setattr(confidential, "launch", lambda args: (seen.__setitem__("confidential", args), 0)[1])
    monkeypatch.setattr(resume, "_launch", lambda *a, **k: (seen.__setitem__("standard", True), 0)[1])
    assert resume._fallback(["--resume"]) == 0
    assert "standard" not in seen and [a.lower() for a in seen["confidential"][:2]] == ["--model", "kimi-k2.6"]
    assert "confidential session" in capsys.readouterr().err


def test_the_fallback_still_honours_plain(tmp_path, monkeypatch):
    from inferroute_cli import resume, launch, confidential
    monkeypatch.setattr(confidential, "launch", lambda args: 0)
    for model in ("Kimi-K2.6", "claude-sonnet-5"):
        monkeypatch.setattr(launch, "last_model", lambda m=model: m)
        seen = {}
        monkeypatch.setattr(resume, "_launch", lambda *a, **k: (seen.__setitem__("standard", True), 0)[1])
        assert resume._fallback(["--resume"], True) == 0
        assert seen.get("standard"), model


def test_a_resume_we_cannot_identify_never_takes_the_readable_lane(tmp_path, monkeypatch, capsys):
    """15 Dec 2026, privacy review: `ir -c` found no transcript folder, took the last-used model, and handed `-c` to
    Claude Code on the standard lane, which then continued whatever session it found, sealed or not."""
    from inferroute_cli import choose, confidential, launch
    monkeypatch.setattr(choose, "run", lambda *a, **k: pytest.fail("the picker was opened with a resume flag"))
    for last, override, expect in (("minimax-m3", None, confidential.DEFAULT_MODEL), (None, None, confidential.DEFAULT_MODEL),
                                   ("Kimi-K3", None, "kimi-k3"), ("kimi-k3", "minimax-m3", "minimax-m3")):
        resume, seen = _resume_with_no_index(monkeypatch)
        monkeypatch.setattr(resume, "newest", lambda *a: None)
        monkeypatch.setattr(launch, "last_model", lambda m=last: m)
        assert resume.handle(["-c"], model_override=override) == 1 and not seen, (last, override)
        assert "--plain" in capsys.readouterr().err
        assert resume.handle(["--resume"], model_override=override) == 0   # no terminal here, so no menu
        assert "standard" not in seen and seen["confidential"][:2] == ["--model", expect], (last, override)
        assert "--plain" in capsys.readouterr().err


def test_the_transcript_folder_is_named_as_claude_code_names_it(tmp_path, monkeypatch):
    from inferroute_cli import resume
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    for cwd in ("/home/u/my.case", "/home/u/my_case", "/home/u/my case"):
        assert resume._project_dir(cwd) == tmp_path / ".claude" / "projects" / "-home-u-my-case", cwd
