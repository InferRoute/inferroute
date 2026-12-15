"""The one check before any agent starts where InferRoute or Anthropic can read the conversation.

These use real transcript and index files, and look at the command that would have run. LIMIT: Claude Code itself is
not started, so nothing here shows that it refuses a --session-id already in use, or --session-id with --continue;
OpenCode was not installed on the machine these were written on, so its options are from its documentation."""
import ast
import inspect
import io
import json
import pathlib
import re

import pytest

import inferroute_cli
from inferroute_cli import choose, confidential, config, cowork, lane, launch, main as M, readable_gate as G, resume
from inferroute_cli.config import Credentials

A, B, C, NEW = (f"{n * 8}-1111-4111-8111-111111111111" for n in "abcd")
CREDS = Credentials(api_url="https://api.inferroute.ai", api_key="k")
READABLE = "minimax-m3"


class World:
    def __init__(self, home, monkeypatch):
        self.home, self.mp, self.started, self.sealed = home, monkeypatch, [], []
        self.cwd = home / "my.case"
        self.cwd.mkdir()
        self.config = home / ".claude"

    def transcript(self, sid, *models, folder=None, extra=(), usage=None):
        d = self.config / "projects" / (folder or re.sub(r"[^a-zA-Z0-9]", "-", str(self.cwd)))
        d.mkdir(parents=True, exist_ok=True)
        lines = [{"type": "user", "message": {"role": "user", "content": "hi"}}]
        lines += [{"type": "assistant", "message": {"model": m}} for m in models]
        lines += [{"type": "cost-state", "sessionId": sid, "modelUsage": {usage: {}}}] if usage else []
        (d / f"{sid}.jsonl").write_text("".join(json.dumps(x) + "\n" for x in [*lines, *extra]))
        return d / f"{sid}.jsonl"

    def row(self, sid, lane_, model=READABLE, agent="claude"):
        f = launch._launch_index_file()
        f.parent.mkdir(parents=True, exist_ok=True)
        with f.open("a") as h:
            h.write(json.dumps({"id": sid, "model": model, "lane": lane_, "agent": agent}) + "\n")

    def run(self, *args, answer=None):
        """`ir ARGS`. answer None: no terminal. Returns "refused", "sealed", the started argv, or the exit code."""
        self.started.clear(), self.sealed.clear()
        tty = answer is not None
        stdin = io.StringIO(answer or "")
        stdin.isatty = lambda: tty
        self.mp.setattr("sys.stdin", stdin)
        self.mp.setattr("sys.stderr.isatty", lambda: tty, raising=False)
        try:
            rc = M.main(list(args))
        except SystemExit as e:
            assert not self.started and not self.sealed
            return "refused" if e.code == 2 else e.code
        return "sealed" if self.sealed else self.started[0] if self.started else rc


@pytest.fixture
def w(tmp_path, monkeypatch):
    monkeypatch.setattr("pathlib.Path.home", lambda: tmp_path)
    for k in ("CLAUDE_CONFIG_DIR", "CLAUDECODE", "IR_LANE", "IR_GRANT", "XDG_DATA_HOME", "GOOSE_PATH_ROOT", "APPDATA"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / ".inferroute"))
    world = World(tmp_path, monkeypatch)
    monkeypatch.chdir(world.cwd)
    monkeypatch.setattr(config, "load", lambda: CREDS)
    monkeypatch.setattr(launch, "_require_claude_binary", lambda: "claude")
    monkeypatch.setattr(launch, "_recording_daemon_url", lambda: None)
    monkeypatch.setattr(launch.shutil, "which", lambda b: b)
    monkeypatch.setattr("inferroute_cli.agents.binary_for", lambda a, **k: a)
    monkeypatch.setattr("inferroute_cli.agents.served_context_window", lambda *a: 0)
    monkeypatch.setattr("inferroute_cli.catalog.refresh", lambda *a, **k: None)
    monkeypatch.setattr("inferroute_cli.gate.grab_grant", lambda *a, **k: None)
    monkeypatch.setattr("os.execvpe", lambda b, argv, env: world.started.append(argv))
    monkeypatch.setattr(confidential, "launch", lambda args, agent="claude": world.sealed.append([agent, *args]) or 0)
    return world


# ── what opens where ─────────────────────────────────────────────────────────

ROUTES = [(), ("--resume", A), (f"--resume={A}",), (f"-r{A}",), ("-c",), ("--continue",), ("-cp", "go on"), ("-pc", "go on")]


@pytest.mark.parametrize("flags", ROUTES[1:])
@pytest.mark.parametrize("model", [(), ("--model", READABLE), ("--model", "kimi-k3")])
def test_a_sealed_conversation_never_opens_where_it_can_be_read(w, flags, model):
    w.transcript(A, "Kimi-K3")
    w.row(A, "confidential", "Kimi-K3")
    assert w.run(*model, *flags) == "sealed"
    assert A in w.sealed[0]
    for answer in (None, "y\n"):                                       # --plain does not open it, and nothing is asked
        assert w.run(*model, "--plain", *flags, answer=answer) == "refused"
        assert w.run("anthropic", *flags, answer=answer) == "refused"
        assert w.run("anthropic", "--plain", *flags, answer=answer) == "refused"
        assert w.run("--model", "opus", *flags, answer=answer) == "refused"


@pytest.mark.parametrize("flags", ROUTES[1:])
def test_an_ordinary_conversation_opens_as_before_under_its_own_id(w, flags):
    w.transcript(A, "claude-opus-5-5", "<synthetic>")                  # a plain Claude session: no row, no doubt
    argv = w.run("--model", READABLE, *flags)
    assert argv[argv.index("--resume") + 1] == A and not {"-c", "-cp", "-pc", "--continue", "--session-id"} & set(argv)
    argv = w.run("anthropic", *flags)
    assert argv[argv.index("--resume") + 1] == A and "--session-id" not in argv
    assert ("go on" in argv) == ("go on" in flags)


@pytest.mark.parametrize("make", [
    lambda w: w.transcript(A),                                         # names no model
    lambda w: w.transcript(A, "<synthetic>"),
    lambda w: w.transcript(A, "Kimi-K3"),                              # can be sealed, and no record says it was
    lambda w: (w.transcript(A, READABLE), w.row(A, "standard", "kimi-k3")),
    lambda w: w.transcript(A, "some-model-nobody-knows"),
    lambda w: (w.transcript(A, READABLE), w.transcript(A, READABLE, folder="-another")),
    lambda w: w.transcript(A, READABLE, extra=[{"type": "derived-from", "sessions": [{"id": B}]}]),
    lambda w: w.transcript(A, READABLE).open("a").write('{"type": "assistant", "message": {"mod\n'),
], ids=["no model", "only errors", "sealed model", "row names a sealed model", "unknown model", "two folders",
        "copied from a missing one", "damaged"])
def test_one_we_cannot_judge_opens_readable_only_after_plain_and_a_typed_yes(w, make, capsys):
    make(w)
    assert w.run("--resume", A) == "sealed" and w.run("-c") == "sealed"
    assert w.run("anthropic", "--resume", A) == "refused"
    capsys.readouterr()
    for args, reader in ((("--plain", "--model", READABLE), "InferRoute"), (("anthropic", "--plain"), "Anthropic")):
        for no in (None, "\n", "", "n\n", "yep\n"):
            assert w.run(*args, "--resume", A, answer=no) == "refused", no
        said = capsys.readouterr().err
        assert ("We can't tell whether this conversation was sealed. Continuing here sends all of it to "
                f"{reader}, which can read it. Continue? [y/N]") in said
        assert f"ir --confidential --resume {A}" in said
        for yes in ("y\n", "YES\n"):
            argv = w.run(*args, "--resume", A, answer=yes)
            assert argv[argv.index("--resume") + 1] == A


def test_a_yes_on_a_pipe_is_not_an_answer(w):
    w.transcript(A)
    stdin = io.StringIO("y\n")
    w.mp.setattr("sys.stdin", stdin)
    with pytest.raises(SystemExit):
        M.main(["--plain", "--model", READABLE, "--resume", A])
    assert not w.started


def test_ctrl_c_is_a_no(w):
    w.transcript(A)
    w.mp.setattr(G.sys, "stdin", type("T", (), {"isatty": lambda s: True, "readline": lambda s: (_ for _ in ()).throw(KeyboardInterrupt)})())
    w.mp.setattr("sys.stderr.isatty", lambda: True, raising=False)
    with pytest.raises(SystemExit):
        G._uncertain("x", "InferRoute", True)


# ── what counts as proof ─────────────────────────────────────────────────────

def _forked(sid):
    return [{"type": "user", "forkedFrom": {"sessionId": sid, "messageUuid": "x"}}]


@pytest.mark.parametrize("make", [
    lambda w: (w.transcript(A, READABLE), w.row(A, "confidential"), w.row(A, "standard")),
    lambda w: (w.transcript(A, READABLE), w.row(A, "standard"), w.row(A, "confidential")),
    lambda w: w.transcript(A, "glm-5.1 [confidential]", READABLE),
    lambda w: w.transcript(A, "kimi-k2.6", usage="kimi-k2.6 [confidential]"),
    lambda w: (w.transcript(A, READABLE, extra=_forked(B)), w.transcript(B, "x [confidential]")),
    lambda w: (w.transcript(A, READABLE, extra=_forked(B)), w.transcript(B, READABLE, extra=_forked(C)),
               w.transcript(C, READABLE), w.row(C, "confidential")),
    lambda w: (w.transcript(A, READABLE, extra=_forked(B)), w.row(B, "confidential")),
    lambda w: (w.transcript(A, READABLE), w.transcript(A, "x [confidential]", folder="-another")),
    lambda w: w.row(A, "confidential"),
], ids=["sealed, then standard", "standard, then resumed sealed", "label on a message", "label in the cost line only",
        "fork", "fork of a fork", "fork of a deleted one", "label in another folder", "row, no file"])
def test_sealed_once_is_sealed_always(w, make):
    make(w)
    assert G.judge(A).kind == G.PROVEN
    assert w.run("--plain", "--model", READABLE, "--resume", A, answer="y\n") == "refused"
    assert w.run("--resume", A) == "sealed"


def test_a_fork_that_names_itself_or_a_loop_ends(w):
    w.transcript(A, READABLE, extra=_forked(B) + [{"type": "derived-from", "sessions": [{"id": A}]}])
    w.transcript(B, READABLE, extra=_forked(A))
    assert G.judge(A).kind == G.CLEAR


def test_a_last_line_cut_short_is_not_damage(w):
    w.transcript(A, READABLE).open("a").write('{"type": "user", "mess')
    assert G.judge(A).kind == G.CLEAR


def test_the_index_is_read_with_care(w):
    w.transcript(A, READABLE)
    w.row(B, "standard")
    with launch._launch_index_file().open("a") as f:
        f.write('{"id": "zzz", "lane": "conf\n')
    assert G.judge(A).kind == G.CLEAR                                  # damage elsewhere says nothing about this one
    with launch._launch_index_file().open("a") as f:
        f.write(f'{{"id": "{A}", "lane": "conf\n')
    assert G.judge(A).kind == G.UNCERTAIN
    w.mp.setattr(launch, "_launch_index_file", lambda: w.home)         # a folder: there, and cannot be read
    assert G.judge(A).kind == G.UNCERTAIN


def test_the_files_claude_code_will_open_are_the_ones_judged(w):
    w.transcript(A, READABLE)
    w.config = w.home / "other"
    w.mp.setenv("CLAUDE_CONFIG_DIR", str(w.config))
    assert G.judge(A).kind == G.UNCERTAIN
    w.transcript(A, "x [confidential]")
    assert G.judge(A).kind == G.PROVEN and resume.newest(str(w.cwd)) == A


def test_a_check_that_fails_has_not_passed(w):
    w.transcript(A, READABLE)
    w.mp.setattr(G, "_recognised", lambda m: 1 / 0)
    with pytest.raises(SystemExit):
        G.start("claude", ["claude", "--resume", A], {}, reader="InferRoute", plain=True)
    assert not w.started


# ── new conversations ────────────────────────────────────────────────────────

@pytest.mark.parametrize("args", [
    ("-p", "fix the bug"), ("--allowedTools", "Read", "Grep", "--", "fix -c"), ("--append-system-prompt", "- be brief", "hi"),
    ("--permission-mode", "plan", "--effort=high", "hi"), ("--worktree", "x"), ("-n", "my work"), ()])
def test_a_new_conversation_starts_under_an_id_of_ours(w, args):
    for prefix in (("--model", READABLE), ("anthropic",)):
        argv = w.run(*prefix, *args)
        assert argv.count("--session-id") == 1 and G._is_uuid(argv[argv.index("--session-id") + 1])
        assert argv[len(argv) - len(args):] == list(args)


def test_commands_that_open_no_conversation_are_left_alone(w):
    assert "--session-id" not in w.run("anthropic", "mcp", "list")


@pytest.mark.parametrize("args", [
    ("--from-pr", "12"), ("--teleport",), ("--fork-session",), ("--cloud", "x"), ("--desktop",), ("attach", "abc"),
    ("respawn",), ("agents",), (f"/resume {A}",), ("/continue",), ("-p", f" /resume {A}"), ("--", "/resume")])
def test_what_may_reopen_one_needs_plain_and_a_typed_yes(w, args):
    for prefix in (("--model", READABLE), ("anthropic",)):
        assert w.run(*prefix, *args, answer="y\n") == "refused"
        assert w.run(*prefix, "--plain", *args) == "refused"
        assert w.run(*prefix, "--plain", *args, answer="\n") == "refused"
        assert isinstance(w.run(*prefix, "--plain", *args, answer="y\n"), list)


@pytest.mark.parametrize("args", [("--brand-new-flag", "hi"), ("-x",), ("--name", "-p"), ("--print=yes",), ("--model",)])
def test_an_unknown_option_needs_plain_and_a_typed_yes(w, args, capsys):
    w.transcript(A, READABLE)
    for resume_ in ((), ("--resume", A)):
        assert w.run("anthropic", *resume_, *args, answer="y\n") == "refused"
        capsys.readouterr()
        for no in (None, "\n"):
            assert w.run("anthropic", "--plain", *resume_, *args, answer=no) == "refused"
        said = capsys.readouterr().err
        assert "so it can't rule out that it reopens a sealed conversation. If it does, all of it goes to Anthropic" in said
        assert isinstance(w.run("anthropic", "--plain", *resume_, *args, answer="y\n"), list)


def test_an_unknown_option_does_not_hide_a_resume_behind_it(w):
    w.transcript(A, "x [confidential]")
    assert w.run("--model", READABLE, "--brand-new-flag", "-c") == "sealed"
    assert w.run("--model", READABLE, "--plain", "--brand-new-flag", "-c", answer="y\n") == "refused"


def test_a_session_id_of_the_users_must_be_new(w):
    w.transcript(A, READABLE)
    w.row(B, "standard")
    for sid, ok in ((A, False), (B, False), ("not-an-id", False), (NEW, True)):
        for plain in ((), ("--plain",)):
            assert isinstance(w.run("--model", READABLE, *plain, "--session-id", sid, answer="y\n"), list) is ok, sid


def test_only_one_full_id_ever_reaches_claude_code(w):
    w.transcript(A, READABLE)
    for argv in (["--continue"], ["-c"], ["-cp", "x"], ["--resume"], ["--resume", "my title"], ["--resume", A, "--resume", A],
                 ["--resume", A, "-c"], ["--resume", A, "--session-id", NEW]):
        with pytest.raises(SystemExit):
            G.start("claude", ["claude", *argv], {}, reader="InferRoute", plain=True)
    assert not w.started


def test_nothing_is_started_or_recorded_when_there_is_nothing_to_continue(w, capsys):
    w.mp.setattr(choose, "run", lambda *a, **k: pytest.fail("the picker was opened with a resume flag"))
    for args in (("-c",), ("--plain", "-c"), ("anthropic", "-c"), ("--plain", "--resume"), ("anthropic", "--resume")):
        assert w.run(*args) == 1
        assert "--resume <id>" in capsys.readouterr().err
    w.mp.setattr(launch, "last_model", lambda: READABLE)
    assert w.run("--resume") == "sealed" and READABLE not in w.sealed[0]


def test_the_picker_does_not_carry_a_resume(w):
    w.transcript(A, "x [confidential]")
    w.mp.setattr(choose, "ChooseApp", lambda *a, **k: pytest.fail("picker opened"))
    assert w.run("choose", "-c") == "sealed" and w.run("choose", "--resume", A) == "sealed"


def test_a_sealed_pick_from_the_list_starts_sealed_also_after_plain(w):
    w.mp.setattr("sys.stdout.isatty", lambda: True, raising=False)
    w.mp.setattr(choose, "_pick_agent", lambda default: "claude")
    for pick, sealed in (("kimi-k3", True), (READABLE, False)):
        w.mp.setattr(choose, "ChooseApp", lambda p=pick: type("App", (), {"run": lambda s: None, "selected_short": p})())
        for args in (("--plain",), ("choose", "--plain")):
            assert (w.run(*args) == "sealed") is sealed, (pick, args)


def test_the_box_says_plain_only_when_it_was_typed(w, capsys):
    w.run("--model", READABLE, "hi")
    assert "--plain" not in capsys.readouterr().err
    w.run("--model", "kimi-k3", "--plain", "hi")
    assert "you asked for the standard lane" in capsys.readouterr().err


# ── the other agents ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("agent,args", [
    ("goose", ("-r",)), ("goose", ("--resume", "--name", "x")), ("goose", ("--session-id", "1")), ("goose", ("--fork",)),
    ("goose", ("--path", "x")), ("goose", ("export",)), ("goose", ("--new-flag",)), ("goose", ("-rn", "x")),
    ("opencode", ("-c",)), ("opencode", ("run", "-c", "hi")), ("opencode", ("-s", "ses_1")), ("opencode", ("--fork",)),
    ("opencode", ("session", "list")), ("opencode", ("attach", "http://x")), ("opencode", ("--new-flag",)),
    ("pi", ("-c",)), ("pi", ("-r",)), ("pi", ("--session", "/x/y.jsonl")), ("pi", ("--fork", "x")), ("pi", ("--session-dir", "/x")),
    ("pi", ("--new-flag",)), ("pi", ("/resume",))])
def test_the_other_agents_reopen_nothing_readable_unasked(w, agent, args):
    for prefix in ((agent,), ("--agent", agent)):
        if prefix[0] == "--agent" and agent != "goose":
            continue
        assert w.run(*prefix, "--model", READABLE, *args, answer="y\n") == "refused"
        assert w.run(*prefix, "--model", READABLE, "--plain", *args) == "refused"
        assert isinstance(w.run(*prefix, "--model", READABLE, "--plain", *args, answer="y\n"), list)


@pytest.mark.parametrize("agent,args", [("goose", ()), ("goose", ("-n", "x", "--debug")), ("opencode", ()), ("opencode", (".",)),
                                        ("opencode", ("run", "fix it")), ("pi", ("-p", "fix it"))])
def test_the_other_agents_start_new_conversations_as_before(w, agent, args):
    argv = w.run(agent, "--model", READABLE, *args)
    assert argv[0] == agent and argv[len(argv) - len(args):] == list(args)


@pytest.fixture
def desktop(w):
    opened = []
    w.mp.setattr(G.subprocess, "Popen", lambda argv, **k: opened.append(argv))
    stdin = io.StringIO("y\n")
    stdin.isatty = lambda: True
    w.mp.setattr("sys.stdin", stdin)
    w.mp.setattr("sys.stderr.isatty", lambda: True, raising=False)

    def go(**k):
        opened.clear()
        stdin.seek(0)
        try:
            cowork._launch_desktop("Goose", {}, **{"sealed": False, "model": "m", "plain": False, **k})
        except SystemExit:
            pass
        return bool(opened)
    return go


def test_the_goose_app_does_not_open_readable_on_sealed_history(w, desktop, capsys):
    assert desktop()                                                   # nothing in its history at all
    (w.home / ".local/share/goose/sessions").mkdir(parents=True)
    (w.home / ".local/share/goose/sessions/sessions.db").write_text("x")
    assert not desktop() and "may have sealed conversations" in capsys.readouterr().err     # no record to judge by
    assert desktop(plain=True)
    w.row(A, "standard", agent="goose")
    assert desktop()
    assert desktop(sealed=True)                                        # which leaves a record of its own
    capsys.readouterr()
    assert not desktop() and "Goose on this computer has sealed conversations." in capsys.readouterr().err
    assert desktop(plain=True)
    assert ("Goose on this computer has sealed conversations. If you continue one here, all of it goes to InferRoute, "
            "which can read it. Continue? [y/N]") in capsys.readouterr().err


def test_the_goose_app_is_sealed_only_if_it_was_pointed_at_the_sealed_daemon(w):
    seen = []
    w.mp.setattr(cowork, "_ensure_desktop", lambda **k: "Goose")
    w.mp.setattr(cowork, "_launch_desktop", lambda app, env, **k: seen.append(k["sealed"]) or True)
    w.mp.setattr(cowork, "_sealed_endpoint", lambda: ("http://127.0.0.1:9", "t"))
    for host in ("http://127.0.0.1:9", "https://api.inferroute.ai"):   # the second: the daemon came up just after
        w.mp.setattr(cowork, "configure", lambda creds, model=None, h=host: h)
        cowork.cmd_cowork([])
    assert seen == [True, False]


# ── nothing else starts an agent ─────────────────────────────────────────────

# Every function that starts a program, and what it starts. The only agents are in readable_gate and in the sealed
# launchers (confidential, the Mac VM and the namespace sandbox). A new entry needs that same question answered.
STARTS = {
    "inferroute_cli/readable_gate.py": {"start", "start_goose_desktop"},
    "inferroute_cli/confidential.py": {"_run_session"},                                  # sealed agents
    "inferroute_local/macos_vm/guard.py": {"main"}, "inferroute_local/macos_vm/guest.py": {"main", "preflight"},   # sealed Pi
    "inferroute_local/macos_vm/backend.py": {"prepare"}, "inferroute_local/macos_vm/runtime.py": {"check_codesign"},
    "inferroute_local/netns.py": {"run_in_netns_bind"}, "inferroute_local/confinement.py": {"netns_available"},     # sealed Pi
    "inferroute_cli/probant_home.py": {"start"}, "inferroute_cli/probant_web.py": {"audit_launch"},    # `ir` itself
    "inferroute_cli/probant.py": {"_cluster_workers"},                                                 # `ir` itself
    "inferroute_cli/confidential_daemon.py": {"start"},                                                # our daemon
    "inferroute_cli/pi_attested.py": {"pi_version", "start_search_proxy", "verify_search_once"},
    "inferroute_cli/pi_runtime.py": {"install"},
    "inferroute_cli/agents.py": {"_codewhale_set_key", "fix_clipboard"},
    "inferroute_cli/cowork.py": {"_ensure_desktop"},                                                   # brew, a web page
    "inferroute_cli/add.py": {"_add_agent", "_install_launchd_plist", "_install_systemd_unit", "_pip_install_local_extra"},
    "inferroute_cli/remove.py": {"_remove_recording", "_stop_launchd", "_stop_systemd"},
    "inferroute_local/cli.py": {"_check_systemd_unit", "install_service"},
    "inferroute_cli/closed_box_setup.py": {"main"},
    "inferroute_cli/probant_check.py": {"check"},
    "inferroute_cli/probant_export.py": {"_anchor", "anchor_block", "verify_bundle"},
    "inferroute_cli/probant_repo.py": {"_git", "fetch", "snapshot"},
    "inferroute_cli/pi_attested/check_key_attestation.py": {"_run"},                                   # signature tools
    "inferroute_cli/pi_attested/tdx_image.py": {"__init__", "bind", "check_esp", "extract_erofs", "list_dir", "read",
                                                "readlink", "zstd_frames"},
}


def _starts(tree):
    """Functions that start a program: os.exec*/spawn*/posix_spawn/system/popen/fork, subprocess, pty, asyncio."""
    out = set()

    def walk(node, where):
        for c in ast.iter_child_nodes(node):
            here = c.name if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef)) else where
            if isinstance(c, ast.Attribute):
                mod, name = getattr(c.value, "id", ""), c.attr
                if ((mod == "os" and re.match(r"exec|spawn|posix_spawn|popen|system$|fork|startfile", name))
                        or (mod == "subprocess" and name in ("run", "Popen", "call", "check_call", "check_output",
                                                             "getoutput", "getstatusoutput"))
                        or (mod == "pty" and name in ("spawn", "fork")) or name.startswith("create_subprocess")):
                    out.add(here)
            if isinstance(c, ast.ImportFrom) and c.module in ("os", "subprocess", "pty"):
                out |= {f"import {c.module}.{n.name}" for n in c.names if n.name not in ("PathLike", "environ", "DEVNULL", "PIPE")}
            if isinstance(c, ast.Import):
                out |= {f"import {n.name} as" for n in c.names if n.name in ("os", "subprocess", "pty") and n.asname}
            walk(c, here)
    walk(tree, "<module>")
    return out


def test_no_agent_is_started_outside_the_check():
    root = pathlib.Path(inferroute_cli.__file__).parent.parent
    found = {}
    for package in ("inferroute_cli", "inferroute_local"):
        for f in sorted((root / package).rglob("*.py")):
            if "_vendor" in f.parts:
                continue
            if s := _starts(ast.parse(f.read_text(encoding="utf-8"))):
                found[f.relative_to(root).as_posix()] = s
    assert found == STARTS


def test_the_census_sees_every_way_to_start_one():
    for line in ("os.execv(a, b)", "os.spawnvp(a)", "os.posix_spawn(a)", "os.system(a)", "subprocess.Popen(a)", "pty.spawn(a)",
                 "asyncio.create_subprocess_exec(a)", "from subprocess import Popen", "from os import execvp",
                 "import subprocess as sp"):
        assert _starts(ast.parse(f"def f():\n    {line}")), line


def test_no_launcher_can_be_called_without_saying_whether_plain_was_typed():
    for fn in (launch.launch_through_inferroute, launch.launch_native_anthropic, launch.launch_goose,
               launch.launch_agent_plain, lane.why_standard, G.start, G.start_goose_desktop):
        assert inspect.signature(fn).parameters["plain"].default is inspect.Parameter.empty, fn.__name__


def test_every_route_to_a_readable_start_says_so_and_works(w, capsys):
    """Each command, with and without --plain: `ir goose --plain` once stopped on an error instead of starting."""
    for prefix in ((), ("pi",), ("opencode",), ("goose",), ("--agent", "goose")):
        for plain, model in (((), READABLE), (("--plain",), READABLE), (("--plain",), "kimi-k3")):
            capsys.readouterr()
            assert isinstance(w.run(*prefix, *plain, "--model", model), list), (prefix, plain, model)
            assert ("you asked for the standard lane" in capsys.readouterr().err) is bool(plain)


def test_plain_is_never_written_into_the_code():
    """`plain=True` written into the code would be a yes the user never typed."""
    root = pathlib.Path(inferroute_cli.__file__).parent
    for f in root.glob("*.py"):
        assert not re.search(r"\bplain\s*=\s*True\b", f.read_text(encoding="utf-8")), f.name


def test_a_sealed_launch_writes_its_row_for_a_resume_too():
    """Read from the source: the real launcher needs a verified enclave to get this far."""
    src = pathlib.Path(confidential.__file__).read_text(encoding="utf-8").splitlines()
    at = [i for i, line in enumerate(src) if "_record_launch(" in line and '"confidential"' in line]
    assert len(at) == 1 and not any("if not resuming" in line for line in src[at[0] - 3:at[0]])
