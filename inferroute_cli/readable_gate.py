"""The one door to every agent start InferRoute, or Anthropic, can read.

RULE: `ir` never opens a conversation with sealed turns on a lane that is not sealed. One it cannot judge opens there
only if the user typed `--plain` for this launch and then answered yes at a real terminal.

Until 15 Dec 2026 each launcher and each resume route made that decision for itself, and privacy's audit found six
ways round it. So the launchers no longer start anything: `start` checks the FINAL command and then runs it, and
tests/test_readable_gate.py fails if an agent is started anywhere else. Anything not understood counts as "may reopen
an earlier conversation": the options below are the ones known to be harmless, not the ones known to be risky.

LIMIT: this covers what `ir` starts. Claude Code's own /resume, the session lists inside OpenCode and Goose, a prompt
piped in on stdin, and plain `claude` do not pass through it. Nothing shown to a user may claim more.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import lane

SEALED_LABEL = " [confidential]"  # what the sealed launcher shows Claude Code as the model name

# ── reading a command line ────────────────────────────────────────────────────
# Harmless options and what follows them: 0 nothing, 1 one value, "?" maybe one, "*" any number.

_CLAUDE = {
    **dict.fromkeys("""--print --help --version --verbose --dangerously-skip-permissions --background --bg
        --allow-dangerously-skip-permissions --ax-screen-reader --bare --brief --chrome --no-chrome --ide
        --disable-slash-commands --exclude-dynamic-system-prompt-sections --forward-subagent-text
        --include-hook-events --include-partial-messages --no-session-persistence --replay-user-messages
        --restricted --safe-mode --strict-mcp-config --tmux""".split(), 0),
    **dict.fromkeys("""--agent --agents --append-system-prompt --append-system-prompt-file --autocompact --debug-file
        --effort --fallback-model --input-format --json-schema --max-budget-usd --max-turns --model --name
        --output-format --permission-mode --permission-prompt-tool --permission-prompts --plugin-dir --plugin-url
        --remote-control-session-name-prefix --session-id --setting-sources --settings --system-prompt
        --system-prompt-file --system-prompt-snapshot""".split(), 1),
    **dict.fromkeys("--debug --prompt-suggestions --remote-control --worktree".split(), "?"),
    **dict.fromkeys("""--add-dir --allowedTools --allowed-tools --betas --disallowedTools --disallowed-tools --file
        --mcp-config --tools""".split(), "*"),
}
_GOOSE = {**dict.fromkeys("--debug --no-profile --help".split(), 0),
          **dict.fromkeys("""--name --max-tool-repetitions --max-turns --container --with-extension
              --with-streamable-http-extension --with-builtin""".split(), 1)}
_OPENCODE = {**dict.fromkeys("--print-logs --help --version --thinking".split(), 0),
             **dict.fromkeys("--model --agent --prompt --port --hostname --log-level --format --file --title --variant".split(), 1)}
_PI = {**dict.fromkeys("""--print --no-session --no-tools --no-extensions --no-skills --no-prompt-templates --no-themes
          --verbose --offline --help --version""".split(), 0),
       **dict.fromkeys("""--provider --model --models --mode --tools --thinking --system-prompt --append-system-prompt
          --extension --skill --prompt-template --theme""".split(), 1)}
_OPTIONS = {"claude": _CLAUDE, "goose": _GOOSE, "opencode": _OPENCODE, "pi": _PI}
# Options that do reopen something, listed only so that their value is read correctly. Never harmless.
_REOPEN = {
    "claude": {"--continue": 0, "--resume": "?", "--fork-session": 0, "--from-pr": "?", "--teleport": "?",
               "--cloud": "?", "--desktop": 0},
    "goose": {"--resume": 0, "--session-id": 1, "--path": 1, "--fork": 0, "--edit": 0, "--history": 0},
    "opencode": {"--continue": 0, "--session": 1, "--fork": 0},
    "pi": {"--continue": 0, "--resume": 0, "--session": 1, "--session-id": 1, "--session-dir": 1, "--fork": 1},
}
_SHORT = {
    "claude": {"c": "--continue", "r": "--resume", "p": "--print", "d": "--debug", "n": "--name", "w": "--worktree",
               "h": "--help", "v": "--version"},
    "goose": {"r": "--resume", "n": "--name", "h": "--help"},
    "opencode": {"c": "--continue", "s": "--session", "m": "--model", "f": "--file", "h": "--help", "v": "--version"},
    "pi": {"c": "--continue", "r": "--resume", "p": "--print", "e": "--extension", "h": "--help", "v": "--version"},
}
# First words that are commands, not prompts. The first set opens no conversation; the second one can.
_CLAUDE_COMMANDS = frozenset("""accept-program auth auto-mode doctor install mcp plugin plugins purge setup-token
    stop kill rm logs update upgrade""".split())
_CLAUDE_REOPENS = frozenset("attach respawn agents import gateway".split())
_SLASH = re.compile(r"\s*/(resume|continue|sessions?|load|import|fork|branch|teleport)\b", re.I)


@dataclass
class Arg:
    name: str            # canonical option name, or "" for a plain word
    value: str | None
    raw: list[str]       # the same thing as separate arguments, joined short options taken apart
    known: bool = True


def read_args(agent: str, args: list[str]) -> list[Arg]:
    """Take a command line apart the way the agent does. An option we do not know is taken to stand alone, so
    whatever follows it is still looked at."""
    options, short = {**_OPTIONS[agent], **_REOPEN[agent]}, _SHORT[agent]
    out: list[Arg] = []
    i = 0

    def option(name: str, raw: list[str], attached: str | None) -> None:
        nonlocal i
        takes = options.get(name)
        if takes is None or (takes == 0 and attached is not None):
            out.append(Arg(name, attached, raw, known=False))
        elif takes == 0 or attached is not None:
            out.append(Arg(name, attached, raw))
        elif takes == 1:
            nxt = args[i] if i < len(args) else None
            # A value that looks like an option: the agent would probably take it, but we do not bet on it.
            if nxt is None or (nxt.startswith("-") and not re.search(r"\s", nxt)):
                out.append(Arg(name, None, raw, known=False))
            else:
                out.append(Arg(name, nxt, [*raw, nxt]))
                i += 1
        else:
            values = []
            while i < len(args) and not args[i].startswith("-") and (takes == "*" or not values):
                values.append(args[i])
                i += 1
            out.append(Arg(name, values[0] if values else None, [*raw, *values]))

    while i < len(args):
        a = args[i]
        i += 1
        if a == "--":
            out += [Arg("", w, ([a] if n == 0 else []) + [w]) for n, w in enumerate(args[i:])]
            break
        if a.startswith("--"):
            name, eq, value = a.partition("=")
            option(name, [a], value if eq else None)
        elif a.startswith("-") and len(a) > 1:
            letters = a[1:]
            while letters:
                name = short.get(letters[0])
                if name is None:
                    # Cannot be read further. If one of ours may hide in it, say so under its own name.
                    out.append(Arg(a, None, ["-" + letters], known=False))
                    break
                rest = letters[1:]
                if options[name] == 0:
                    option(name, ["-" + letters[0]], None)
                    letters = rest
                else:
                    option(name, ["-" + letters] if rest else ["-" + letters[0]], (rest.removeprefix("=") or None) if rest else None)
                    break
        else:
            out.append(Arg("", a, [a]))
    return out


def is_resume(args: list[str]) -> bool:
    """Whether a Claude Code command line asks for an earlier conversation with --resume or --continue, in any form
    (`-c`, `-cp "go on"`, `-r<id>`, `--resume=<id>`). Every route uses this one."""
    return any(a.name in ("--resume", "--continue") for a in read_args("claude", list(args)))


def needs_session_id(args: list[str]) -> bool:
    """Whether a Claude Code launch starts a conversation that we must name, so that it can only be a new one."""
    read = read_args("claude", list(args))
    words = [a.value for a in read if not a.name]
    return not (any(a.name in ("--session-id", "--resume", "--continue") for a in read)
                or (words and words[0] in _CLAUDE_COMMANDS))


# ── judging one conversation ──────────────────────────────────────────────────

CLEAR, UNCERTAIN, PROVEN = "never sealed", "uncertain", "sealed"


@dataclass
class Verdict:
    kind: str
    why: str = ""
    models: list[str] = field(default_factory=list)  # every model its own transcript names, in order


def claude_dir() -> Path:
    """Where Claude Code keeps its files, as Claude Code decides it."""
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or (Path.home() / ".claude"))


def _transcripts(session_id: str) -> list[Path]:
    if not re.fullmatch(r"[A-Za-z0-9_-]+", session_id):
        return []
    return [p for p in (claude_dir() / "projects").glob(f"*/{session_id}.jsonl") if p.is_file()]


def _read_transcript(path: Path) -> tuple[list[str], list[str], bool]:
    """(models, ids of the conversations it was copied from, whether every line could be read)"""
    models: list[str] = []
    sources: list[str] = []
    whole = True
    with path.open("rb") as f:
        for line in f:
            text = line.strip()
            if not text:
                continue
            if not any(k in text for k in (b'"model"', b'"modelUsage"', b'"forkedFrom"', b'"derived-from"')):
                # A last line without its newline is a write that was cut short; anything else is damage.
                whole = whole and (not line.endswith(b"\n") or (text[:1] == b"{" and text[-1:] == b"}"))
                continue
            try:
                o = json.loads(text)
            except ValueError:
                whole = False
                continue
            if not isinstance(o, dict):
                continue
            message = o.get("message")
            found = [message.get("model")] if isinstance(message, dict) else []
            if isinstance(o.get("modelUsage"), dict):
                found += list(o["modelUsage"])
            models += [m for m in found if isinstance(m, str) and m and not m.startswith("<")]  # "<synthetic>"
            if isinstance(o.get("forkedFrom"), dict):
                sources.append(str(o["forkedFrom"].get("sessionId")))
            if o.get("type") == "derived-from":
                sources += [str(s.get("id")) for s in o.get("sessions") or [] if isinstance(s, dict)]
    return models, sources, whole


def sealed_model(model: str) -> bool:
    """Whether this name says the turn was sealed, or could have been."""
    return model.endswith(SEALED_LABEL) or lane.enclave_backed(model)


def _recognised(model: str) -> bool:
    """A model we know, and know has no enclave."""
    from . import models
    m = model.strip().lower()
    return bool(re.match(r"(.*[./])?claude-", m) or re.fullmatch(r"(sonnet|opus|haiku)(\[1m\])?", m)
                or models.get(models.short_for_model_id(model) or model))


def judge(session_id: str) -> Verdict:
    """Was any turn of this conversation sealed, or of one it was copied from? Reads all of them to the end."""
    from . import launch
    rows, damaged = launch.launch_rows()
    doubts: list[str] = []
    own: list[str] = []
    proven = False
    todo, seen = [session_id], set()
    while todo:
        sid = todo.pop()
        if sid in seen:
            continue
        seen.add(sid)
        mine = [r for r in rows if r.get("id") == sid]
        proven = proven or any(r.get("lane") == lane.CONFIDENTIAL for r in mine)
        if damaged is None or any(sid in line for line in damaged):
            doubts.append("ir's own record of it can't be read")
        files = _transcripts(sid)
        if len(files) != 1:
            doubts.append(("it was found in more than one folder" if files else "its file wasn't found") if sid == session_id
                          else "it was copied from a conversation that is no longer here")
        named = [str(r["model"]) for r in mine if r.get("model")]
        for path in files:
            try:
                models, sources, whole = _read_transcript(path)
            except OSError:
                models, sources, whole = [], [], False
            if not whole:
                doubts.append("part of its file can't be read")
            if sid == session_id:
                own += models
            named += models
            todo += sources
        if any(m.endswith(SEALED_LABEL) for m in named):
            proven = True
        elif any(lane.enclave_backed(m) for m in named):
            doubts.append("it ran on a model that can be sealed")
        elif not all(_recognised(m) for m in named):
            doubts.append("it names a model we don't know")
        elif not named:
            doubts.append("its file names no model")
    if proven:
        return Verdict(PROVEN, models=own)
    return Verdict(UNCERTAIN, doubts[0], own) if doubts else Verdict(CLEAR, models=own)


# ── the door ──────────────────────────────────────────────────────────────────

def _refuse(*lines: str) -> None:
    sys.stderr.write("\n  ir: not started. " + "\n  ".join(lines) + "\n\n")
    sys.exit(2)


def _sealed_command(session_id: str | None) -> list[str]:
    return [f"To reopen it sealed:  ir --confidential --resume {session_id}"] if session_id else []


def refuse_proven(session_id: str, reader: str) -> None:
    _refuse(f"This conversation was sealed, so ir doesn't open it where {reader} can read it.", *_sealed_command(session_id))


def _ask(question: str, *otherwise: str) -> None:
    """Returns only on a yes typed at a terminal. A pipe, Enter, end of input and Ctrl-C are all a no."""
    if not (sys.stdin and sys.stdin.isatty() and sys.stderr.isatty()):
        _refuse(question, "That needs an answer typed in a terminal.", *otherwise)
    sys.stderr.write(f"\n  {question} Continue? [y/N] ")
    sys.stderr.flush()
    try:
        answer = sys.stdin.readline()
    except KeyboardInterrupt:
        answer = ""
    if answer.strip().lower() not in ("y", "yes"):
        _refuse("Nothing was opened.", *otherwise)


def _uncertain(why: str, reader: str, plain: bool, session_id: str | None = None) -> None:
    question = (f"We can't tell whether this conversation was sealed. Continuing here sends all of it to {reader}, "
                "which can read it.")
    if not plain:
        _refuse(f"We can't tell whether this conversation was sealed: {why}.", *_sealed_command(session_id),
                f"To open it where {reader} can read it, add --plain.")
    _ask(question, *_sealed_command(session_id))


def _check_claude(argv: list[str], reader: str, plain: bool) -> None:
    args = read_args("claude", argv[1:])
    words = [a.value or "" for a in args if not a.name]
    unknown = [a.name for a in args if a.name and not a.known]
    named = [a for a in args if a.name in _REOPEN["claude"]]
    resumes = [a for a in named if a.name in ("--resume", "--continue")]
    ids = [a.value for a in args if a.name == "--session-id"]
    other = [a.name for a in named if a.name not in ("--resume", "--continue", "--fork-session")]
    other += [w for w in words if _SLASH.match(w)] + [w for w in words[:1] if w in _CLAUDE_REOPENS]

    if resumes:
        target = resumes[0].value or ""
        if len(resumes) > 1 or resumes[0].name != "--resume" or not _is_uuid(target) or ids:
            # Claude Code would choose the conversation, and may choose another one than we judged.
            _refuse("ir could not tell which conversation this would reopen. Use its full id:  ir --resume <id>")
        verdict = judge(target)
        if verdict.kind == PROVEN:
            refuse_proven(target, reader)
        if verdict.kind == UNCERTAIN or other:
            _uncertain(verdict.why or f"`{other[0]}` may open another one", reader, plain, target)
            return
    elif other or any(a.name == "--fork-session" for a in named):
        _uncertain(f"`{(other or ['--fork-session'])[0]}` may open an earlier one", reader, plain)
        return
    elif not (words and words[0] in _CLAUDE_COMMANDS):
        # A new conversation, and Claude Code is held to it: it refuses an id that is already in use.
        if len(ids) != 1 or not _is_uuid(ids[0] or ""):
            _refuse("This launch has no valid new session id.")
        from . import launch
        rows, _ = launch.launch_rows()
        if _transcripts(ids[0]) or any(r.get("id") == ids[0] for r in rows):
            _refuse(f"A conversation with this id already exists. To continue it:  ir --resume {ids[0]}")
    if unknown:
        fact = f"ir doesn't know the option `{unknown[0]}`, so it can't rule out that it reopens a sealed conversation."
        if not plain:
            _refuse(fact, "To start anyway, add --plain.")
        _ask(f"{fact} If it does, all of it goes to {reader}, which can read it.")


def _check_other(agent: str, argv: list[str], reader: str, plain: bool) -> None:
    """Goose, OpenCode and Pi number their conversations themselves, and our record does not hold those numbers.
    So nothing can be judged here: whatever may reopen one is uncertain."""
    args = read_args(agent, argv[1:])
    words = [a.value or "" for a in args if not a.name]
    if agent == "goose":
        words = words[1:] if words[:1] == ["session"] else words  # ours; any further word is a command
        odd = words
    elif agent == "opencode":
        # `run` takes a message; otherwise the only word it takes is a folder.
        odd = [] if words[:1] == ["run"] or (len(words) == 1 and os.path.isdir(words[0])) else words
    else:
        odd = []
    odd = [*(a.name for a in args if a.name and (not a.known or a.name in _REOPEN[agent])), *odd,
           *(a.value for a in args if a.value and _SLASH.match(a.value))]
    if odd:
        _uncertain(f"`{odd[0]}` may open an earlier one", reader, plain)


def _is_uuid(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def start(agent: str, argv: list[str], env: dict, *, reader: str, plain: bool, before=None) -> None:
    """Check the final command, run `before` (the caller's record of the launch), and become the agent.
    Does not return. `plain` is whether the user typed --plain for THIS launch."""
    try:
        _check_claude(argv, reader, plain) if agent == "claude" else _check_other(agent, argv, reader, plain)
    except Exception as e:  # noqa: BLE001 - a check that could not finish has not passed
        _refuse(f"ir could not check whether this reopens a sealed conversation ({type(e).__name__}).")
    if before:
        before()
    os.execvpe(argv[0], argv, env)


def _goose_has_sessions() -> bool:
    root = os.environ.get("GOOSE_PATH_ROOT")
    data = [Path(root) / "data"] if root else [
        Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")) / "goose",
        Path.home() / "Library" / "Application Support" / "Block" / "goose",
        *([Path(os.environ["APPDATA"]) / "Block" / "goose" / "data"] if os.environ.get("APPDATA") else [])]
    try:
        return any(any((d / "sessions").iterdir()) for d in data if (d / "sessions").is_dir())
    except OSError:
        return True


def start_goose_desktop(argv: list[str], *, sealed: bool, model: str, plain: bool, **popen) -> None:
    """Start the Goose app. It opens no conversation by itself, but its history offers all of them."""
    from . import launch
    if sealed:
        launch._record_launch(launch._new_session_id(), model, lane.CONFIDENTIAL, agent="goose")
    else:
        rows, damaged = launch.launch_rows()
        has = any(r.get("agent") == "goose" and r.get("lane") == lane.CONFIDENTIAL for r in rows)
        if has or ((damaged is None or damaged or not rows) and _goose_has_sessions()):
            fact = f"Goose on this computer {'has' if has else 'may have'} sealed conversations."
            how = "To start it sealed:  ir confidential daemon start, then ir goose-cowork"
            if not plain:
                _refuse(fact, how, "To start it where InferRoute can read what you continue, add --plain.")
            _ask(f"{fact} If you continue one here, all of it goes to InferRoute, which can read it.", how)
    subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **popen)
