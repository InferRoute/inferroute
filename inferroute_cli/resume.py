"""`ir --resume` / `ir --continue` — resume a past conversation through inferroute.

`claude --resume` dumps every transcript in this directory into one
undifferentiated picker and, through ir, would tag the resumed turns under a NEW
inferroute session (new dashboard link, cost restarting at $0). ir does better:

  * Fresh ir launches force claude's session id to equal the inferroute id
    (launch.py `--session-id`), so a session has ONE id across the transcript,
    the dashboard link, and the cost file.
  * ir records which sessions it launched, with model/lane (launch.launch_index).

So this module lists the current directory's sessions, marks YOUR inferroute ones
(annotated with model · lane · cost-so-far) apart from plain-`claude` ones, lets
you pick, and resumes the chosen id cumulatively — same link, same climbing cost,
on the session's original model.

Resolution:
  * `ir --resume <id>` / `--resume=<id>` → resume that id.
  * `ir --continue` / `-c`              → resume the most recent session here.
  * `ir --resume` / `-r` (no id)        → open the menu.
Anything we can't resolve (no tty, nothing found to continue) never takes the readable lane
by itself: `--continue` stops with a message, `--resume` starts a fresh confidential session. With `--plain` it goes to `claude --resume` on your last model (non-cumulative) or,
failing that, the model picker.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import launch


# ── transcript discovery ──────────────────────────────────────────────────────

def _project_dir(cwd: str | None = None) -> Path:
    """Claude Code keeps a directory's transcripts under ~/.claude/projects/<path>/, with every character that is
    not a letter or digit turned into "-" (so "my.case", "my_case" and "my case" too). Mirror that for the cwd."""
    p = cwd if cwd is not None else os.getcwd()
    return readable_gate.claude_dir() / "projects" / re.sub(r"[^a-zA-Z0-9]", "-", p)


def _real_model(name) -> bool:
    """Claude Code writes `<synthetic>` as the model of its own error lines: not a model anyone ran on."""
    return isinstance(name, str) and bool(name.strip()) and not name.startswith("<")


def _read_meta(path: Path) -> dict:
    """Pull title / branch / first-user-text / model from a transcript without
    reading the whole (possibly multi-MB) file — scan a bounded prefix."""
    title = branch = first_user = model = None
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as f:
            for i, line in enumerate(f):
                if i > 200:
                    break
                line = line.strip()
                if not line:
                    continue
                try:
                    o = json.loads(line)
                except ValueError:
                    continue
                title = o.get("aiTitle") or title
                branch = branch or o.get("gitBranch")
                m = o.get("message")
                if isinstance(m, dict) and _real_model(m.get("model")):
                    model = m.get("model")
                if first_user is None and o.get("type") == "user":
                    c = (o.get("message") or {}).get("content")
                    if isinstance(c, str):
                        first_user = c
                    elif isinstance(c, list):
                        for b in c:
                            if isinstance(b, dict) and b.get("type") == "text":
                                first_user = b.get("text")
                                break
    except OSError:
        pass
    return {"title": title, "branch": branch, "first_user": first_user, "model": model}


def _cost(session_id: str) -> float | None:
    try:
        v = (Path.home() / ".inferroute" / "sessions" / f"{session_id}.cost").read_text().strip()
        return float(v)
    except (OSError, ValueError):
        return None


@dataclass
class Session:
    id: str
    title: str
    mtime: float
    branch: str | None
    is_ir: bool
    model: str | None
    lane: str | None
    cost_usd: float | None


def list_sessions(cwd: str | None = None, limit: int = 50) -> list[Session]:
    """Sessions for the cwd, inferroute ones first then native, each recency-desc."""
    d = _project_dir(cwd)
    if not d.is_dir():
        return []
    idx = launch.launch_index()
    try:
        files = [p for p in d.glob("*.jsonl") if p.is_file()]
    except OSError:
        return []
    files.sort(key=lambda p: p.stat().st_mtime, reverse=True)

    out: list[Session] = []
    for p in files[:limit]:
        sid = p.stem
        rec = idx.get(sid)
        meta = _read_meta(p)
        title = meta["title"]
        if not title and meta["first_user"]:
            title = meta["first_user"].strip().splitlines()[0] if meta["first_user"].strip() else None
        title = (title or "(untitled)")[:72]
        out.append(Session(
            id=sid,
            title=title,
            mtime=p.stat().st_mtime,
            branch=meta["branch"],
            is_ir=rec is not None,
            model=(rec or {}).get("model") or meta["model"],
            lane=(rec or {}).get("lane"),
            cost_usd=_cost(sid),
        ))
    # inferroute sessions grouped first (Henry: "see both but separate them"),
    # each group most-recent-first.
    out.sort(key=lambda s: (not s.is_ir, -s.mtime))
    return out


def newest(cwd: str | None = None) -> str | None:
    """Most recently active session id for the cwd (for `--continue` / `-c`)."""
    d = _project_dir(cwd)
    if not d.is_dir():
        return None
    try:
        files = [p for p in d.glob("*.jsonl") if p.is_file()]
    except OSError:
        return None
    if not files:
        return None
    return max(files, key=lambda p: p.stat().st_mtime).stem


# ── argv parsing ──────────────────────────────────────────────────────────────

def _parse(args: list[str]) -> tuple[str, str | None, list[str]]:
    """(mode, explicit_id, rest). mode 'continue' for -c/--continue else 'menu';
    explicit_id from `--resume <id>` / `--resume=<id>` / `-r<id>`; rest = args minus the
    resume tokens so other passthrough flags survive."""
    mode, explicit_id, rest = "menu", None, []
    for a in readable_gate.read_args("claude", args):
        if a.name == "--continue":
            mode = "continue"
        elif a.name == "--resume":
            explicit_id = a.value or None
        else:
            rest += a.raw
    return mode, explicit_id, rest


# ── menu ──────────────────────────────────────────────────────────────────────

def _ago(ts: float) -> str:
    d = max(0.0, time.time() - ts)
    if d < 90:
        return "just now"
    if d < 3600:
        return f"{int(d // 60)}m ago"
    if d < 86400:
        return f"{int(d // 3600)}h ago"
    return f"{int(d // 86400)}d ago"


_GREEN, _INK, _MUTE, _DIM = "#37E59B", "#FAFAFA", "#8E8E98", "#5A5A63"


def _row_markup(s: Session) -> str:
    if s.is_ir:
        from . import models
        short = models.short_for_model_id(s.model) if s.model else None
        bits = [short or (s.model or "inferroute")]
        if s.lane:
            bits.append(s.lane)
        if s.cost_usd:
            bits.append(f"${s.cost_usd:.2f}")
        line2 = f"[{_GREEN}]⚡ {'  ·  '.join(bits)}[/]   [{_MUTE}]{_ago(s.mtime)}[/]"
        if s.branch:
            line2 += f"   [{_MUTE}]{s.branch}[/]"
        return f"[b {_INK}]{s.title}[/]\n{line2}"
    line2 = f"[{_DIM}]○ native claude[/]   [{_MUTE}]{_ago(s.mtime)}[/]"
    if s.branch:
        line2 += f"   [{_MUTE}]{s.branch}[/]"
    return f"[{_INK}]{s.title}[/]\n{line2}"


def _build_resume_app(sessions: list[Session]):
    """Construct the resume picker App for `sessions`. Module-level (not nested in
    _pick) so it's exercisable under textual's headless test pilot."""
    from textual.app import App, ComposeResult
    from textual.binding import Binding
    from textual.containers import Vertical
    from textual.widgets import ListItem, ListView, Static

    class ResumeApp(App):
        # The panel is a fixed share of the screen and the ListView takes the
        # remaining space (height: 1fr) — a BOUNDED, scrollable viewport. With
        # `height: auto` the list grew to fit every item, so moving the cursor
        # past the fold never scrolled; 1fr lets ListView auto-scroll the
        # highlighted row into view.
        CSS = f"""
        Screen {{ align: center middle; background: #0A0A0C; }}
        #panel {{ width: 92; height: 85%; padding: 1 2;
                  border: round #2A2A30; background: #101014; }}
        #head {{ width: 100%; height: auto; color: {_INK}; text-style: bold; padding-bottom: 1; }}
        ListView {{ height: 1fr; background: transparent; }}
        ListItem {{ padding: 0 2; margin-bottom: 1; background: #16161B; border: round #16161B; }}
        ListItem:hover {{ border: round #34343C; }}
        ListView > ListItem.-highlight {{ background: {_GREEN} 12%; border: round {_GREEN}; }}
        ListItem > Static {{ width: 100%; }}
        #hint {{ width: 100%; height: auto; color: {_MUTE}; padding-top: 1; }}
        """
        BINDINGS = [
            Binding("q", "quit", "quit"),
            Binding("escape", "quit", "quit"),
            Binding("enter", "select", "select"),
            Binding("up", "cursor_up", "up", show=False),
            Binding("down", "cursor_down", "down", show=False),
        ]

        def __init__(self) -> None:
            super().__init__()
            self.chosen: str | None = None

        def compose(self) -> ComposeResult:
            n_ir = sum(1 for s in sessions if s.is_ir)
            with Vertical(id="panel"):
                yield Static(
                    f"[b {_GREEN}]inferroute[/]  resume a session   "
                    f"[{_MUTE}]· {n_ir} inferroute · {len(sessions) - n_ir} native[/]",
                    id="head",
                )
                items = [ListItem(Static(_row_markup(s)), id=f"s_{i}")
                         for i, s in enumerate(sessions)]
                yield ListView(*items, id="picker")
                yield Static("[b]↑/↓[/] move   [b]enter[/] resume   [b]q[/] quit", id="hint")

        def on_mount(self) -> None:
            lv = self.query_one("#picker", ListView)
            lv.focus()
            lv.index = 0

        def action_cursor_up(self) -> None:
            self.query_one("#picker", ListView).action_cursor_up()

        def action_cursor_down(self) -> None:
            self.query_one("#picker", ListView).action_cursor_down()

        def action_select(self) -> None:
            lv = self.query_one("#picker", ListView)
            if lv.highlighted_child is not None:
                self._pick_index(lv.highlighted_child.id)

        def on_list_view_selected(self, event: ListView.Selected) -> None:
            self._pick_index(event.item.id)

        def _pick_index(self, item_id: str | None) -> None:
            if item_id and item_id.startswith("s_"):
                self.chosen = sessions[int(item_id[2:])].id
            self.exit()

    return ResumeApp()


def _pick(sessions: list[Session]) -> str | None:
    """Full-screen picker; returns the chosen session id, or None if quit."""
    app = _build_resume_app(sessions)
    app.run()
    return app.chosen


# ── orchestration ─────────────────────────────────────────────────────────────

def _launch(model: str, extra_args: list[str], session_id: str | None, plain: bool = False) -> int:
    from .config import load

    creds = load()
    if not creds.is_valid:
        sys.stderr.write(
            "\n  No inferroute key configured.\n"
            "  Run `ir login` to set one up, or `ir help` for options.\n\n"
        )
        return 2
    from . import lane as lane_mod
    launch.launch_through_inferroute(model, creds, extra_args=extra_args, session_id=session_id,
                                     why=lane_mod.why_standard(model, plain=plain), plain=plain)
    return 0  # never reached — exec replaces process


def _seal(model: str | None, args: list[str]) -> int:
    from . import confidential as confidential_mod, models as models_mod
    model = model or confidential_mod.DEFAULT_MODEL
    return confidential_mod.launch(["--model", models_mod.short_for_model_id(model) or model, *args])


def _fallback(passthrough: list[str], plain: bool, model_override: str | None, native: bool) -> int:
    """A resume whose session we could not identify: no terminal for the menu, or nothing found to continue.

    The resume flag is never handed on (audits of 23 Sep and 15 Dec): Claude Code may find a session we did not,
    and we cannot say whether that one was sealed. The last-used model says nothing about it either."""
    if _parse(passthrough)[0] == "continue":
        sys.stderr.write("\n  ir: found no session to continue in this directory. `ir --resume <id>` opens one by its id.\n\n")
        return 1
    if plain or native:
        sys.stderr.write("\n  ir: the list of sessions needs a terminal. `--resume <id>` opens one by its id.\n\n")
        return 1
    last = launch.last_model()
    model = model_override or (last if last and _enclave_backed(last) else None)
    sys.stderr.write("  → no session to resume here; starting a fresh confidential session"
                     f"{f' on {model}' if model else ''} (--plain for the standard lane).\n")
    return _seal(model, passthrough)


def _enclave_backed(model: str) -> bool:
    """Whether this model runs in an enclave — the same test the fresh-launch path uses, imported late
    because main imports this module."""
    try:
        from .main import _is_confidential_model
        return bool(_is_confidential_model(model))
    except Exception:
        return True  # cannot tell: the sealed lane refuses a model it cannot run, the other one just reads it


def handle(passthrough: list[str], model_override: str | None = None, plain: bool = False, native: bool = False) -> int:
    """Resolve a resume target and launch it. `passthrough` is argv with `--model`
    already stripped; `model_override` is the model the user pinned, if any (it
    wins over the session's recorded model). `native` is `ir anthropic`: the same choice of session,
    run on the user's own Anthropic account. Returns an exit code (won't return on
    a successful launch).

    What the conversation holds decides the lane, not the record of how it was started. This picks the session and
    the lane; `readable_gate` checks the result again before anything readable starts."""
    mode, explicit_id, rest = _parse(passthrough)
    cwd = os.getcwd()

    target = explicit_id
    if target is None and mode == "continue":
        target = newest(cwd)
    elif target is None:  # menu
        if not sys.stdout.isatty():
            return _fallback(passthrough, plain, model_override, native)
        sessions = list_sessions(cwd)
        if not sessions:
            sys.stderr.write("\n  ir: no past sessions to resume in this directory.\n\n")
            return 1
        target = _pick(sessions)
        if target is None:
            return 130  # quit without choosing

    if not target:
        # `-c` with nothing to continue, or an unresolved target.
        return _fallback(passthrough, plain, model_override, native)

    # Before `rest`, which may hold `--` or an option that takes every word after it.
    args = ["--resume", target, *rest]
    if native:
        launch.launch_native_anthropic([*(["--model", model_override] if model_override else []), *args], plain=plain)
        return 0  # never reached — exec replaces process

    # Model: an explicit `--model` wins (resume but switch model); else the
    # session's own model — indexed inferroute model, else the transcript's —
    # falling back to the last-used model.
    verdict = readable_gate.judge(target)
    if plain and verdict.kind == readable_gate.PROVEN:
        readable_gate.refuse_proven(target, "InferRoute")
    rec = launch.launch_index().get(target) or {}
    named = verdict.models + ([rec["model"]] if rec.get("model") else [])
    if not plain:
        # A model that can be sealed is sealed, as on a fresh launch, also when a conversation moves to it.
        switch = bool(model_override and _enclave_backed(model_override))
        if verdict.kind != readable_gate.CLEAR or switch:
            sealed = [m.removesuffix(readable_gate.SEALED_LABEL) for m in named if readable_gate.sealed_model(m)]
            if verdict.kind == readable_gate.UNCERTAIN:
                sys.stderr.write("  → resuming on the confidential lane: we can't tell whether this session was "
                                 f"sealed ({verdict.why}).\n")
            return _seal(model_override or (sealed[-1] if sealed else None), args)

    model = model_override or (named[-1].removesuffix(readable_gate.SEALED_LABEL) if named else None) or launch.last_model()
    if model is None:
        sys.stderr.write("\n  ir: add --model NAME: this session names no model.\n\n")
        return 1

    # Tagging with `target` (== the session's inferroute id, for ir-origin
    # sessions) makes the resumed turns cumulative on the same dashboard + cost.
    return _launch(model, args, session_id=target, plain=plain)
