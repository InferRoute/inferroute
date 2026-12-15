"""`ir` — top-level dispatcher.

Style note: every routed command path is dead-simple — resolve creds,
build the argv, exec claude. The "smarts" live server-side in the
inferroute proxy; this CLI is just a launcher.
"""

from __future__ import annotations

import sys

from . import __version__, config, help as help_mod, lane, launch, login as login_mod, models  # noqa: F401


def _print_unknown(cmd: str) -> int:
    sys.stderr.write(
        f"\n  unknown command: ir {cmd}\n"
        f"  run `ir help` for the full list\n\n"
    )
    return 2


def _extract_model_override(args: list[str]) -> tuple[str | None, list[str]]:
    """Pull `--model X` / `--model=X` out of an argv slice and translate.

    Returns (resolved_model_id or None, remaining_args). If the user-supplied
    value matches one of the friendly short names in `models.ALIASES`, we
    translate it to the canonical model_id; otherwise the value passes
    through verbatim so users can pin specific models the CLI doesn't know
    about (e.g. `--model claude-opus-4-8`).

    Handles `--model X` and `--model=X`. Does NOT mutate input. Add a `-m`
    short form here if claude grows one.
    """
    out: list[str] = []
    raw: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--model" and i + 1 < len(args):
            raw = args[i + 1]
            i += 2
            continue
        if a.startswith("--model="):
            raw = a.split("=", 1)[1]
            i += 1
            continue
        out.append(a)
        i += 1
    resolved = _resolve_model_name(raw) if raw is not None else None
    return resolved, out


def _extract_agent(args: list[str]) -> tuple[str | None, list[str]]:
    """Pull `--agent NAME` / `-a NAME` / `--agent=NAME` from argv and return it.

    Returns (agent_name or None, remaining_args). Valid agents: claude, goose.
    """
    out: list[str] = []
    agent: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("--agent", "-a") and i + 1 < len(args):
            agent = args[i + 1].lower()
            i += 2
            continue
        if a.startswith("--agent="):
            agent = a.split("=", 1)[1].lower()
            i += 1
            continue
        out.append(a)
        i += 1
    return agent, out


def _resolve_model_name(name: str) -> str:
    """`minimax`/`MiniMax-M2.7` → the canonical lowercase short `minimax-m2.7`.
    Unknown names pass through verbatim.

    This is the ONE place where friendly names get normalized. We emit the
    canonical `short` (docs/model-naming-standard.md §1) — the same string
    `/v1/models` advertises as the model's `id` — so the name the CLI sends, the
    name the cloud resolves, and the name recorded all match. The cloud
    (config.normalize_model) maps any spelling → its backend key, so this only
    needs to produce the canonical public name.
    """
    alias = models.get(name)
    return alias.short if alias is not None else name


def _extract_plain(args: list[str]) -> tuple[bool, list[str]]:
    """Pull `--plain` / `--no-confidential` (opt out of the confidential lane)."""
    flags = {"--plain", "--no-confidential"}
    return any(a in flags for a in args), [a for a in args if a not in flags]


def _is_confidential_model(model: str) -> bool:
    """True when the pinned model runs inside an enclave. Delegates to `lane`, which holds the one
    definition and the bundled floor the server-fetched catalog cannot go under."""
    return lane.enclave_backed(model)


def _is_premium_anthropic(model: str) -> bool:
    """True for a pinned premium Anthropic model (sonnet / opus).

    These auto-route to the NATIVE path (`ir anthropic` — the user's own Anthropic
    credentials, no inferroute routing). The proxy doesn't serve premium Anthropic
    models; routing one through it substitutes a tier-2 alternate (e.g. a depleted
    MiniMax account → 402, see SONNET-402-HANDOFF.md). `haiku` is excluded — it is
    a cheap background model, served normally.
    """
    m = (model or "").lower()
    return ("sonnet" in m or "opus" in m) and "haiku" not in m


def main(argv: list[str] | None = None) -> int:
    import os
    args = list(sys.argv[1:] if argv is None else argv)

    # `--economy-loop` (clean first-class form) selects the patient goal-loop economy lane —
    # equivalent to `IR_LANE=economy-loop ir …`. Like `--economy` it routes to the economy
    # base path, but it opens WITHOUT grabbing a launch-time admission grant and tags the
    # session `ir-mode: goal-loop` so the backend can gate each /goal iteration from within
    # (deferred — see shared-docs/inferroute/goal-loop-economy-session-spec.md §5/§6). Check
    # this BEFORE `--economy`: the tokens are distinct, but keeping it first makes the intent
    # clear and avoids any future overlap. Consume it (don't pass through to claude).
    if "--economy-loop" in args or "--econ-loop" in args:
        args = [a for a in args if a not in ("--economy-loop", "--econ-loop")]
        os.environ["IR_LANE"] = "economy-loop"
    # `--economy` (clean first-class form) selects the economy lane — equivalent to the
    # `IR_LANE=economy ir …` env prefix but far less error-prone. Consume it here (so it's
    # not passed through to claude) and set IR_LANE, which launch.py already honors.
    elif "--economy" in args or "--econ" in args:
        args = [a for a in args if a not in ("--economy", "--econ")]
        os.environ["IR_LANE"] = "economy"

    # Refresh the model catalog (list + prices) from the backend for model-facing
    # invocations (launch / picker / help). Cached + fail-soft, short timeout — never
    # blocks; if the backend is slow/down, models.py uses the cache, then the bundled
    # defaults. Skipped for non-model subcommands (data/add/login/…).
    _first = args[0] if args else ""
    if (not args) or _first.startswith("-") or _first in ("help", "choose"):
        try:
            from . import catalog
            catalog.refresh(config.load().api_url)
        except Exception:
            pass

    # ── Global help / version — honored as the FIRST token, dashed or not.
    # Must run before the bare-flag picker branch below, which would otherwise
    # treat a leading `--help`/`--version` as "flags, no model" and open the
    # picker. `ir --help`, `ir -h`, `ir help`, `ir --version`, `ir -v` all work.
    if args and args[0] in ("-h", "--help", "help"):
        return help_mod.run()
    if args and args[0] in ("-v", "--version"):
        print(f"ir {__version__}")
        return 0

    # ── Bare `ir` (or `ir <flags>` with no model) → interactive picker ──
    # Also covers `ir --effort high`, `ir --model=X --any-claude-flag` — anything
    # where the first arg is a flag rather than a subcommand. There's no
    # subcommand to dispatch on; if the user pinned a model we launch it, else
    # we open the picker. (No auto-route — the user always chooses.)
    if not args or args[0].startswith("-"):
        # The confidential lane is the DEFAULT for enclave-backed models (Henry, 2026-09-12): the
        # enclave is verified from this device and every request is sealed to it. `--plain`
        # (or `--no-confidential`) opts out onto the standard lane; `--confidential` forces it.
        plain, args = _extract_plain(args)
        if "--confidential" in args:
            from . import confidential as confidential_mod
            return confidential_mod.launch(args)
        user_agent, passthrough = _extract_agent(args)
        user_model, passthrough = _extract_model_override(passthrough)
        agent = user_agent or "claude"
        # Claude Code only: the others number their own sessions, and the sealed lane and readable_gate know how.
        resuming = agent == "claude" and readable_gate.is_resume(passthrough)
        if agent in ("claude", "pi", "opencode", "goose") and not plain and not (agent == "claude" and resuming) \
                and (user_model is None or _is_confidential_model(user_model)):
            from . import confidential as confidential_mod
            return confidential_mod.launch(passthrough if user_model is None else ["--model", user_model, *passthrough], agent=agent)
        # The lane notice used to be written here, in two one-line variants, one of which excluded
        # resumes — which is exactly where a silent drop to the readable lane was found on 23 Sep. It is
        # now a block printed by the launcher itself, so it cannot be forgotten and cannot be skipped for
        # one kind of launch. See inferroute_cli/lane.py.
        # Resume/continue → resume.py: its own menu (inferroute sessions, annotated
        # with model · lane · cost, shown apart from native ones) for bare
        # `--resume`, the newest session for `-c`, or an explicit id — all resumed
        # cumulatively (same dashboard link + cost). `claude --resume` never asks
        # for a model, so neither do we; an explicit `--model` is honored as an
        # override (resume but switch model).
        if resuming:
            from . import resume as resume_mod
            return resume_mod.handle(passthrough, model_override=user_model, plain=plain,
                                     native=bool(user_model and _is_premium_anthropic(user_model)))
        if user_model is not None:
            # Premium Anthropic pins (sonnet/opus) auto-route to the NATIVE path
            # — the user's own Anthropic creds, no proxy routing. The proxy can't
            # serve premium models and would substitute them (sonnet → depleted
            # tier-2 MiniMax → 402). For real sonnet, native is the only correct
            # path; routing it was the bug. See SONNET-402-HANDOFF.md.
            if _is_premium_anthropic(user_model):
                sys.stderr.write(
                    f"  → {user_model} is a premium Anthropic model; running "
                    f"natively (your Anthropic credentials, not routed).\n"
                )
                launch.launch_native_anthropic(extra_args=args, plain=plain)
                return 0  # never reached — exec replaces process
            # Explicit pin: `ir --model X [agent flags]` → launch directly.
            creds = config.load()
            if not creds.is_valid:
                sys.stderr.write(
                    "\n  No inferroute key configured.\n"
                    "  Run `ir login` to set one up, or `ir help` for options.\n\n"
                )
                return 2
            if agent == "goose":
                launch.launch_goose(user_model, creds, extra_args=passthrough,
                                    why=lane.why_standard(user_model, plain=plain), plain=plain)
            else:
                launch.launch_through_inferroute(user_model, creds, extra_args=passthrough,
                                                 why=lane.why_standard(user_model, plain=plain), plain=plain)
            return 0  # never reached — exec replaces process
        # No model specified → interactive picker so the user chooses one. Bare `ir` also picks the
        # AGENT (Henry, 23 Sep: "when we just do ir and get to choose the model we should also get to
        # choose the agent"). `ir pi` / `ir goose` / `ir opencode` already said which, so they do not ask.
        from . import choose as choose_mod
        return choose_mod.run(passthrough, agent=agent, plain=plain, pick_agent=user_agent is None)

    cmd, rest = args[0], args[1:]

    if cmd == "confidential":
        # `ir confidential verify|show|card|models` — inspect the lane without launching.
        from . import confidential as confidential_mod
        return confidential_mod.run(rest)

    # ── Account / utility commands ─────────────────────────────────────
    if cmd == "login":
        import argparse
        ap = argparse.ArgumentParser(prog="ir login")
        ap.add_argument("--url", default=None, help="override INFERROUTE_API_URL")
        ns = ap.parse_args(rest)
        return login_mod.run(ns)

    if cmd == "logout":
        from . import logout as logout_mod
        return logout_mod.run(rest)

    if cmd == "setup":
        # One-shot guided onboarding: login + optional recording.
        from . import setup as setup_mod
        return setup_mod.run(rest)

    if cmd == "fix-clipboard":
        from .agents import fix_clipboard
        return fix_clipboard()

    if cmd == "status":
        from . import status as status_mod
        return status_mod.run()

    if cmd == "choose":
        from . import choose as choose_mod
        plain, rest = _extract_plain(rest)
        return choose_mod.run(rest, plain=plain, pick_agent=True)

    if cmd == "gate":
        from . import gate as gate_mod
        return gate_mod.cmd_gate(rest)

    if cmd in ("integrate-deferral-gate", "integrate"):
        from . import integrate as integrate_mod
        return integrate_mod.cmd_integrate(rest)

    if cmd == "add":
        # `ir add recording` — install the optional on-device recorder daemon.
        # Import lazily so the launcher cold-start stays cheap.
        from . import add as add_mod
        return add_mod.cmd_add(rest)

    if cmd == "remove":
        # Symmetric uninstall. `--purge` wipes recorded data too.
        from . import remove as remove_mod
        return remove_mod.cmd_remove(rest)

    if cmd == "data":
        # `ir data show|export|wipe` — manage the local recorded corpus.
        from . import data as data_mod
        return data_mod.cmd_data(rest)

    if cmd == "verify":
        # `ir verify` — check your anchored records against Base (zero trust).
        from . import verify as verify_mod
        return verify_mod.cmd_verify(rest)

    if cmd in ("goose-cowork", "cowork"):
        # `ir goose-cowork` — wire goose (open-source agent desktop/CLI) to InferRoute and launch it.
        # The point-and-click surface for everyday work. Named after its agent like `ir pi`, `ir goose`
        # and `ir opencode`; `ir cowork` stays as an alias because it is in people's fingers and in the
        # help text they have already read.
        from . import cowork as cowork_mod
        return cowork_mod.cmd_cowork(rest)

    if cmd in ("anteriora", "probant", "surveyor"):
        # `ir anteriora new|set-date|open|list` (the same as the `anteriora` command) — the user's entry to the
        # attested prior-art assistant. `probant` was its name until 2026-10-19 and still answers.
        # `surveyor` was its name until 2026-09-18 and still answers, silently: the rehearsal notes, the
        # wrapper script and a home page already running all say `surveyor`, and a command that stops
        # working mid-rehearsal is a worse introduction to the new name than one that quietly still does.
        # Matters are created and their date bound changed OUT of session, by the human, through this
        # unconfined launcher; `open` chdirs into the matter workspace and launches the attested Pi with
        # the matter's cutoff/state/record held host-side under confidential/ (write-denied to the agent).
        from . import probant as probant_mod
        return probant_mod.main(rest)

    if cmd in ("pi", "opencode"):
        # `ir pi` / `ir opencode [--model M] [--plain] [agent args]` — other Anthropic-native
        # coding agents on the same lanes: confidential by default, `--plain` for the standard lane.
        plain, rest = _extract_plain(rest)
        user_model, passthrough = _extract_model_override(rest)
        if not plain and (user_model is None or _is_confidential_model(user_model)):
            from . import confidential as confidential_mod
            return confidential_mod.launch(passthrough if user_model is None else ["--model", user_model, *passthrough], agent=cmd)
        if user_model is None:
            from . import choose as choose_mod
            return choose_mod.run(passthrough, agent=cmd, plain=plain)
        creds = config.load()
        if not creds.is_valid:
            sys.stderr.write("\n  No inferroute key configured.\n  Run `ir login` to set one up.\n\n")
            return 2
        launch.launch_agent_plain(cmd, user_model, creds, extra_args=passthrough,
                                  why=lane.why_standard(user_model, plain=plain), plain=plain)
        return 0  # never reached — exec replaces process

    if cmd == "cline":
        # Not an agent we launch: Cline's provider lives in its own settings panel and cannot be written
        # from outside (verified against the published package, which has no base-URL variable). So this
        # hands over the daemon's values and installs the plugin that refuses if they are not used.
        from . import cline as cline_mod
        return cline_mod.cmd_cline(rest)

    if cmd in ("openhands", "codewhale"):
        # `ir openhands` / `ir codewhale` — SEALED ONLY, deliberately.
        #
        # Both speak OpenAI, which the sealed endpoint serves, so neither needs the Anthropic-dialect
        # plaintext launcher that pi and opencode fall back to. Building them one would be extending the
        # lane Henry has said he wants removed; a new agent that only works confidentially moves the
        # count the other way. So a non-enclave model or `--plain` is refused here with the models that
        # do work, rather than quietly routed somewhere readable.
        plain, rest = _extract_plain(rest)
        user_model, passthrough = _extract_model_override(rest)
        if plain or (user_model is not None and not _is_confidential_model(user_model)):
            sealed = ", ".join(sorted(lane.ENCLAVE_FLOOR))
            why = "--plain" if plain else f"`{user_model}` has no enclave"
            sys.stderr.write(f"\n  `ir {cmd}` runs on the confidential lane only, and {why}.\n"
                             f"  Models it can run: {sealed}\n"
                             "  (`ir confidential models` lists them with prices.)\n\n")
            return 2
        from . import confidential as confidential_mod
        return confidential_mod.launch(passthrough if user_model is None else ["--model", user_model, *passthrough],
                                       agent=cmd)

    if cmd == "goose":
        # `ir goose` — launch the Goose CLI agent through InferRoute.
        # Shorthand for `ir --agent goose`. Opens the model picker when no
        # `--model` flag is supplied; otherwise launches directly. Confidential by
        # default for enclave-backed models (Goose speaks OpenAI; the sealed endpoint does too).
        plain, rest = _extract_plain(rest)
        user_model, passthrough = _extract_model_override(rest)
        if not plain and (user_model is None or _is_confidential_model(user_model)):
            from . import confidential as confidential_mod
            return confidential_mod.launch(passthrough if user_model is None else ["--model", user_model, *passthrough], agent="goose")
        if user_model is None:
            from . import choose as choose_mod
            return choose_mod.run(passthrough, agent="goose", plain=plain)
        creds = config.load()
        if not creds.is_valid:
            sys.stderr.write(
                "\n  No inferroute key configured.\n"
                "  Run `ir login` to set one up, or `ir help` for options.\n\n"
            )
            return 2
        launch.launch_goose(user_model, creds, extra_args=passthrough,
                            why=lane.why_standard(user_model, plain=plain), plain=plain)
        return 0  # never reached — exec replaces process

    if cmd == "anthropic":
        # Escape hatch — no env, no key check, no inferroute touch.
        plain, rest = _extract_plain(rest)
        if readable_gate.is_resume(rest):
            from . import resume as resume_mod
            return resume_mod.handle(rest, plain=plain, native=True)
        launch.launch_native_anthropic(extra_args=rest, plain=plain)
        return 0  # never reached

    # Model selection is now `ir --model NAME`, not `ir <alias>`. If the user
    # typed an old-style alias subcommand, point them at the new form.
    alias = models.get(cmd)
    if alias is not None:
        sys.stderr.write(
            f"\n  `ir {cmd}` was removed in v0.3.0 — model selection is now a flag.\n"
            f"  Run: ir --model {cmd}\n"
            f"  (or just `ir` to open the model picker)\n\n"
        )
        return 2

    return _print_unknown(cmd)


if __name__ == "__main__":
    sys.exit(main())
