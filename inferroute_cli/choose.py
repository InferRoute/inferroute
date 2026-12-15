"""`ir choose` — interactive model picker.

Saves no state; just prints the `ir --model NAME` command to run, so the user
learns what to type next time, then launches it.

One screen: Fast (MiniMax), the flagship, the two balanced-tier models
(Kimi and GLM), and the native-Anthropic escape hatch. There is no auto-route —
the user always picks a concrete model; the local daemon never decides.

Each row shows the model's published price (USD per 1M tokens) across the three
buckets the dashboard uses — input / cache / output — so the user can weigh cost
at the point of choosing. Prices come from models.ALIASES (single source of
truth); the native-Anthropic row has none because it bills to the user's own
Claude plan.

Visual style mirrors inferroute.ai: near-black canvas, white text, and the v2
brand identity in the header — the "cost-down" logo mark (a routing node that
steps down to a price floor) and the two-tone lowercase wordmark, `infer` +
`route`. Per the brand rules (inferroute-site/public/brand/README.md) the logo
is white on a logged-out surface and brand green (#37E59B) when logged in.
"""

from __future__ import annotations

import sys

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import ListItem, ListView, Static

from . import models


# ── Brand palette (from inferroute-site globals.css + brand/README.md) ────────
_GREEN = "#37E59B"   # brand green — the v2 "save / cheap / go" accent
_BLUE = "#247FFF"    # --primary (electric blue, used for the selection accent)
_INK = "#FAFAFA"     # --foreground (near-white text)
_MUTE = "#8E8E98"    # --muted-foreground
_AMBER = "#FE9A00"   # chart-3
_VIOLET = "#AD46FF"  # chart-4

# "Cost-down" logo mark — a routing node (●) that steps down to a price floor
# (public/brand/mark.svg). Heavy box-drawing (━ ┓ ┗) approximates the SVG's
# thick stroke-width:6; Unicode has no heavy *rounded* corners, so the steps
# read as square here.
_MARK = "●━━┓\n   ┗━━"

# Sentinel id for the native-Anthropic escape hatch. Not a model alias —
# `ir anthropic` runs plain `claude` with no inferroute routing, so it's
# handled specially in run() rather than via models.get().
_ANTHROPIC = "anthropic"

# Catalog accent keys → the rich hex colors above. Unknown keys fall back to green.
_ACCENTS = {"amber": _AMBER, "blue": _BLUE, "green": _GREEN, "violet": _VIOLET}


def _options() -> list[tuple]:
    """The picker rows: (option id, tier badge, accent color, display name, desc).

    The routed models + their names/badges/accents come from the BACKEND catalog
    (models.picker_options(), cached locally — see catalog.py), so the offered list
    stays current without an `ir` release; prices are pulled per-row from the same
    catalog in _price_markup(). The native-Anthropic escape hatch is appended here
    (it's not a catalog model — `ir anthropic` runs plain claude, no routing).
    """
    rows = [
        (o["short"], o["badge"], _ACCENTS.get(o["accent"], _GREEN), o["name"], o["desc"])
        for o in models.picker_options()
    ]
    rows.append((_ANTHROPIC, "ANTHROPIC", _VIOLET, "Native Anthropic",
                 "your own Claude subscription — no routing"))
    return rows


def _price_markup(short: str) -> str:
    """Rich-markup price line for an option, columns aligned across rows.

    Renders `in $0.18   cache $0.036   out $0.90  · per 1M tokens` for routed
    models, or a plain note for the native-Anthropic escape hatch (which has no
    inferroute price — it bills to the user's own Claude plan).
    """
    if short == _ANTHROPIC:
        return f"[italic {_MUTE}]billed to your own Claude plan · inferroute adds no charge[/]"

    alias = models.get(short)
    p = alias.price if alias else None
    if p is None:
        return f"[italic {_MUTE}]price not published[/]"

    # Pad each value to a fixed width so the columns line up down the list.
    def col(label: str, value: float, prec: int) -> str:
        v = f"${value:.{prec}f}"
        return f"[{_MUTE}]{label}[/] [b {_INK}]{v:<6}[/]"

    return (
        f"{col('in', p.input, 2)}  "
        f"{col('cache', p.cache_read, 3)}  "
        f"{col('out', p.output, 2)}"
        f"  [{_MUTE}]· per 1M tokens[/]"
    )


def _row_markup(badge: str, color: str, name: str, desc: str, price: str) -> str:
    """Three-line card body: badge + name, description, price."""
    return (
        f"[b {color}]●[/] [b {color}]{badge:<9}[/]  [b {_INK}]{name}[/]\n"
        f"[{_MUTE}]{desc}[/]\n"
        f"{price}"
    )


class ChooseApp(App):
    """Tiny model picker. The chosen option's id lands in .selected_short."""

    CSS = f"""
    Screen {{ align: center middle; background: #0A0A0C; }}

    #panel {{
        width: 82;
        height: auto;
        padding: 1 2;
        border: round #2A2A30;
        background: #101014;
    }}

    /* ── Header: logo mark + wordmark + tagline ───────────────────────── */
    #header {{ height: auto; padding-bottom: 1; }}
    #mark {{
        width: auto;
        text-style: bold;
        padding: 0 2 0 0;
    }}
    #title {{ width: 1fr; height: auto; }}
    #wordmark {{ width: 100%; color: {_INK}; text-style: bold; }}
    #tagline {{ width: 100%; color: {_MUTE}; }}

    #divider {{ width: 100%; color: #2A2A30; margin-bottom: 1; }}

    /* The list itself: transparent so cards read as rows. */
    ListView {{ height: auto; background: transparent; }}

    /* Every row carries a same-as-background border so it reserves the frame's
       space — only the COLOR changes on highlight, so there's no layout jitter
       as the cursor moves. The selected row pops: electric-blue frame + a blue
       wash, unmistakable against the calm resting rows. */
    ListItem {{
        padding: 0 2;
        margin-bottom: 1;
        background: #16161B;
        border: round #16161B;
    }}
    ListItem:hover {{ border: round #34343C; }}
    ListView > ListItem.-highlight {{
        background: {_BLUE} 15%;
        border: round {_BLUE};
    }}
    ListItem > Static {{ width: 100%; }}

    #hint {{ width: 100%; color: {_MUTE}; padding-top: 1; }}
    """

    BINDINGS = [
        Binding("q", "quit", "quit"),
        Binding("escape", "quit", "quit"),
        Binding("enter", "select", "select", show=True),
        Binding("up", "cursor_up", "up", show=False),
        Binding("down", "cursor_down", "down", show=False),
    ]

    def __init__(self, options: list[tuple] | None = None, tagline: str | None = None) -> None:
        # `options`/`tagline` let a caller narrow the list (the confidential lane offers only
        # the models that can run inside an enclave) and re-label the header.
        self._options = options
        self._tagline = tagline or "choose a model · USD per 1M tokens"
        super().__init__()
        self.selected_short: str | None = None

    def compose(self) -> ComposeResult:
        # Brand rule: logo is white on a logged-out surface, brand green when
        # logged in (a saved, valid inferroute key). The wordmark goes two-tone
        # — `infer` in ink + `route` in green — only in the green context.
        try:
            from .config import load
            logged_in = load().is_valid
        except Exception:
            logged_in = False
        mark_color = _GREEN if logged_in else _INK
        if logged_in:
            wordmark = f"[b {_INK}]infer[/][b {_GREEN}]route[/]"
        else:
            wordmark = f"[b {_INK}]inferroute[/]"

        with Vertical(id="panel"):
            with Horizontal(id="header"):
                yield Static(f"[b {mark_color}]{_MARK}[/]", id="mark")
                with Vertical(id="title"):
                    yield Static(wordmark, id="wordmark")
                    yield Static(self._tagline, id="tagline")
            yield Static("─" * 76, id="divider")
            items = []
            for i, (short, badge, color, name, desc) in enumerate(self._options if self._options is not None else _options()):
                body = _row_markup(badge, color, name, desc, _price_markup(short))
                # Textual widget ids forbid '.' (versioned shorts like kimi-k2.6 have
                # one), so use a positional id and carry the real short on `name`.
                items.append(ListItem(Static(body), id=f"opt{i}", name=short))
            yield ListView(*items, id="picker")
            yield Static("[b]↑/↓[/] move    [b]enter[/] select    [b]q[/] quit", id="hint")

    def on_mount(self) -> None:
        # Focus the list so arrow keys / Enter work immediately, cursor on row 0.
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
            self._choose(lv.highlighted_child.name)

    def on_list_view_selected(self, event: ListView.Selected) -> None:
        # Fires on Enter or mouse click on a row.
        self._choose(event.item.name)

    def _choose(self, short: str | None) -> None:
        # The real alias short (or the _ANTHROPIC sentinel) rides on ListItem.name
        # (the id is positional, since versioned shorts contain dots).
        self.selected_short = short
        self.exit()


def _pick_agent(default: str) -> str | None:
    """The second step of bare `ir`: which agent runs the model you just chose.

    Shown only when there is a real choice — two or more agents installed — so the common single-agent
    machine keeps its one-keystroke flow. The last agent you used is listed first, so Enter keeps it and
    the step costs nothing to someone who never changes it.
    """
    from . import agents as agents_mod
    rows = agents_mod.agent_options()
    if len(rows) < 2:
        return default
    rows.sort(key=lambda r: r[0] != default)      # last-used first; Enter keeps it
    return pick(rows, "Which agent should run it?")


def run(extra_args=None, agent: str = "claude", plain: bool = False, pick_agent: bool = False) -> int:
    extra_args = list(extra_args or [])
    if agent == "claude" and readable_gate.is_resume(extra_args):
        # The session decides the model and the lane, not the picker.
        from . import resume
        return resume.handle(extra_args, plain=plain)

    # The picker is a full-screen TUI — it needs a real terminal. Bail clearly
    # rather than crash/hang when stdout isn't a TTY (pipes, CI, or an agent's
    # Bash tool / a nested Claude Code session). Direct `ir --model NAME` still
    # works in those contexts.
    if not sys.stdout.isatty():
        sys.stderr.write(
            "\n  ir: the interactive picker needs a terminal.\n"
            "  Use `ir --model NAME` (e.g. `ir --model minimax`) instead.\n\n"
        )
        return 2

    app = ChooseApp()
    app.run()
    short = app.selected_short
    if short is None:
        return 130  # user quit without choosing

    # Which agent runs it — asked after the model, because the model is what people came for, and only
    # for a routed pick (native Anthropic is Claude Code by definition, so there is nothing to ask).
    if pick_agent and short != _ANTHROPIC:
        from .launch import last_agent
        chosen = _pick_agent(last_agent() or agent)
        if chosen is None:
            return 130                             # quit at the agent step means quit, not "use default"
        agent = chosen

    # rich ships with textual; render markup so [bold] doesn't print literally.
    from rich.console import Console

    console = Console()
    console.print()
    console.print("  Run this next time directly:")
    if short == _ANTHROPIC:
        console.print("    [bold]ir anthropic[/bold]")
    else:
        prefix = "ir" if agent == "claude" else f"ir {agent}"
        console.print(f"    [bold]{prefix} --model {short}[/bold]")
    console.print()

    # Spawn it now so the picker isn't a dead-end.
    from .config import load
    from .launch import launch_goose, launch_native_anthropic, launch_through_inferroute

    if short == _ANTHROPIC:
        launch_native_anthropic(extra_args, plain=plain)
        return 0  # never reached — exec replaces process

    alias = models.get(short)
    if alias is None:  # defensive — every other id is a real alias
        sys.stderr.write(f"  internal error: alias '{short}' missing\n")
        return 1

    from . import lane as lane_mod
    if lane_mod.enclave_backed(alias.short):
        # Also after `ir --plain` with no model: the list never sent such a pick to the readable lane.
        # `--model NAME --plain` does.
        # enclave-backed pick → the confidential lane (the default), for every Anthropic-native agent
        from . import confidential as confidential_mod
        return confidential_mod.launch(["--model", alias.short, *extra_args], agent=agent)
    elif agent == "goose":
        from . import lane as lane_mod
        launch_goose(alias.short, load(), extra_args=extra_args, why=lane_mod.why_standard(alias.short, plain=plain), plain=plain)
    elif agent in ("pi", "opencode"):
        from .launch import launch_agent_plain
        from . import lane as lane_mod
        launch_agent_plain(agent, alias.short, load(), extra_args=extra_args,
                           why=lane_mod.why_standard(alias.short, plain=plain), plain=plain)
    else:
        from . import lane as lane_mod
        launch_through_inferroute(alias.short, load(), extra_args=extra_args,
                                  why=lane_mod.why_standard(alias.short, plain=plain), plain=plain)
    return 0  # never reached — exec replaces process


def pick(options: list[tuple], tagline: str) -> str | None:
    """Run the picker over `options` and return the chosen short (None if the user quit).
    Unlike `run()` this launches nothing — the caller decides what to do with the choice."""
    if not sys.stdout.isatty():
        return None
    app = ChooseApp(options=options, tagline=tagline)
    app.run()
    return app.selected_short


def confidential_options() -> list[tuple]:
    """Picker rows for the models that can run on the confidential lane (TEE-backed), in the
    picker's own order; badge/accent/desc come from the catalog like the normal picker."""
    from . import lane as lane_mod
    # Through lane.enclave_backed, not the catalog row directly: a downgraded catalog would otherwise
    # stop OFFERING a sealed model here, which is the same server-side move the floor exists to refuse.
    tee = {a.short for a in models.all_aliases() if lane_mod.enclave_backed(a.short)}
    return [row for row in _options() if row[0] in tee]
