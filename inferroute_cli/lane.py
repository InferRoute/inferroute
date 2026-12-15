"""Which lane a session takes, decided in ONE place.

Three audits on 23 Sep found three separate silent drops to the plaintext lane — `_fallback`, a missing
launch-index row, and `ir cowork`. None was a wrong default: the default has been "confidential for
enclave-backed models" for a long time. The fault was that the lane was re-derived at six call sites and
each had to remember. One of them never did.

So the decision lives here, and `launch.launch_through_inferroute` will not run without one. Forgetting is
a TypeError the suite catches, not a downgrade a law firm discovers. The announcement is made BY the
launcher rather than by its callers, for the same reason: a future entry point cannot forget to warn.

Henry, 23 Sep, asked for warn-and-continue rather than refuse. That puts the whole weight on the notice
actually being read, which is why it is a block rather than the one-line stderr notice it replaces — and
why it is NOT suppressed on resume, which is exactly where the silent case lived.
"""
from __future__ import annotations

import sys
import textwrap
from dataclasses import dataclass

from . import models

# Every reason the plaintext lane still exists. Henry's goal is to delete that lane, so this tuple is the
# backlog: when a reason stops being needed, remove it here and the call site that cited it. When the tuple
# is empty, removing the lane is a deletion rather than an investigation.
NO_ENCLAVE = "this model has no enclave, so there is nothing to seal to"
USER_ASKED = "you asked for the standard lane with --plain"
COWORK = ("no confidential daemon is running, and the desktop app outlives this command, so it needs one "
          "that does too — `ir confidential daemon start`")
REASONS = (NO_ENCLAVE, USER_ASKED, COWORK)

CONFIDENTIAL = "confidential"
STANDARD = "standard"
NATIVE = "native"


@dataclass(frozen=True)
class Lane:
    """What was decided, and why — `why` is shown to the user, so it is written for them."""
    kind: str
    model: str
    why: str

    @property
    def readable_by_inferroute(self) -> bool:
        return self.kind == STANDARD


# The catalog that flags a model as enclave-backed is fetched from InferRoute's own server and cached on this
# machine, so the server can stop marking a model and move a user to the readable lane. It can only ever
# DOWNGRADE — attestation still has to pass, so it cannot make a plain model look sealed — but downgrade
# is the direction that matters. These were enclave-backed in this release: the catalog may ADD to this
# set and may never take from it. Same problem and same shape as `builds.BUNDLED`.
ENCLAVE_FLOOR = frozenset({"kimi-k3", "glm-5.2", "glm-5.1"})

# Sealed models the carrier has withdrawn (11-12 Dec 2026). Never offered and never chosen, but still SEALED:
# `ir -c` on an old session asks `enclave_backed(<the model it ran on>)` when the session's lane was not recorded,
# and a "no" there would send a sealed transcript down the lane InferRoute can read. Names may join this set and
# may not leave it. Verifying an old record does not read it: the receipt carries its own model name.
RETIRED_ENCLAVE = frozenset({"kimi-k2.6", "deepseek-v4-flash", "dsv4-flash"})


def retired(model: str | None) -> bool:
    """Whether this names a withdrawn sealed model, in any spelling a transcript or index row may hold
    (`kimi-k2.6`, `Kimi-K2.6`, `moonshotai/Kimi-K2.6-TEE`): the catalog no longer maps those to a short name."""
    base = str(model or "").strip().lower().rsplit("/", 1)[-1]
    return any(base == r or base.startswith(r + "-") for r in RETIRED_ENCLAVE)


def enclave_backed(model: str | None) -> bool:
    """Whether this model runs in an enclave: the published catalog, with a floor it cannot go under."""
    if not model:
        return False
    m = str(model).strip()
    if m.lower() in ENCLAVE_FLOOR or retired(m):
        return True
    short = models.short_for_model_id(m) or ""
    if short.lower() in ENCLAVE_FLOOR:
        return True
    a = models.get(m)
    # The catalog's neutral flag. A catalog cached from a server that predates the flag lacks it; the floor
    # above already covers every model that was enclave-backed then.
    return bool(a and getattr(a, "enclave", False))


def decide(model: str | None, *, plain: bool, enclave_backed=None) -> Lane:
    if enclave_backed is None:
        enclave_backed = globals()["enclave_backed"]
    m = model or ""
    if plain:
        return Lane(STANDARD, m, USER_ASKED)
    if m and enclave_backed(m):
        return Lane(CONFIDENTIAL, m, "this model runs in an enclave")
    return Lane(STANDARD, m, NO_ENCLAVE)


def announce(lane: Lane, out=None) -> None:
    """Said once, by the launcher, for every path that reaches the readable lane."""
    if not lane.readable_by_inferroute:
        return
    out = out or sys.stderr
    width = 62
    lines = ["STANDARD LANE — InferRoute can read this session."]
    lines += textwrap.wrap(lane.why, width - 6) or [lane.why]
    if lane.why != USER_ASKED:
        lines.append("Sealed models: ir confidential models")
    out.write("\n  ╔" + "═" * width + "╗\n")
    for text in lines:
        out.write("  ║  " + text.ljust(width - 4) + "  ║\n")
    out.write("  ╚" + "═" * width + "╝\n\n")


def why_standard(model: str | None, enclave_backed=None, *, plain: bool = False) -> str:
    """The reason a launch that has ALREADY been routed to the plaintext lane is there. `plain` is whether the user
    typed --plain: the box must not say so when they did not. A model that can be sealed has no other way here,
    so arriving with one and without it is a routing fault, and stops."""
    if plain:
        return USER_ASKED
    if model and (enclave_backed or globals()["enclave_backed"])(model):
        raise ValueError(f"{model} runs in an enclave: the standard lane needs --plain")
    return NO_ENCLAVE
