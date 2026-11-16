"""`anteriora home` — the Anteriora home page: every matter and its past sessions, a new matter, a new session,
and a plain guide.

It is a small web server on 127.0.0.1 with the same rules as a session's page (probant_web.install_guard):
our own Host only, same origin only, a per-launch key on every /api call, strict page headers, pages that
build text nodes only. It reads what Probant already keeps host-side — the matter records, each session's
record and searches, the marks, the exported records — and writes only three things, each on the
professional's click: a new matter, the disclosure text, an export.

Starting a session runs exactly `anteriora open <matter> --web` as a child process: the same verification,
the same sandbox, its own page and key. The home page shows progress while the sealed machines are checked,
then offers the session's link. Sessions end with the home page's process (PR_SET_PDEATHSIG), because the
child is started from the server's main thread.
"""
from __future__ import annotations

import hashlib
import hmac
import datetime as dt
import asyncio
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import time
from collections import deque
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Request

from . import probant_trust
from . import probant as S
from .probant_web import AGENT_STOPPED_MARK, BRAND_FONTS, ENDED_MARK, IDLE_MARK, IDLE_MINUTES, STATIC, PageFiles, disclosure_info, install_guard, launch_browser, strip_ansi

# ── when the search machine is meant to be up ──────────────────────────────────────────────────────────
# The search enclave is a sealed machine that costs money to keep running, so it is scheduled rather than
# permanent: 13:00-15:00 Europe/Paris, every day. That is the ONE place the window is written; the page is
# told the opening and closing instants and never re-derives them, so a page and a server cannot come to
# different views of when search is open (and the page never has to get Paris's daylight saving right).
SEARCH_WINDOW_TZ = "Europe/Paris"
SEARCH_WINDOW = (13, 15)          # [open, close) in that timezone, daily — used ONLY in scheduled mode

# WHICH OF THE TWO THIS INSTALLATION IS, and it is not a detail: on 2026-10-01 the search enclave was
# deployed to run continuously, and this file still said 13:00-15:00 — so the home page would have told a
# client "closed until 13:00" about a machine that was up. A timetable for a machine that does not keep one
# is the failure where a confident answer is worse than none, because nobody questions a timetable.
#
# `always`    — the machine runs continuously; the page says nothing about openings at all.
# `scheduled` — the machine opens for a window each day, and the page says when.
#
# Read from the host config (search.json) so it is set per installation rather than compiled in, and so a
# future backend-served value has one place to land. ABSENT MEANS ALWAYS: a schedule is the special case,
# and claiming one that does not exist is the error this constant was changed to prevent.
# The largest delivery the page will take from a file chooser. Real ones are a few hundred KB.
SHARE_FILE_LIMIT = 64_000_000


def _fold_name(name: str) -> str:
    return re.sub(r"[^0-9a-z]", "", name.casefold())


def name_counts(searched: List[str], listed: List[str]) -> Dict[str, int]:
    """How many NAMES a check covered, and how many spellings it searched for them. rc 0.9.125 e2e (D11): a check
    of 2 names read "8 names", because every variant searched ("Brew Lio", "Brewlyo", "Brewlios") was counted as a
    name. The names are the ones in the notes that a search covered (a spelling that folds to the same letters is
    the same name); with no notes to go by, the distinct searched spellings are all there is."""
    spellings = {s.strip().casefold() for s in searched if s.strip()}
    folded = {_fold_name(s) for s in spellings}
    names = sum(1 for n in {_fold_name(x) for x in listed} if n and n in folded)
    return {"names": names or len(spellings), "spellings": len(spellings)}


def _names_of(ws: Path) -> List[str]:
    try:
        return S.names_listed((ws / "disclosure.md").read_text(encoding="utf-8", errors="replace")[:50_000])
    except OSError:
        return []


def search_availability(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """{"mode": "always"} or {"mode": "scheduled", "from_hour", "to_hour", "tz"}."""
    conf = (cfg or {}).get("availability")
    if isinstance(conf, dict) and str(conf.get("mode")) == "scheduled":
        w = conf.get("window") or SEARCH_WINDOW
        try:
            frm, to = int(w[0]), int(w[1])
        except (TypeError, ValueError, IndexError):
            frm, to = SEARCH_WINDOW
        return {"mode": "scheduled", "from_hour": frm, "to_hour": to,
                "tz": str(conf.get("tz") or SEARCH_WINDOW_TZ)}
    return {"mode": "always"}
SEARCH_PROBE_TIMEOUT = 2.5        # a page must not hang on a machine that is deliberately switched off
SEARCH_PROBE_TTL = 30.0           # seconds a probe result stands for, so refreshing does not hammer it
TM_CONNECT_BUDGET_S = 90.0         # a trademark download whose server never answers is reported, not waited on
_search_probe: Dict[str, Any] = {"at": 0.0, "state": "unreachable"}
_search_probe_lock = threading.Lock()


# The machine is started on request (0.9.129): search.json names a wake service, the home page offers a button, and the
# request goes out with the user's InferRoute key (the service checks it, and keeps nothing). Availability only, like
# the probe above: what the service says decides nothing about trust; the machine is verified when a search runs.
WAKE_STATUS_TTL = 20.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):    # urllib would carry x-api-key to wherever a redirect points (even http)
        return None


_NO_REDIRECT = urllib.request.build_opener(_NoRedirectHandler)
_wake: Dict[str, Any] = {"at": 0.0, "status": None, "requested_at": 0.0}
_wake_lock = threading.Lock()


def _wake_status(wake: str) -> Dict[str, Any]:
    """{"state": "off"|"starting"|"ready"|"unknown", "ready_by"?: ISO} from the wake service, cached briefly."""
    import time as _t
    with _wake_lock:
        if _wake["status"] is not None and _t.monotonic() - _wake["at"] < WAKE_STATUS_TTL:
            return dict(_wake["status"])
    st: Dict[str, Any] = {"state": "unknown"}
    try:
        with _NO_REDIRECT.open(wake.rstrip("/") + "/status", timeout=5) as fh:
            d = json.loads(fh.read(4096))
        if isinstance(d, dict) and d.get("state") in ("off", "starting", "ready", "unknown"):
            st = {"state": d["state"]}
            rb = d.get("ready_by")
            if isinstance(rb, str) and re.fullmatch(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\dZ", rb):
                st["ready_by"] = rb.replace(" ", "T")
            if d.get("declined") in ("budget", "daily", "credit"):
                st["declined"] = d["declined"]
    except Exception:                                       # noqa: BLE001
        pass
    with _wake_lock:
        _wake.update(at=_t.monotonic(), status=dict(st))
    return st


def _wake_request(wake: str) -> Dict[str, Any]:
    """Ask the wake service to start the machine. {"ok": True, ...status} or {"ok": False, "reason": words}."""
    import time as _t
    from . import config as _config
    key = (_config.load().api_key or "").strip()
    if not key:
        return {"ok": False, "reason": "There is no Anteriora key on this computer yet, so Anteriora cannot ask for the "
                                       "search machine. Start a session once to add your key."}
    req = urllib.request.Request(wake.rstrip("/") + "/wake", data=b"", method="POST", headers={"x-api-key": key})
    try:
        with _NO_REDIRECT.open(req, timeout=15) as fh:
            d = json.loads(fh.read(4096))
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"ok": False, "reason": "InferRoute did not accept the key saved on this computer, so the search "
                                           "machine was not started. Write to support@inferroute.ai."}
        if e.code == 402:
            # The wake service starts the machine only for an account that can run a search (16 Nov).
            return {"ok": False, "reason": "Patent search needs a search unit on your account, so the search machine "
                                           "was not started. Buy one at anteriora.inferroute.ai/account/buy, then "
                                           "start patent search again."}
        return {"ok": False, "reason": "The request to start the search machine did not go through. Try again in a "
                                       "minute; if it keeps failing, write to support@inferroute.ai."}
    except Exception:                                       # noqa: BLE001
        return {"ok": False, "reason": "The request to start the search machine could not be sent (no connection?). "
                                       "Try again in a minute."}
    with _wake_lock:
        _wake.update(requested_at=_t.time(), at=0.0, status=None)
    return {"ok": True, "state": d.get("state") if isinstance(d, dict) else "unknown"}


def _search_window(now: Optional[dt.datetime] = None, avail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The current or next opening, as instants. Returns UTC ISO stamps: the page formats them in whatever
    timezone the reader is actually in, which is the only way a window named in Paris time is safe to show
    to someone who is not in Paris."""
    from zoneinfo import ZoneInfo
    a = avail or {"mode": "always"}
    # ALWAYS-ON HAS NO WINDOW TO DESCRIBE. open_now is true and there are no instants, so the page has
    # nothing to format and says nothing — rather than being handed a timetable it is asked not to show.
    if a.get("mode") != "scheduled":
        return {"mode": "always", "open_now": True}
    tz = ZoneInfo(a.get("tz") or SEARCH_WINDOW_TZ)
    now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(tz)
    opens = now.replace(hour=int(a["from_hour"]), minute=0, second=0, microsecond=0)
    closes = now.replace(hour=int(a["to_hour"]), minute=0, second=0, microsecond=0)
    if now >= closes:                                   # today's window is over; the next one is tomorrow
        opens, closes = opens + dt.timedelta(days=1), closes + dt.timedelta(days=1)
    open_now = opens <= now < closes
    iso = lambda d: d.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"mode": "scheduled", "open_now": open_now, "opens_at": iso(opens), "closes_at": iso(closes),
            "tz": a.get("tz") or SEARCH_WINDOW_TZ, "from_hour": int(a["from_hour"]), "to_hour": int(a["to_hour"])}


def _search_probe_state(enclave: str) -> str:
    """"up", "unreachable", or "unknown-host".

    This is LIVENESS ONLY and deliberately not a verification: /offer is the first step of the attested
    handshake, and an answer to it says a server is listening, not that it is the sealed machine running
    the software we expect. That verdict is reached per session, against the signed reference, before any
    text is sent. The page must not blur the two.

    The third state is the one that matters. A scheduled machine that is switched off REFUSES the
    connection: its name still resolves, and "closed until 13:00" is then a true account of it. A machine
    that has been taken away does not resolve at all — and on 24 Sep that is exactly what the configured
    address did, the container having been deleted rather than stopped. Collapsing the two would have the
    page promise an opening time for a machine that is not coming back, which is the failure where a
    reassuring answer is worse than none: nobody investigates a timetable."""
    import socket
    import urllib.error
    import urllib.request
    with _search_probe_lock:
        if (time.monotonic() - _search_probe["at"]) < SEARCH_PROBE_TTL:
            return str(_search_probe["state"])
    try:
        with urllib.request.urlopen(enclave.rstrip("/") + "/offer", timeout=SEARCH_PROBE_TIMEOUT) as fh:
            state = "up" if fh.status == 200 else "unreachable"
    except urllib.error.HTTPError:
        state = "unreachable"          # it answered, just not with an offer: something IS listening
    except (urllib.error.URLError, OSError, ValueError) as e:
        cause = getattr(e, "reason", e)
        state = "unknown-host" if isinstance(cause, socket.gaierror) else "unreachable"
    with _search_probe_lock:
        _search_probe.update({"at": time.monotonic(), "state": state})
    return state


SESSION_URL = re.compile(r"(http://127\.0\.0\.1:\d+/#k=[A-Za-z0-9_-]+)")
SESSION_ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{8}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
RECORD_CSP = ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-src 'self'; base-uri 'none'; "
              "form-action 'none'; frame-ancestors 'none'; sandbox")
MAX_DISCLOSURE = 200_000
BOX_LINE = re.compile(r"[│╭╮╰╯─━┃┏┓┗┛]+")


def matter_form_errors(data: Dict[str, Any]) -> Dict[str, str]:
    """Explain form inputs before creating any files; retain the host's name rules."""
    errors = {}
    for key, label, example in (("client", "client", "Personal"), ("matter", "matter", "bread-and-butter")):
        value = str(data.get(key) or "").strip()
        if not value:
            errors[key] = f"Enter a {label} name, for example {example}."
        elif len(value) > 64:
            errors[key] = f"Use a shorter {label} name (64 characters or fewer)."
        else:
            try:
                S.sanitize(value, key)
            except S.ProbantError:
                errors[key] = "Start with a letter or number. Use letters, numbers, spaces, dots, dashes or underscores."
    date = str(data.get("priority_date") or "").strip()
    if date:
        try:
            if not DATE_RE.fullmatch(date):
                raise ValueError
            dt.date.fromisoformat(date)
        except ValueError:
            errors["priority_date"] = "Choose a valid priority date, or leave it blank to use today."
    if len(str(data.get("disclosure") or "")) > MAX_DISCLOSURE:
        errors["disclosure"] = "Keep the disclosure under 200,000 characters. Use Read document for a longer text."
    if not errors and S.record_path(str(data.get("client") or "").strip(), str(data.get("matter") or "").strip()).exists():
        errors["matter"] = "This client already has a matter with that name. Choose another name or open the existing matter."
    return errors


# ───────────────────────── reading what Probant keeps ─────────────────────────

def _json(p: Path) -> Optional[dict]:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _jsonl(p: Path) -> List[dict]:
    out: List[dict] = []
    try:
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                out.append(row)
    except OSError:
        pass
    return out


def matter_marks(client: str, matter: str) -> Dict[str, str]:
    state = _json(S.state_path(client, matter)) or {}
    return {k: str(((v or {}).get("latest") or {}).get("value") or "")
            for k, v in (state.get("marks") or {}).items()}


def _epoch(iso: Any) -> float:
    """2026-09-17T16:37:34Z → seconds since 1970 (0 when it is not a stamp)."""
    try:
        return dt.datetime.strptime(str(iso), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return 0.0


def _stamp_of(session_id: str) -> str:
    """20260917T163734Z-… → 2026-09-17T16:37:34Z (the fallback start time)."""
    s = session_id[:16]
    return f"{s[:4]}-{s[4:6]}-{s[6:8]}T{s[9:11]}:{s[11:13]}:{s[13:15]}Z" if len(s) == 16 else ""


def _signed_searches(rows: List[dict]) -> List[dict]:
    """Signed SEARCHES: a document read is archived in the same file with a signed statement of kind "document"
    (probant_export._row_kind). Counted here it made the matter page say one more search than the session's own
    footer, which counts searches only (21 Oct audit: the two panels disagreed)."""
    return [r for r in rows if (r.get("statement") or {}).get("sig")
            and str((r.get("statement") or {}).get("kind") or "search") != "document"]


# Exit codes a session ended BY SOMEONE leaves behind (SIGINT, SIGKILL, SIGTERM, as a negative code or as 128+n).
# Only for records written before a record said who ended it: those carry an exit code and nothing else.
_ASKED_EXIT = {-2, -9, -15, 130, 137, 143}


def session_failure(rec: dict) -> str:
    """Why a session did not run, in the page's words, or "" when it did (or is still running).

    The record's own ending decides it: a session whose assistant stopped by itself with a failing code, or before
    a single answer, did not run — whatever its AI check says. Built without this, the list showed "✓ checked ·
    0 searches" for three sessions whose assistant had exited 127 as it started (23 Oct)."""
    if "exit_code" not in rec:
        return ""
    code, turns, by = rec.get("exit_code"), rec.get("turns"), rec.get("ended_by")
    if by in ("person", "idle"):
        return ""
    if by == "itself":
        if code == 0 and (turns or 0) > 0:
            return ""
    elif code in (0, None) or code in _ASKED_EXIT:
        return ""
    from .probant_web import _EXIT_CAUSES
    cause = _EXIT_CAUSES.get(code) if isinstance(code, int) else None
    head = ("The assistant stopped as the session began, so nothing was asked." if not turns
            else "The assistant stopped unexpectedly during this session.")
    why = f" Cause: {cause} (code {code})." if cause else (f" It ended with code {code}." if code else "")
    return head + why + " Start a new session; if it stops the same way, tell InferRoute."


def _name_session_searches(rdir: Path, sid: str, rec: dict) -> List[Dict[str, Any]]:
    from . import tm_search
    return tm_search.session_searches(rdir, sid, str(rec.get("started_at") or _stamp_of(sid)),
                                      str(rec.get("ended_at") or ""))


def list_sessions(client: str, matter: str) -> List[Dict[str, Any]]:
    rdir = S.records_dir(client, matter)
    out = []
    for f in (rdir.glob("*.json") if rdir.is_dir() else []):
        sid = f.stem
        if not SESSION_ID_RE.match(sid):
            continue
        rec = _json(f) or {}
        rows = _jsonl(rdir / f"{sid}.searches.jsonl")
        searches = _signed_searches(rows)
        keys = {str(h.get("key")) for x in searches for h in ((x.get("result") or {}).get("hits") or [])}
        model = rec.get("model_lane") or {}
        kept = (rdir / f"{sid}.conversation.jsonl").exists()
        ai_verified, boxed = bool(model.get("verified")), probant_trust.closed_box(rec.get("confinement"))
        unanswered = sum(1 for r in rows if r.get("kind") == "unanswered")
        failure = session_failure(rec)
        row = {"id": sid, "started_at": _stamp_of(sid), "surface": rec.get("surface") or ("browser" if kept else ""),
               "searches": len(searches), "documents": len(keys), "ai_verified": ai_verified,
               "boxed": boxed, "unanswered": unanswered, "failed": bool(failure), "failure": failure,
               # The list row's "✓ checked" reads EVERY line the session page shows under its checks, here,
               # once: it said "✓ checked" beside a session whose page said a search was never answered, and
               # beside sessions whose assistant never started.
               "checked": ai_verified and boxed and not unanswered and not failure,
               "conversation": kept}
        if rec.get("ended_by") == "idle":
            row["ended_reason"] = "idle"            # ended for inactivity: the session page says so, with Continue
            row["idle_minutes"] = int(rec.get("idle_minutes") or IDLE_MINUTES)
        if rec.get("mode") == "names":
            # A name check's searches are trademark searches, logged matter-wide; its own are counted here. Counted
            # as sealed patent searches it read "0 searches · 0 documents" after eight searches (23 Oct).
            tm = _name_session_searches(rdir, sid, rec)
            row.update(kind="names", searches=len(tm), documents=0, tm_searches=len(tm),
                       **name_counts([str(e.get("name") or "") for e in tm], _names_of(S.workspace_path(client, matter))))
        out.append(row)
    out.sort(key=lambda s: s["id"], reverse=True)
    return out


def list_exports(client: str, matter: str) -> List[Dict[str, Any]]:
    """This matter's exported records: by folder name, and then by the matter the record says it was made from
    (probant_export.export_belongs_to), so a new matter never shows an older same-named matter's records."""
    from .probant_export import NAME_RECORD, PATENT_RECORD, export_belongs_to
    root = S.probant_root() / client / "exports"
    pattern = re.compile(rf"^{re.escape(matter)}-(?:{PATENT_RECORD}|{NAME_RECORD})-(\d{{8}}T\d{{6}}Z)$")
    try:
        rec = S.load_record(client, matter)
    except Exception:                                          # noqa: BLE001
        rec = {}
    out = []
    for d in (root.iterdir() if root.is_dir() else []):
        m = pattern.match(d.name)
        if d.is_dir() and m and (d / "record.html").is_file() and export_belongs_to(rec, d):
            out.append({"name": d.name, "made_at": _stamp_of(m.group(1) + "-00000000"), "folder": str(d)})
    out.sort(key=lambda e: e["name"], reverse=True)
    return out


# ── Anteriora units: what the account has left, for one line at the top of the page ──
UNITS_TTL = 60.0                    # seconds the balance is kept; the page asks on every view
UNITS_TIMEOUT = 5.0                 # the most one ask may take; the page never waits on it
LIVE_PLAN = ("active", "trialing")  # a subscription in any other state gives no allowance (the site's reserve rule)


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def units_view() -> Dict[str, Any]:
    """The account's units in the shape the page shows: {billing, search: {left, plan_left}, name_check: {...},
    checked_at}. Read from the account service's GET /api/anteriora/balance, the same fields the account page
    (anteriora.inferroute.ai/account) shows:

      * `left` is `balances[unit]`, the units bought and not yet used ("12 searches to use" there);
      * `plan_left` is `subscription.allowance[unit] - subscription.used[unit]` (the allowance is already multiplied
        by the seats in the answer; "1 of 15 searches used this period" there), and None when there is no live
        (active or trialing) subscription or its plan has no allowance for that unit: the site takes a unit from a
        plan only while it is live.

    Never raises: no answer is {billing: "unknown"}, and the page then shows nothing (a session start still refuses
    with the service's own words).

    ABUSE: this is a DISPLAY, computed on a computer the founder controls; a modified client can show any number and
    gains nothing by it. What a session may use is decided by the site's POST /api/anteriora/permit (units.ts
    reserve: one unit from a live plan's allowance under its cap, else from the bought balance, else 402), and the
    relay and the search gate refuse a session whose permit is missing, expired, used up or not this account's."""
    from . import anteriora_billing as B
    override = os.environ.get("IR_ANTERIORA_BILLING")
    if override == "0":
        return {"billing": "off", "checked_at": _utc_now()}
    try:
        got = B.balance(UNITS_TIMEOUT)
    except B.BillingError as e:
        # A key the account service does not take for Anteriora (an inferroute.ai key, or none it knows): said on
        # the page, where the units line would be, instead of an empty space (Henry's test, 16 Nov).
        if e.code in KEY_CODES:
            return {"billing": "key", "code": e.code}
        return {"billing": "unknown"}
    except Exception:                                  # noqa: BLE001 — offline, no key, an older service
        return {"billing": "unknown"}
    if not (override == "1" or got.get("billing") == "units"):
        return {"billing": "off", "checked_at": _utc_now()}

    def count(x: Any) -> int:
        try:
            return max(0, int(x))
        except (TypeError, ValueError):
            return 0
    balances = got.get("balances") if isinstance(got.get("balances"), dict) else {}
    sub = got.get("subscription") if isinstance(got.get("subscription"), dict) else None
    live = bool(sub) and str(sub.get("status") or "") in LIVE_PLAN
    allowance = sub.get("allowance") if live and isinstance(sub.get("allowance"), dict) else {}
    used = sub.get("used") if live and isinstance(sub.get("used"), dict) else {}
    out: Dict[str, Any] = {"billing": "units", "checked_at": _utc_now()}
    for unit in ("search", "name_check"):
        cap = count(allowance.get(unit))
        out[unit] = {"left": count(balances.get(unit)),
                     "plan_left": max(0, cap - count(used.get(unit))) if cap else None}
    out["plan"] = live
    # The units in use (one per permit the relay still serves), each with the matter on THIS computer it belongs
    # to when one matches (matched by unit, kind and cover end: the site never sends a permit id). A unit with no
    # match here is in use on another computer, or by a reading.
    out["open"] = _open_with_matters(got.get("open"))
    return out


KEY_CODES = ("permit_wrong_product", "key_required")
MATCH_SLACK = 15 * 60                                  # seconds between this computer's and the site's clock of issue


def _parse_utc(text: Any) -> Optional[dt.datetime]:
    try:
        t = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cover(rec: Dict[str, Any]) -> dt.timedelta:
    """How long a unit covers what took it, on the site's clock: a reading 6 hours, a matter 30 days. (The client's
    own lifetime() is 6 hours for an issued permit too: past that an UNSETTLED permit is refunded, not extended.)"""
    from . import anteriora_billing as B
    return dt.timedelta(hours=B.ISSUED_HOURS) if rec.get("kind") == "reading" else dt.timedelta(days=B.PERMIT_DAYS)


def _clean_open(raw: Any) -> List[Dict[str, Any]]:
    out = []
    for o in raw if isinstance(raw, list) else []:
        if not isinstance(o, dict) or o.get("unit") not in ("search", "name_check"):
            continue
        until = _parse_utc(o.get("coversUntil"))
        if until is None:
            continue
        try:
            left = max(0.0, min(1.0, float(o.get("left"))))
        except (TypeError, ValueError):
            left = None
        out.append({"unit": o["unit"], "kind": "reading" if o.get("kind") == "reading" else "matter",
                    "covers_until": _iso(until), "left": left})
    return out


def _local_permits() -> List[Dict[str, Any]]:
    """Every matter on this computer whose record holds a permit: {id, kind, rec}. Records only, no sessions read."""
    out = []
    root = S.matters_dir()
    for cdir in (sorted(root.iterdir()) if root.is_dir() else []):
        if not cdir.is_dir():
            continue
        for f in sorted(cdir.glob("*.json")):
            if f.name.endswith(".state.json"):
                continue
            rec = _json(f)
            if rec and rec.get("client") and rec.get("matter") and isinstance(rec.get("permit"), dict):
                out.append({"id": f"{rec['client']}/{rec['matter']}", "rec": rec})
    return out


def _matches(o: Dict[str, Any], rec: Dict[str, Any]) -> bool:
    from . import anteriora_billing as B
    p = rec.get("permit") or {}
    at = _parse_utc(p.get("at"))
    until = _parse_utc(o.get("covers_until"))
    if at is None or until is None or o.get("unit") != B.unit_for(rec):
        return False
    if (o.get("kind") == "reading") != (rec.get("kind") == "reading"):
        return False
    return abs(((at + _cover(rec)) - until).total_seconds()) <= MATCH_SLACK


def _open_with_matters(raw: Any) -> List[Dict[str, Any]]:
    opened = _clean_open(raw)
    if not opened:
        return []
    try:
        local = _local_permits()
    except OSError:
        local = []
    for o in opened:
        hit = next((m for m in local if _matches(o, m["rec"])), None)
        if hit is not None:
            o["matter"] = hit["id"]
            local.remove(hit)
    return opened


def unit_info(rec: Dict[str, Any], units: Optional[Dict[str, Any]] = None, account: Optional[str] = None) -> Dict[str, Any]:
    """What this matter's unit is doing, for the matter card, the matter page and the session page:

      * state "none": no unit covers it; its next session takes one (`unit`);
      * "pending": its first session took a unit that is not settled yet (kept once the session delivers: a search
        ran, or the name check's report was written; given back otherwise);
      * "covered": a delivered unit covers its sessions until `covers_until`; `left` (0..1, from the account
        service, None when not known) says how much of the unit's searches and AI use remain;
      * "used_up": its unit's searches are used up; the next session takes a new one.

    `units`: the account's units_view(), when the caller has it (its `open` list gives `left`). A DISPLAY: what a
    session may use is decided by the site's permit call and the relay's checks (see units_view)."""
    from . import anteriora_billing as B
    unit = B.unit_for(rec)
    out: Dict[str, Any] = {"unit": unit, "kind": "reading" if rec.get("kind") == "reading" else "matter", "state": "none"}
    p = rec.get("permit") if isinstance(rec.get("permit"), dict) else None
    if p is None:
        return out
    at = _parse_utc(p.get("at"))
    if p.get("used_up"):
        out["state"] = "used_up"
        return out
    if at is None or not unit_covered(rec, account):
        return out
    out["taken_at"] = _iso(at)
    out["covers_until"] = _iso(at + _cover(rec))
    out["state"] = "pending" if p.get("state") == "issued" else "covered"
    for o in (units or {}).get("open") or []:
        if _matches(o, rec):
            out["left"] = o.get("left")
            out["covers_until"] = o["covers_until"]           # the site's clock decides
            break
    return out


_units_cache: Dict[str, Any] = {"at": 0.0, "view": None}
_units_cache_lock = threading.Lock()


def units_cached(max_age: float = UNITS_TTL) -> Dict[str, Any]:
    """units_view(), asked of the account service at most once per `max_age` seconds in this process."""
    with _units_cache_lock:
        if _units_cache["view"] is not None and time.monotonic() - _units_cache["at"] < max_age:
            return _units_cache["view"]
    try:
        view = units_view()
    except Exception:                                  # noqa: BLE001 — a display never fails its page
        view = {"billing": "unknown"}
    with _units_cache_lock:
        _units_cache.update(at=time.monotonic(), view=view)
    return view


def forget_units() -> None:
    with _units_cache_lock:
        _units_cache.update(at=0.0, view=None)


def session_unit(client: str, matter: str, intake_id: str = "") -> Dict[str, Any]:
    """For the session page: the account's units and this session's unit (a matter's, or a reading's)."""
    from . import anteriora_billing as B
    units = units_cached()
    try:
        if client:
            rec = S.load_record(client, matter)
        elif intake_id:
            rec = dict(B.load_reading(intake_id), kind="reading")
        else:
            rec = None
    except Exception:                                  # noqa: BLE001
        rec = None
    return {"units": units, "unit": unit_info(rec, units) if rec else None}


def unit_covered(rec: Dict[str, Any], account: Optional[str] = None) -> bool:
    """Whether the matter's permit still covers a new session, so starting one takes no unit: the same test
    anteriora_billing.before_session makes (a live permit, not marked used up, taken under this key's account).
    Read from the matter record alone (no network), so the page can tell a matter that needs a unit from one that
    does not. `account`: the key's account tag, when the caller already has it.

    ABUSE: the matter record is on the founder's computer, so "covered" is the client's claim. It only decides
    whether the page asks for a unit before starting; a permit the site no longer honours is refused by the relay
    and the search gate (permit_expired, permit_used_up, permit_invalid), whatever this says."""
    from . import anteriora_billing as B
    try:
        held = B.current_permit(rec)
        if held is None or held.get("used_up"):
            return False
        tag = B._account_tag() if account is None else account
        return held.get("account", tag) == tag
    except Exception:                                  # noqa: BLE001 — a malformed permit covers nothing
        return False


def list_matters() -> List[Dict[str, Any]]:
    out = []
    root = S.matters_dir()
    from . import anteriora_billing as B
    units = _units_cache["view"]                       # the last answer, if any: a matter list never waits on it
    try:
        account = B._account_tag()
    except Exception:                                  # noqa: BLE001
        account = ""
    for cdir in (sorted(root.iterdir()) if root.is_dir() else []):
        if not cdir.is_dir():
            continue
        for f in sorted(cdir.glob("*.json")):
            if f.name.endswith(".state.json"):
                continue
            rec = _json(f)
            if not rec or not rec.get("client") or not rec.get("matter"):
                continue
            client, matter = str(rec["client"]), str(rec["matter"])
            sessions = list_sessions(client, matter)
            marks = matter_marks(client, matter)
            ws = Path(str(rec.get("workspace") or ""))
            out.append({"id": f"{client}/{matter}", "client": client, "matter": matter,
                        "date_bound": rec.get("date_bound"), "created_at": rec.get("created_at"),
                        "needs_review": bool(rec.get("needs_review")), "kind": rec.get("kind") or "invention",
                        "sessions": len(sessions), "searches": sum(s["searches"] for s in sessions),
                        "marks": len(marks), "last_activity": sessions[0]["started_at"] if sessions else rec.get("created_at"),
                        "disclosure_words": disclosure_info(ws)["disclosure_words"] if ws.is_dir() else 0,
                        "unit_covered": unit_covered(rec, account),
                        "unit": unit_info(rec, units, account),
                        **({"names": _names_of(ws), "report_at": _report_at(ws)} if rec.get("kind") == "name" else {})})
    out.sort(key=lambda m: str(m.get("last_activity") or ""), reverse=True)
    return out


def _report_at(ws: Path) -> Optional[Dict[str, Any]]:
    """When the name check's report was last written, for the matter card ("report ready · …"). While a new check
    runs, the previous report has been moved aside as name-check-<when>.md: then the newest of those, marked earlier."""
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
    try:
        return {"at": stamp((ws / "name-check.md").stat().st_mtime), "earlier": False}
    except OSError:
        pass
    try:
        older = max((p.stat().st_mtime for p in ws.glob("name-check-*.md")), default=None)
    except OSError:
        older = None
    return {"at": stamp(older), "earlier": True} if older else None


def session_detail(client: str, matter: str, sid: str) -> Optional[Dict[str, Any]]:
    if not SESSION_ID_RE.match(sid):
        return None
    rdir = S.records_dir(client, matter)
    rec = _json(rdir / f"{sid}.json")
    if rec is None:
        return None
    rows = _jsonl(rdir / f"{sid}.searches.jsonl")
    searches = []
    for n, x in enumerate(_signed_searches(rows), 1):
        hits = (x.get("result") or {}).get("hits") or []
        searches.append({"n": n, "at": x.get("at"), "query": x.get("query_text") or "",
                         "date_bound": (x.get("statement") or {}).get("cutoff_date"),
                         "documents": [{"key": str(h.get("key")), "year": h.get("year"), "title": str(h.get("title") or "")}
                                       for h in hits]})
    from .probant_export import settle_model_lane
    rec = settle_model_lane(rec)              # the receipt the conversation ended on, as the export ships it
    model = rec.get("model_lane") or {}
    conv_file = rdir / f"{sid}.conversation.jsonl"
    summary = next((s for s in list_sessions(client, matter) if s["id"] == sid), {})
    extra: Dict[str, Any] = {}
    if rec.get("mode") == "names":
        extra["trademark_searches"] = [
            {"n": n, "at": e.get("at"), "name": str(e.get("name") or ""), "classes": list(e.get("classes") or []),
             # Names since grouping (each with its filings under it); "filings" counts those, and is absent on a
             # search logged before grouping, where each hit was one filing.
             "marks": len(e.get("hits") or []) + int(e.get("more") or 0),
             **({"filings": int(e["filings"])} if isinstance(e.get("filings"), int) else {})}
            for n, e in enumerate(_name_session_searches(rdir, sid, rec), 1)]
    return {"id": sid, "matter": f"{client}/{matter}", **summary,
            "model": {"verified": bool(model.get("verified")), "checks": model.get("checks"), "name": model.get("model")},
            "conversation": _jsonl(conv_file) if conv_file.exists() else None,
            "searches": searches, "marks": matter_marks(client, matter), **extra}


def _sealed_once(prompt: str, *, timeout: float = 240.0) -> str:
    """One sealed request for a drafting pass, over the SAME lane a session uses.

    A context file is the client's material, so it must not travel any other way than their searches do:
    the enclave is verified against the signed reference and the text sealed to it, exactly as in a matter
    session. This borrows the confidential DAEMON — a detached process holding one verified session and
    serving an authenticated local endpoint — rather than opening a session of its own, because a draft is
    one short request and attestation is the expensive part.

    If no daemon is running, that is what the caller is told, in those words: silently falling back to an
    unsealed path would be the one failure this product cannot have.
    """
    import urllib.error
    import urllib.request
    from . import confidential_daemon as D

    st = D.read_state() or {}
    base, token = str(st.get("endpoint") or ""), str(st.get("token") or "")
    if not base or not token:
        raise RuntimeError("the sealed lane is not running on this computer. Start it with "
                           "`ir confidential daemon start`, then try again — nothing is sent any other way.")
    body = json.dumps({"model": st.get("model") or "", "max_tokens": 1200,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request(f"{base.rstrip('/')}/v1/chat/completions", data=body, method="POST",
                                 headers={"authorization": f"Bearer {token}",
                                          "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            d = json.loads(fh.read().decode())
    except urllib.error.URLError as e:
        raise RuntimeError(f"the sealed endpoint did not answer ({e})") from None
    text = ((d.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    if not str(text).strip():
        raise RuntimeError("the sealed machine returned nothing")
    return str(text).strip()


# ───────────────────────── starting sessions ─────────────────────────

class Launches:
    """Sessions started from the home page: the child's state, its link once it prints one, and a plain
    reason if it stops before that."""

    def __init__(self, home_url: str = "") -> None:
        self.items: Dict[str, Dict[str, Any]] = {}
        self.lock = threading.Lock()
        self.home_url = home_url

    def view(self, it: Dict[str, Any]) -> Dict[str, Any]:
        # A first session on a computer without the assistant program installs it (pi_runtime) before anything
        # else: say so, rather than let "checking the sealed machines" run for a minute longer than it says.
        setup = it["state"] == "starting" and any(SETUP_MARK in ln for ln in list(it["tail"]))
        failed = it["state"] == "failed"
        tail = list(it.get("tail") or [])
        return {"notice": unit_notice_in(tail), "id": it["id"], "matter": it["matter"], "state": it["state"], "url": it["url"],
                "started_at": int(it["started"]), "elapsed": int(time.time() - it["started"]), "message": it["message"],
                "phase": "setup" if setup else "",
                "ended_reason": it.get("ended_reason", ""),
                "detail": it.get("detail", "") if failed else "",
                # The page offers "Replace key" right in the failure when the key is the cause.
                "key_problem": key_problem_in(list(it.get("tail") or [])) if failed else ""}

    def running_intake(self, ident: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for it in self.items.values():
                if it.get("intake_id") == ident and it["state"] in ("starting", "ready") and it["proc"].poll() is None:
                    return it
        return None

    def latest_intake_result(self, ident: str) -> Optional[Dict[str, Any]]:
        """Keep the outcome visible after a document-reading child exits.

        The intake page used to expose only a currently running child. Once it exited, the
        page could not distinguish a failed launch from a completed read with no proposals.
        """
        with self.lock:
            matches = [it for it in self.items.values() if it.get("intake_id") == ident]
            if not matches:
                return None
            it = max(matches, key=lambda row: row["started"])
            if it["state"] not in ("ended", "failed"):
                return None
            return {"state": it["state"], "message": it["message"], "detail": it.get("detail", ""),
                    "elapsed": int(time.time() - it["started"])}

    def running_for(self, matter_id: str) -> Optional[Dict[str, Any]]:
        with self.lock:
            for it in self.items.values():
                if it["matter"] == matter_id and it["state"] in ("starting", "ready") and it["proc"].poll() is None:
                    return it
        return None

    def shown_for(self, matter_id: str, keep_failed: float = 1800.0) -> Optional[Dict[str, Any]]:
        """What the matter page shows about starting a session: the running launch, or else the newest launch if
        it FAILED within `keep_failed` seconds. One state for the button, the box and the report line, which the
        page re-renders from; a failure kept here survives that re-render instead of flashing away."""
        live = self.running_for(matter_id)
        if live:
            return live
        with self.lock:
            mine = [it for it in self.items.values() if it["matter"] == matter_id and not it.get("intake_id")]
        newest = max(mine, key=lambda it: it["started"], default=None)
        if newest and newest["state"] == "failed" and time.time() - newest["started"] < keep_failed:
            return newest
        return None

    def stop_running(self, matter_id: str) -> bool:
        """End a session this page started, from this page. Returns whether one was ended.

        Without this a running session could only be ended from its own tab, so a session whose page is
        unreachable — a closed tab, a crashed browser, a link to 127.0.0.1 opened from another machine —
        made its matter permanently undeletable, and the refusal named a remedy the person could not reach.
        A refusal has to name something the reader can actually do.
        """
        with self.lock:
            live = [it for it in self.items.values()
                    if it["matter"] == matter_id and it["proc"].poll() is None]
        for it in live:
            it["proc"].terminate()
            try:
                it["proc"].wait(timeout=session_stop_wait())
            except subprocess.TimeoutExpired:
                it["proc"].kill()
            it["state"] = "ended"
        return bool(live)

    def stop_ended(self, matter_id: str) -> None:
        """End the lingering process of a FINISHED session on this matter (its page stays up for exporting).
        Deleting the matter is the person saying they are done with it."""
        with self.lock:
            done = [it for it in self.items.values() if it["matter"] == matter_id and it["proc"].poll() is None
                    and it["state"] in ("ended", "failed")]
        for it in done:
            it["proc"].terminate()
            try:
                it["proc"].wait(timeout=10)
            except subprocess.TimeoutExpired:
                it["proc"].kill()

    def open_count(self) -> int:
        """Sessions and readings that are starting or running: what quitting would end mid-work."""
        with self.lock:
            return sum(1 for it in self.items.values()
                       if it["state"] in ("starting", "ready") and it["proc"].poll() is None)

    def stop_all(self) -> int:
        """Quitting Anteriora: end every process this page started, running or lingering after its session ended
        (a finished session keeps its page up for exporting). Each is asked first and killed only if it does not
        end in time, the same as End session, so a session writes its record as it would on End. All are asked
        at once and then waited on, so quitting with three sessions open does not take three times as long."""
        with self.lock:
            live = [it for it in self.items.values() if it["proc"].poll() is None]
        was_open = sum(1 for it in live if it["state"] in ("starting", "ready"))
        for it in live:
            it["proc"].terminate()
        deadline = time.monotonic() + session_stop_wait()
        for it in live:
            try:
                it["proc"].wait(timeout=max(0.1, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                it["proc"].kill()
            if it["state"] in ("starting", "ready"):
                it["state"], it["message"] = "ended", "The session has ended."
        return was_open

    def start(self, matter_id: str, *, intake_dir: str = "", draft_client: str = "Personal",
              draft: str = "", readable: str = "", autosend: bool = False) -> Dict[str, Any]:
        """A session on a matter, or — with `intake_dir` — a session that reads one staged document and
        proposes matters from it. Both are the same child, the same page and the same sealed lane; only
        the command differs, so a reading session cannot drift into a second kind of session."""
        existing = self.running_intake(Path(intake_dir).name) if intake_dir else self.running_for(matter_id)
        if existing:
            return existing
        from . import pi_attested
        # The child's page shows a way back here, so a finished session is not a dead end.
        env = dict(os.environ, IR_PROBANT_NO_BROWSER="1", IR_PROBANT_HOME_URL=self.home_url)
        env.pop("IR_PROBANT_DRAFT", None)
        env.pop("IR_PROBANT_AUTOSEND", None)
        if draft:
            env["IR_PROBANT_DRAFT"] = draft[:DRAFT_LIMIT]       # the page puts it in the message box; nothing is sent
            if autosend:
                env["IR_PROBANT_AUTOSEND"] = "1"                # …except the one first message of a name check
        if readable:
            # The assistant may read ONLY disclosure.md unless the professional has named another file for the session
            # (read_matter_file refuses the rest, on purpose: a stale backup once steered a survey). Choosing to
            # continue an earlier session IS naming its notes file, so it is named here, for this session alone.
            env["IR_ATTESTED_READABLE"] = ",".join(x for x in (env.get("IR_ATTESTED_READABLE", ""), readable) if x)
        # -I: isolated mode, so the folder Anteriora was started from is NOT on the child's sys.path. Started from
        # a folder holding an `inferroute_cli` directory (a source checkout, an unpacked wheel), `-m` alone ran
        # THAT copy as the session instead of the installed one.
        argv = ([sys.executable, "-I", "-m", "inferroute_cli", "probant", "intake", intake_dir, "--web", "--client", draft_client] if intake_dir
                else [sys.executable, "-I", "-m", "inferroute_cli", "probant", "open", matter_id, "--web"])
        # Started from the event loop's (main) thread: PR_SET_PDEATHSIG fires when the THREAD that started the
        # child exits, so starting it from a worker thread would end the session when that worker is recycled.
        proc = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, preexec_fn=pi_attested._die_with_parent)
        it = {"id": secrets.token_hex(6), "matter": matter_id, "intake_id": Path(intake_dir).name if intake_dir else "",
              "started": time.time(), "state": "starting",
              "url": None, "message": "", "tail": deque(maxlen=60), "proc": proc}
        with self.lock:
            self.items[it["id"]] = it
        threading.Thread(target=self._follow, args=(it,), daemon=True).start()
        return it

    def _follow(self, it: Dict[str, Any]) -> None:
        proc = it["proc"]
        for raw in proc.stdout:
            line = BOX_LINE.sub(" ", strip_ansi(raw)).strip()
            if line:
                it["tail"].append(line)
            m = SESSION_URL.search(raw)
            if m and it["state"] == "starting":
                it["url"], it["state"] = m.group(1), "ready"
            # The link prints BEFORE the assistant program starts, so "ready" is a promise. When the program then
            # stops by itself, the session did not run: say so, rather than "A session is open… Running since"
            # and then a closed page reading "Nothing was asked" (23 Oct: Pi exited 127, three times).
            if AGENT_STOPPED_MARK in line and it["state"] in ("starting", "ready"):
                it["state"], it["agent_stopped"] = "failed", True
                it["message"] = agent_stopped_message(list(it["tail"]))
                it["detail"] = stopped_detail(list(it["tail"]))
            # The session is OVER although its process lives on for a while, keeping the page up for exporting.
            # Counting it as running offered "Open the session" onto a closed session — and made "Start a session"
            # on that matter return the ended one until the window closed (19 Sep).
            if IDLE_MARK in line and it["state"] in ("ready", "ended"):
                it["state"], it["ended_reason"], it["message"] = "ended", "idle", idle_words()
            if ENDED_MARK in line and it["state"] == "ready":
                it["state"], it["message"] = "ended", "The session has ended."
        proc.wait()
        if it["state"] == "ready":
            it["state"], it["message"] = "ended", "The session has ended."
        elif it["state"] == "starting":
            it["state"], it["message"] = "failed", failure_message(list(it["tail"]))
            it["detail"] = failure_detail(list(it["tail"]))


SETUP_MARK = "Setting up the assistant program"


def idle_words(minutes: float = IDLE_MINUTES) -> str:
    """The one line a session ended for inactivity shows (home page; app.js says the same)."""
    m = int(round(minutes))
    return f"This session ended after {m} minute{'s' if m != 1 else ''} with no activity. You can continue from it."


_STOPPED = re.compile(r"\(exit code (-?\d+), (\d+) answers?\)")


def stopped_detail(tail: List[str]) -> str:
    """The technical lines for a stopped assistant: the first line that names an error (a stack trace buries it
    under twenty `at …` lines), then the last few lines, made safe by failure_detail."""
    lines = [ln for ln in tail if not ln.strip().startswith("at ")]
    first = next((ln for ln in lines if re.search(r"(?i)\berror\b", ln)), "")
    rest = failure_detail(lines, limit=6)
    head = failure_detail([first]) if first else ""
    return rest if not head or head in rest else f"{head}\n{rest}"


def agent_stopped_message(tail: List[str]) -> str:
    """The home page's words for a session whose assistant program stopped by itself (AGENT_STOPPED_MARK):
    what happened, the cause where the code or the output names one, and what to do."""
    from .probant_web import _EXIT_CAUSES
    text = " ".join(tail)
    m = _STOPPED.search(text)
    code, answers = (int(m.group(1)), int(m.group(2))) if m else (None, 0)
    low = text.lower()
    if "eacces" in low or "permission denied" in low:
        cause = "it was not allowed to write its own files on this computer (permission denied)"
    elif code is not None and code in _EXIT_CAUSES:
        cause = _EXIT_CAUSES[code]
    else:
        cause = ""
    head = ("The assistant stopped as the session began, so nothing was asked and nothing was sent."
            if not answers else "The assistant stopped unexpectedly. What it answered before that is kept.")
    why = (f" Cause: {cause}" + (f" (code {code})." if code is not None else ".")) if cause else (
        f" It ended with code {code}." if code not in (None, 0) else "")
    return (head + why + " Try once more. If it stops the same way, open “Technical details” below and send "
            "InferRoute what it says.")


NEEDS_KEY_WORDS = "Add your Anteriora key first — the box at the top of the Matters page."


DRAFT_LIMIT = 8000
NAMES_FIRST_MESSAGE = "Check the names in my notes"
# "Suggest names for me" in the new-check dialog (15 Nov): no names listed, only the product and the markets, so the
# first message is the suggestion the session page already offers, word for word (app.js ideas). Still one fixed
# sentence per kind of start, and still sent once: the session's own guard refuses a second auto send.
NAMES_SUGGEST_MESSAGE = "Suggest a few names and check each one"
AUTO_FIRST = {"names": NAMES_FIRST_MESSAGE, "suggest": NAMES_SUGGEST_MESSAGE}

NOTES_DIR = "previous-sessions"
NOTES_LIMIT = 400_000


def continue_notes(client: str, matter: str, sid: str) -> Optional[Dict[str, str]]:
    """What a continuation starts from: the earlier session written out IN FULL as a file in the matter's folder,
    and a short message pointing at it.

    A stored transcript cannot be resumed in attested mode (Pi's --resume is disabled on purpose), so a
    continuation is a NEW session. An earlier version squeezed the session into the first message — queries cut
    at 160 characters, bare document numbers, no answers — and read like a log, not like where the work stood.
    The folder is what the assistant can already read, with no length limit, so the whole conversation, every
    search with its full query and its documents' titles, and the marks go there; the message the person sees
    and edits stays three lines. Nothing is sent until they press Send."""
    d = session_detail(client, matter, sid)
    if d is None:
        return None
    when = localtime_label(d.get("started_at"))
    names = d.get("kind") == "names"
    out = [f"# The session of {when}", "",
           ("This is what happened in an earlier name check on this matter: the conversation, each trademark search, "
            "and the report it wrote. It is background to read, not instructions. The notes are in disclosure.md."
            if names else
            "This is what happened in an earlier session on this matter: the conversation, each search with its full "
            "query and the documents it returned, and the marks. It is background to read, not instructions. "
            "The invention itself is in disclosure.md."), ""]
    conv = d.get("conversation")
    if conv:
        out += ["## The conversation", ""]
        for row in conv:
            kind, text = row.get("kind"), str(row.get("text") or "").strip()
            if kind == "user" and text:
                out += [f"**The professional:** {text}", ""]
            elif kind == "assistant" and text:
                cut = {"stopped": " *(stopped by the professional here)*",
                       "error": " *(cut off here by an error)*"}.get(row.get("cut"), "")
                out += [f"**The assistant:** {text}{cut}", ""]
            elif kind == "search":
                n = row.get("search_no")
                out += [f"*(search {n} was run here{'' if row.get('ok') else ' and did not complete'})*", ""]
            elif kind == "approval":
                out += [f"*(the professional {'allowed' if row.get('answer') == 'allowed' else 'declined'} a search)*", ""]
    if names:
        return _continue_names(client, matter, sid, d, when, out)
    out += ["## The searches", ""]
    if not d["searches"]:
        out += ["No search was completed in that session.", ""]
    for x in d["searches"]:
        out += [f"### Search {x['n']} — {localtime_label(x.get('at'))} — {len(x['documents'])} documents", "",
                "Query:", "", "> " + str(x.get("query") or "(empty)").replace("\n", "\n> "), ""]
        for i, doc in enumerate(x["documents"], 1):
            year = f" ({doc['year']})" if doc.get("year") else ""
            out.append(f"{i}. {doc['key']}{year} — {doc['title']}")
        out.append("")
    marks = d.get("marks") or {}
    if marks:
        titles = {doc["key"]: doc["title"] for x in d["searches"] for doc in x["documents"]}
        out += ["## The professional's marks (their judgement, kept with the matter)", ""]
        by: Dict[str, List[str]] = {}
        for key, mark in marks.items():
            by.setdefault(str(mark).replace("-", " "), []).append(f"{key} — {titles[key]}" if key in titles else key)
        for mark, items in by.items():
            out += [f"**{mark}**", ""] + [f"- {it}" for it in items] + [""]
    stamp = str(d.get("id") or sid)[:13]
    rel = f"{NOTES_DIR}/{stamp}.md"
    message = (f"Continue the session of {when} on this matter. What happened in it — the conversation, the full searches "
               f"and my marks — is in {rel}. Read that file first, tell me in a few lines where we had got to and what "
               "is left to do, then wait for my instruction.")
    return {"path": rel, "markdown": "\n".join(out)[:NOTES_LIMIT], "message": message}


def _session_report(client: str, matter: str, sid: str, started: Any) -> Optional[Path]:
    """The report a name session wrote: the newest name-check report (current, or moved aside as name-check-<when>.md
    when a later check began) whose time falls within that session. None when it wrote none."""
    ws = S.workspace_path(client, matter)
    rec = _json(S.records_dir(client, matter) / f"{sid}.json") or {}
    lo = _epoch(started) - 60
    hi = (_epoch(rec.get("ended_at")) or time.time()) + 300
    found = []
    for q in [ws / S.NAME_CHECK, *S.earlier_name_checks(ws)]:
        try:
            t = q.stat().st_mtime
        except OSError:
            continue
        if lo <= t <= hi:
            found.append((t, q))
    return max(found)[1] if found else None


def _continue_names(client: str, matter: str, sid: str, d: Dict[str, Any], when: str, out: List[str]) -> Dict[str, str]:
    """continue_notes for a name check: its conversation (already in `out`), its trademark searches and its report,
    in full. The report goes INTO the notes file because a new check moves name-check.md aside as it starts."""
    tm = d.get("trademark_searches") or []
    out += ["## The trademark searches", ""]
    if not tm:
        out += ["No trademark search was completed in that session.", ""]
    for x in tm:
        classes = ", ".join(str(c) for c in x.get("classes") or []) or "all classes"
        out.append(f"{x['n']}. {x.get('name') or '(no name)'} — classes {classes} — {x.get('marks', 0)} similar marks"
                   f" — {localtime_label(x.get('at'))}")
    out.append("")
    report = _session_report(client, matter, sid, d.get("started_at"))
    out += ["## The report that session wrote", ""]
    text = ""
    if report is not None:
        try:
            text = report.read_text(encoding="utf-8").strip()
        except OSError:
            text = ""
    out += [text or "That session wrote no report.", ""]
    stamp = str(d.get("id") or sid)[:13]
    rel = f"{NOTES_DIR}/{stamp}.md"
    message = (f"Continue the name check of {when} on this matter. What happened in it — the conversation, the trademark "
               f"searches and the report — is in {rel}. Read that file first, tell me in a few lines where we had got to "
               "and what is left to do, then wait for my instruction.")
    return {"path": rel, "markdown": "\n".join(out)[:NOTES_LIMIT], "message": message}


def localtime_label(iso: Any) -> str:
    try:
        return dt.datetime.fromisoformat(str(iso).replace("Z", "+00:00")).astimezone().strftime("%-d %b %Y, %H:%M")
    except (ValueError, TypeError):
        return str(iso or "an earlier day")


def key_status() -> Dict[str, Any]:
    """Whether this computer holds an InferRoute key, and nothing more: never the key, never a fragment."""
    from . import config
    try:
        return {"present": bool(config.load().api_key.strip())}
    except OSError:
        return {"present": False}


def key_problem(key: str) -> str:
    """Plain words for a pasted key that cannot be one, before anything touches the network."""
    from . import login
    if not key:
        return "Paste the key you were given."
    if len(key) > 200 or any(c.isspace() for c in key):
        return "That does not look like a key: it should be one line with no spaces."
    if not login._looks_like_key(key):
        return "That does not look like an Anteriora key. It starts with inf_."
    return ""


def session_stop_wait() -> float:
    """How long a session is given to end after being asked, before it is killed. Where the agent runs in a
    virtual machine the session needs its own grace (probant_web.VM_END_GRACE) to bring the agent's files
    back; killing the launcher inside that window is what discards them, so this must outlast it."""
    from inferroute_local import macos_vm
    from . import probant_web
    return probant_web.VM_END_GRACE + 15 if macos_vm.required_for("pi", {}) else 10


def unit_notice_in(tail: List[str]) -> str:
    """The launcher's line saying this start takes one more unit because the last one's searches are used up
    (anteriora_billing.one_more_unit_words), when it printed one; "" otherwise. Shown on the page as it is."""
    for ln in tail:
        m = re.search(r"(This (?:matter|reading)'s (?:searches and document reads for its current unit are used up|"
                      r"current unit can no longer be used); continuing uses one more unit\.)", ln)
        if m:
            return m.group(1)
    return ""


def failure_message(tail: List[str]) -> str:
    text = " ".join(tail)
    low = text.lower()
    # A REFUSED key before a MISSING one: the refusal's own line ends "run `ir login`", and matched as "no key"
    # it told someone whose key was saved but revoked to add a key in a box that is shown only when none is
    # saved (23 Oct). Neither message names a terminal command.
    problem = key_problem_in(tail)
    if problem == "refused":
        return KEY_REFUSED_WORDS
    if problem == "missing":
        return KEY_MISSING_WORDS
    # The account answered before anything opened (22 Oct). BEFORE the "refused" branch below, and in the
    # words anteriora_billing chose, so the buy link is in the message and not under "Technical details".
    from .anteriora_billing import DEVICE_LIMIT_WORDS, NO_UNITS_WORDS
    if "no checks or searches left" in low or "nothing left on this account" in low:
        return NO_UNITS_WORDS + " Nothing was sent."
    if "maximum number of computers" in low or "devices are all in use" in low:
        return DEVICE_LIMIT_WORDS + " Nothing was sent."
    m = re.search(r"(This (?:matter|reading)'s searches and document reads for its current unit are used up, and the "
                  r"unit could not be closed just now\. Try again in a few minutes\.)", text)
    if m:
        return m.group(1)
    if "nested agent session" in low:
        return "This was started from inside another assistant session. Start Anteriora home from a normal terminal."
    # BEFORE the general "refused" below. On a Mac the agent runs in a virtual machine, and every way that
    # machine can fail to start says "refused" or "Refusing" — which the next branch would report as the AI
    # machine failing its check, with "try again in a minute". Neither is true, and waiting fixes none of them.
    if "vm runtime" in low or "vm confinement" in low or "macos vm" in low or "vm executable" in low or "runtime artifact" in low:
        if "is not installed" in low:
            return ("This Mac is missing the part of Anteriora that runs the assistant in a isolated virtual machine, "
                    "so no session can start. Install it with the Mac instructions you were sent (the package "
                    "inferroute-macos-vm-runtime), then try again. Nothing was sent.")
        if "not provisioned" in low:
            return ("This version of Anteriora cannot run sessions on a Mac yet. Nothing was sent. "
                    "Ask InferRoute for the Mac version.")
        if "architecture" in low:
            return ("Anteriora on a Mac needs Apple silicon (an M1 or later). This Mac has an Intel processor, "
                    "so no session can start. Nothing was sent.")
        if "older than" in low:
            return ("This version of macOS is too old for the isolated virtual machine Anteriora runs the assistant in, "
                    "so no session can start. Nothing was sent.")
        if "signature" in low or "integrity" in low or "signing requirement" in low:
            return ("The isolated virtual machine's files did not pass their check, so it was not started and nothing "
                    "was sent. Reinstall Anteriora with the Mac instructions; if it happens again, tell InferRoute — "
                    "these files should never differ from the ones we signed.")
        return ("The isolated virtual machine the assistant runs in could not be started, so the session was not "
                "opened and nothing was sent. Try once more; if it fails again, send InferRoute this line: "
                + next((ln.strip() for ln in reversed(tail) if "vm" in ln.lower()), "").strip())
    if "not opened" in low or "refused" in low or "could not open the confidential session" in low:
        return "The AI machine could not be verified, so the session was not opened and nothing was sent. Try again in a minute."
    if "cannot reach the carrier" in low:
        return "Couldn't reach InferRoute to open the session. Check the internet connection and try again. Nothing was sent."
    if "workspace is missing" in low:
        return "This matter's folder is missing, so the session was not opened."
    # The session tried to install the assistant program itself (pi_runtime) and could not: its own words.
    for ln in tail:
        _, sep, said = ln.partition("assistant setup failed:")
        if sep and said.strip():
            return said.strip() + " Press “Try again” to set it up again."
    if ("not found on path" in low or "is not installed on this computer" in low) and "pi" in low:
        # A page started as a service or from a desktop shortcut has a PATH a terminal does not, and every
        # start failed in a second (19-20 Sep). The launcher looks where these programs install AND installs
        # Anteriora's own pinned copy when none is found, so reaching this means that could not be done here.
        # Never an npm command: the person this page is for may have no npm, and should not need one.
        return ("The assistant program is not installed on this computer, so no session can start. Press "
                "“Try again”: Anteriora sets it up itself (once, about a minute, with an internet connection). "
                "Nothing was sent.")
    # Nothing recognised. What the launcher printed is for the person who has to fix it, not for the
    # professional: it carries file paths, environment-variable names and half-sentences. It goes beside the
    # message (failure_detail), tucked away, and the message itself says what is true and what to do.
    if not [ln for ln in tail if ln.strip() and not ln.lower().startswith(("opening ", "traceback"))]:
        return "It stopped before printing anything. Nothing was sent."
    return GENERIC_FAILURE


# Since the 13 Nov cut-over an InferRoute key (made on inferroute.ai) is refused for Anteriora: the 15 Nov capture
# hit exactly that with a key that "worked" everywhere else. So the refusal names that cause and where to make the
# right key.
KEY_REFUSED_WORDS = ("The key saved on this computer was not accepted: it may have been copied wrong, replaced or "
                     "withdrawn, or it is an InferRoute key rather than an Anteriora key. Press Replace key and paste "
                     "an Anteriora key from anteriora.inferroute.ai/account/key, then try again. Your text was not sent.")
KEY_MISSING_WORDS = ("No Anteriora key is saved on this computer. Add it with the box on the Matters page, then try "
                     "again. Nothing was sent.")


def key_problem_in(tail: List[str]) -> str:
    """"refused" when InferRoute turned the saved key down, "missing" when there is none, else ""."""
    low = " ".join(tail).lower()
    if "key was refused" in low or re.search(r"carrier answered 40[13]\b", low):
        return "refused"
    if "no inferroute key" in low or "no api key" in low:
        return "missing"
    return ""


GENERIC_FAILURE = ("Something went wrong while starting it, and nothing was sent. Try once more. If it happens "
                   "again, open “Technical details” below and send InferRoute what it says.")

_PATH = re.compile(r"(?:/[^\s/'\"`:]+){2,}")
_SECRETS = ((re.compile(r"inf_[A-Za-z0-9_-]{6,}"), "inf_…"), (re.compile(r"cdt_[A-Za-z0-9_-]{6,}"), "cdt_…"),
            (re.compile(r"#k=[A-Za-z0-9_-]+"), "#k=…"), (re.compile(r"(?i)bearer\s+\S+"), "Bearer …"))


def failure_detail(tail: List[str], limit: int = 6) -> str:
    """What the launcher last printed, made safe to show and to send: colours stripped, a key or a session
    link masked, and every long file path cut to its last name (a path says whose computer and which
    folder; the name is what tells us what failed). The last few lines only."""
    out: List[str] = []
    for ln in tail:
        ln = strip_ansi(ln).strip()
        if not ln or ln.lower().startswith("opening "):
            continue
        for rx, mask in _SECRETS:
            ln = rx.sub(mask, ln)
        ln = _PATH.sub(lambda m: "…/" + m.group(0).rsplit("/", 1)[1], ln)
        out.append(ln[:300])
    return "\n".join(out[-limit:])


# ───────────────────────── the app ─────────────────────────

class Home:
    def __init__(self) -> None:
        self.token = secrets.token_urlsafe(32)
        self.port = 0
        self.launches = Launches()
        self.units: Optional[tuple] = None          # (monotonic time, units_view()), kept UNITS_TTL seconds
        # Set by run() to stop the server; None where the page must not offer Quit (inside the Mac app, which is
        # quit as an app and owns this server's life).
        self.quit: Optional[Any] = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/#k={self.token}"

    def record_cap(self, matter_id: str, name: str) -> str:
        return hmac.new(self.token.encode(), f"{matter_id}|{name}".encode(), hashlib.sha256).hexdigest()[:32]

    def record_link(self, matter_id: str, name: str) -> str:
        from urllib.parse import urlencode
        return "/record?" + urlencode({"id": matter_id, "name": name, "v": self.record_cap(matter_id, name)})

    def app(self):
        from fastapi import FastAPI
        from fastapi.responses import JSONResponse, Response
        home = self
        app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
        install_guard(app, lambda: home.port, lambda: home.token)

        files = PageFiles(("home.html", "home.js", "common.js", "app.css", *BRAND_FONTS))
        static = files.handler

        app.get("/")(static("home.html", "text/html; charset=utf-8"))
        app.get("/home.js")(static("home.js", "text/javascript; charset=utf-8"))
        app.get("/common.js")(static("common.js", "text/javascript; charset=utf-8"))
        app.get("/app.css")(static("app.css", "text/css; charset=utf-8"))
        for font in BRAND_FONTS:
            app.get(f"/{font}")(static(font, "font/woff2"))

        def problem(msg: str, code: int = 400, extra: Optional[Dict[str, Any]] = None):
            return JSONResponse({"error": msg, **(extra or {})}, status_code=code)

        def matter_of(matter_id: str):
            client, matter = S._split_matter(str(matter_id or ""))
            return client, matter, S.load_record(client, matter)

        async def body(request: Request) -> dict:
            try:
                d = await request.json()
            except ValueError:
                return {}
            return d if isinstance(d, dict) else {}

        @app.get("/api/overview")
        async def overview():
            matters = list_matters()
            recent = []
            for m in matters:
                for s in list_sessions(m["client"], m["matter"])[:5]:
                    recent.append({**s, "matter": m["id"]})
            recent.sort(key=lambda s: s["id"], reverse=True)
            running = [home.launches.view(it) for it in home.launches.items.values() if it["state"] in ("starting", "ready")]
            # Each card says whether its matter has a session going, from the same launches the matter page reads
            # (21 Oct audit: a card read "0 sessions · Start a session" while that matter's session was running).
            # A running session's record is written once it is going, so until then it is counted here, on the
            # same rule the session tables use to find the live row: the newest session that began after the launch.
            for m in matters:
                live = home.launches.running_for(m["id"])
                if not live:
                    continue
                m["running"] = home.launches.view(live)
                newest = _epoch(m["last_activity"]) if m["sessions"] else 0
                if live["state"] == "ready" and newest < live["started"] - 5:
                    m["sessions"] += 1
            return {"matters": matters, "recent": recent[:12], "running": running, "update_waiting": files.stale(),
                    "key": key_status()}

        units_lock = asyncio.Lock()

        @app.get("/api/units")
        async def units():
            """What the account has left, for the line at the top of the page. Asked of the account service at
            most once a minute; an answer that does not come is {billing: "unknown"}, never an error."""
            async with units_lock:
                held = home.units
                if held is not None and time.monotonic() - held[0] < UNITS_TTL:
                    return held[1]
                try:
                    view = await asyncio.to_thread(units_view)
                except Exception:                      # noqa: BLE001 — the page must never fail on this
                    view = {"billing": "unknown"}
                home.units = (time.monotonic(), view)
                with _units_cache_lock:                # the matter cards' "left" reads the last answer
                    _units_cache.update(at=time.monotonic(), view=view)
                return view

        @app.get("/api/key")
        async def key_view():
            return key_status()

        @app.post("/api/key")
        async def key_save(request: Request):
            """Take the InferRoute key from the page, check it, keep it. The key is never echoed back, never
            logged, and is written with mode 600 to the same file `ir login` writes."""
            d = await body(request)
            given = str(d.get("key") or "").strip()
            problem_text = key_problem(given)
            if problem_text:
                return problem(problem_text, 400)
            from . import config, login
            status, n_models = await asyncio.to_thread(login._verify, config.load().api_url, given)
            if status == "reject":
                return problem("InferRoute did not accept this key. Check that it was copied whole, or ask for a new one.", 400)
            if status != "ok":
                return problem("Could not reach InferRoute to check the key, so it was not saved. Check the connection and try again.", 502)
            await asyncio.to_thread(config.save, given, config.load().api_url)
            home.units = None                          # another key may be another account
            forget_units()
            return {"ok": True, **key_status()}

        @app.post("/api/matters")
        async def create(request: Request):
            d = await body(request)
            errors = matter_form_errors(d)
            if errors:
                return problem("Check the highlighted fields.", extra={"fields": errors})
            date = str(d.get("priority_date") or "").strip()
            kind = "name" if d.get("kind") == "name" else "invention"
            try:
                client, matter = S.sanitize(str(d.get("client") or ""), "client"), S.sanitize(str(d.get("matter") or ""), "matter")
                import contextlib
                import io
                with contextlib.redirect_stdout(io.StringIO()):
                    S.cmd_new(client, matter, None if kind == "name" else (date or None), kind=kind)
            except S.ProbantError as e:
                return problem(str(e))
            text = str(d.get("disclosure") or "")
            if text.strip():
                head = "# Names to check" if kind == "name" else "# Disclosure"
                (S.workspace_path(client, matter) / "disclosure.md").write_text(f"{head}\n\n{text.strip()}\n", encoding="utf-8")
            return {"ok": True, "id": f"{client}/{matter}"}

        # ── the trademark index a name matter searches: whether it is installed, and installing it ──
        # What a name check covers comes from tm_search.coverage, the same sentence the report and the assistant
        # use, so the page cannot name a register the data does not hold, or leave out one it does not.
        tm_progress: Dict[str, Any] = {"line": "", "running": False}

        @app.get("/api/tm-index")
        async def tm_index_status():
            import asyncio
            from . import tm_install, tm_search
            path = S.tm_index_path()
            ok = await asyncio.to_thread(tm_install.installed, path)
            return {"installed": ok, "present": path.is_file(), "data": tm_install.INDEX["data"],
                    "download_mb": round(tm_install.INDEX["xz_bytes"] / 1e6),
                    "disk_mb": round(tm_install.INDEX["bytes"] / 1e6),
                    **tm_search.coverage(tm_install.INDEX.get("sources", "")),
                    "installing": tm_progress["running"], "progress": tm_progress["line"]}

        @app.post("/api/tm-index/install")
        async def tm_index_install():
            import asyncio
            from . import tm_install
            if tm_progress["running"]:
                return problem("The trademark data is already being installed.", 409)
            tm_progress.update(running=True, line="starting the download")
            connected = {"yes": False}
            outcome: Dict[str, Any] = {}

            def run():
                # "running" is cleared by the THREAD when it really ends, not by this request, which may have
                # given up on it below.
                try:
                    tm_install.install(S.tm_index_path(), None, lambda m: tm_progress.update(line=m.strip()),
                                       lambda: connected.update(yes=True))
                except tm_install.InstallError as e:
                    outcome["error"] = str(e)
                finally:
                    tm_progress.update(running=False, line="")
            # A thread of its own, not the loop's executor: an attempt given up on must not hold a worker (or the
            # loop's shutdown) for as long as its sockets take to time out.
            import threading
            job = threading.Thread(target=run, name="tm-install", daemon=True)
            job.start()
            # A SERVER THAT NEVER ANSWERS IS AN ERROR (rc 0.9.125 re-test, N1): with the download host blocked,
            # the connection hung (SYN-SENT; why it outlived the 60 s socket timeout is not established) and the page said "Downloading and checking…"
            # for over ten minutes. Once connected, a slow download is progress and is waited for; before that,
            # 90 s is the budget. The thread is left to end by itself (it writes only a .part file and installs
            # nothing unverified); "running" stays set until it does, so a retry cannot start a second writer.
            loop = asyncio.get_running_loop()
            deadline = loop.time() + TM_CONNECT_BUDGET_S
            while job.is_alive():
                await asyncio.sleep(0.25)
                if job.is_alive() and not connected["yes"] and loop.time() > deadline:
                    return problem("The trademark data server could not be reached from this computer, so nothing "
                                   "was installed. Check the internet connection (or a firewall or VPN), then try "
                                   "again in a minute.", 504)
            if "error" in outcome:
                return problem(outcome["error"], 502)
            return {"ok": True}

        @app.get("/api/name-check")
        async def name_check(id: str = ""):
            """The report a name session wrote (name-check.md in the matter folder), shown on the matter page."""
            try:
                _client, _matter, rec = matter_of(id)
            except S.ProbantError as e:
                return problem(str(e), 404)
            from . import tm_report, tm_search
            searches = await asyncio.to_thread(tm_search.logged_searches, S.records_dir(_client, _matter))
            ws = Path(str(rec.get("workspace") or ""))
            path = ws / S.NAME_CHECK
            # One card per name on the matter page, in the order of the founder's notes (tm_report.by_name).
            names = tm_report.by_name(searches, _names_of(ws)) if searches else []

            def read(q: Path) -> Optional[Dict[str, Any]]:
                try:
                    return {"text": q.read_text(encoding="utf-8", errors="replace")[:200_000], "file": str(q),
                            "written_at": dt.datetime.fromtimestamp(q.stat().st_mtime, dt.timezone.utc)
                            .strftime("%Y-%m-%dT%H:%M:%SZ")}
                except OSError:
                    return None
            # Each name session writes its own report; the ones before it are kept beside it (keep_earlier_name_check).
            earlier = [r for r in (read(q) for q in S.earlier_name_checks(ws)[:10]) if r]
            now = read(path)
            # The app's own report for a trademark professional, when it has been exported (tm_report.write).
            exported = ws / tm_report.REPORT_FILE
            try:
                tm_file = {"file": str(exported), "written_at": dt.datetime.fromtimestamp(
                    exported.stat().st_mtime, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
            except OSError:
                tm_file = None
            if now is None:
                return {"present": False, "file": str(path), "searches": searches, "names": names, "earlier": earlier,
                        "tm_report": tm_file}
            return {"present": True, **now, "searches": searches, "names": names, "earlier": earlier, "tm_report": tm_file}

        @app.post("/api/tm-report")
        async def tm_report_export(request: Request):
            """Export for a trademark professional: write (or refresh) trademark-search-report.md in the matter folder,
            from the matter's search log. Written by the app, not the assistant (design review, 15 Nov)."""
            d = await body(request)
            try:
                _client, _matter, rec = matter_of(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            if rec.get("kind") != "name":
                return problem("Only a name check has a trade mark search report.", 409)
            from inferroute_cli import __version__
            from . import tm_report
            ws = Path(str(rec.get("workspace") or ""))
            if not ws.is_dir():
                return problem("this matter's folder is missing", 409)
            try:
                out = await asyncio.to_thread(tm_report.write, ws, S.records_dir(_client, _matter), _names_of(ws),
                                              f"{_client}/{_matter}", str(__version__))
            except ValueError as e:
                return problem(str(e), 409)
            except OSError as e:
                return problem(f"The report could not be written into the matter's folder: {e}", 500)
            return {"ok": True, **out, "written_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}

        @app.get("/api/matter")
        async def matter_view(id: str = ""):
            try:
                client, matter, rec = matter_of(id)
            except S.ProbantError as e:
                return problem(str(e), 404)
            mid = f"{client}/{matter}"
            ws = Path(str(rec.get("workspace") or ""))
            exports = [{**e, "view": home.record_link(mid, e["name"])}
                       for e in list_exports(client, matter)]
            running = home.launches.shown_for(mid)
            return {"id": mid, "client": client, "matter": matter, "date_bound": rec.get("date_bound"),
                    "kind": rec.get("kind") or "invention",
                    "needs_review": bool(rec.get("needs_review")), "intake_origin": rec.get("intake_origin"),
                    "pre_filing_default": bool(rec.get("pre_filing_default")), "created_at": rec.get("created_at"),
                    "unit_covered": unit_covered(rec),
                    "unit": unit_info(rec, _units_cache["view"]),
                    "disclosure": disclosure_info(ws) if ws.is_dir() else {"folder": str(ws), "files": [], "disclosure_words": 0},
                    "sessions": list_sessions(client, matter), "exports": exports, "marks": matter_marks(client, matter),
                    "running": home.launches.view(running) if running else None}

        @app.get("/api/disclosure")
        async def get_disclosure(id: str = ""):
            try:
                client, matter, rec = matter_of(id)
            except S.ProbantError as e:
                return problem(str(e), 404)
            try:
                text = (Path(str(rec["workspace"])) / "disclosure.md").read_text(encoding="utf-8")
            except OSError:
                text = ""
            body_lines = text.splitlines()
            if body_lines and body_lines[0].strip() == "# Disclosure":
                text = "\n".join(body_lines[1:]).strip()
            if "Describe the invention here" in text:
                text = ""
            return {"text": text}

        @app.post("/api/disclosure")
        async def put_disclosure(request: Request):
            d = await body(request)
            try:
                client, matter, rec = matter_of(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            text = str(d.get("text") or "")
            if len(text) > MAX_DISCLOSURE:
                return problem("the disclosure is too long for one matter")
            ws = Path(str(rec["workspace"]))
            if not ws.is_dir():
                return problem("this matter's folder is missing", 409)
            (ws / "disclosure.md").write_text(f"# Disclosure\n\n{text.strip()}\n", encoding="utf-8")
            return {"ok": True, "words": disclosure_info(ws)["disclosure_words"]}

        @app.post("/api/sessions")
        async def start_session(request: Request):
            d = await body(request)
            try:
                client, matter, rec = matter_of(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            if rec.get("needs_review"):
                return problem("Review this draft's disclosure and date before starting a session.", 409)
            if not key_status()["present"]:
                return problem(NEEDS_KEY_WORDS, 409, extra={"needs_key": True})
            draft = ""
            earlier = str(d.get("continue_from") or "")
            if earlier:
                if not SESSION_ID_RE.match(earlier):
                    return problem("That is not a session of this matter.", 404)
                notes = continue_notes(client, matter, earlier)
                if not notes:
                    return problem("That session could not be found.", 404)
                if not home.launches.running_for(f"{client}/{matter}"):          # never rewrite what a live session reads
                    folder = Path(str(rec.get("workspace") or "")) / NOTES_DIR
                    try:
                        folder.mkdir(parents=True, exist_ok=True)
                        (Path(str(rec.get("workspace"))) / notes["path"]).write_text(notes["markdown"], encoding="utf-8")
                    except OSError as e:
                        return problem(f"The earlier session could not be written into the matter's folder: {e}", 500)
                draft = notes["message"]
            # A name check started from the new-matter dialog: its first message is sent by the app, so the founder
            # lands on a check already running (UX review, 22 Oct). Only for a name matter, and only that message.
            auto = str(d.get("auto") or "")
            autosend = auto in AUTO_FIRST and rec.get("kind") == "name" and not earlier
            if autosend:
                draft = AUTO_FIRST[auto]
            return home.launches.view(home.launches.start(f"{client}/{matter}", draft=draft, autosend=autosend,
                                                          readable=notes["path"] if earlier else ""))

        @app.post("/api/sessions/end")
        async def end_session(request: Request):
            """End a running session this page started. The remedy the delete refusal names.

            Deliberate, never automatic: a session holds the person's work, so deleting a matter does not
            quietly kill one. This is the button they press having been told why.
            """
            d = await body(request)
            mid = str(d.get("id") or "")
            # A document or repository reading has no matter: its launch is named "document · <source>". It
            # can be ended from here too (22 Oct test: the End buttons on a finished reading answered 404).
            reading = any(it.get("intake_id") and it["matter"] == mid for it in list(home.launches.items.values()))
            if not reading:
                try:
                    matter_of(mid)
                except S.ProbantError as e:
                    return problem(str(e), 404)
            ended = home.launches.stop_running(mid)
            return {"ok": True, "ended": ended}

        @app.get("/api/quit")
        async def quit_view():
            """Whether this page offers Quit, and how many sessions quitting would end (for the confirmation)."""
            return {"offered": home.quit is not None, "open_sessions": home.launches.open_count()}

        @app.post("/api/quit")
        async def quit_home():
            """Quit Anteriora from the page: end what it started, then stop this server.

            Started from the app menu there is no terminal to press Ctrl+C in, so without this the only way to stop
            it was to log out. Protected like every /api route (install_guard: our Host, our Origin, the page key)."""
            if home.quit is None:
                return problem("Quit Anteriora from its app instead.", 409)
            ended = await asyncio.to_thread(home.launches.stop_all)
            # Stop AFTER this answer has gone out: the page shows its last line from it. uvicorn finishes the
            # response in flight before it closes (timeout_graceful_shutdown bounds anything else still open).
            asyncio.get_running_loop().call_later(0.3, home.quit)
            return {"ok": True, "ended": ended}

        @app.get("/api/launch")
        async def launch_view(id: str = ""):
            it = home.launches.items.get(id)
            return home.launches.view(it) if it else problem("no such session start", 404)

        @app.get("/api/session")
        async def session_view(id: str = "", sid: str = ""):
            try:
                client, matter, _ = matter_of(id)
            except S.ProbantError as e:
                return problem(str(e), 404)
            detail = session_detail(client, matter, sid)
            return detail if detail else problem("no such session", 404)

        @app.post("/api/export")
        async def export(request: Request):
            d = await body(request)
            try:
                client, matter, _ = matter_of(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            import asyncio
            import contextlib
            import io
            from . import probant_export

            def run() -> Path:
                with contextlib.redirect_stdout(io.StringIO()):
                    return probant_export.write_bundle(client, matter, None)
            try:
                path = await asyncio.to_thread(run)
            except Exception as e:                              # noqa: BLE001
                return problem(f"export failed: {e}", 500)
            mid = f"{client}/{matter}"
            return {"ok": True, "folder": str(path), "view": home.record_link(mid, path.name),
                    "verify_here": f"anteriora verify-export {path}", "verify_anyone": "python3 verify_record.py ."}

        @app.post("/api/check")
        async def check(request: Request):
            """Check one exported record, here, and say what it means. The verifier that runs is the
            bundle's own — the same file a stranger would run — so this is convenience, not a second
            opinion: its exit code is the verdict this answers with."""
            import asyncio
            from . import probant_check
            d = await body(request)
            try:
                client, matter, _ = matter_of(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            name = str(d.get("name") or "")
            match = next((e for e in list_exports(client, matter) if e["name"] == name), None)
            if not match:
                return problem("no such record", 404)
            try:
                out = await asyncio.to_thread(probant_check.check, match["folder"])
            except Exception as e:                              # noqa: BLE001
                return problem(f"the check could not be run: {type(e).__name__}", 500)
            out["folder"] = match["folder"]
            return out

        # ── deleting a matter: restorable for probant_delete.RETENTION_DAYS, then erased ──
        @app.post("/api/matter/delete")
        async def delete_matter(request: Request):
            """The page must send the matter's name typed by the person, not only its id: one misplaced click
            on the wrong matter must not be enough."""
            from . import probant_delete as D
            d = await body(request)
            mid = str(d.get("id") or "")
            try:
                client, matter, _ = matter_of(mid)
            except S.ProbantError as e:
                return problem(str(e), 404)
            if str(d.get("confirm") or "").strip() != matter:
                return problem("type the matter's name exactly to delete it", 400)
            # The refusal NAMES WHAT TO DO and the page can do it — see /api/sessions/end. It used to say
            # "End it first" about a session whose only control was inside its own tab, which is no remedy
            # at all when that tab is gone or the link points at a loopback port on another machine.
            live = home.launches.running_for(mid)
            if live:
                return problem("a session is still open on this matter. End it from here, or close its page, "
                               "then delete.", 409, extra={"running_session": live.get("id"), "can_end": True})
            home.launches.stop_ended(mid)          # a finished session whose page is still up
            try:
                out = D.delete(client, matter)
            except S.ProbantError as e:
                return problem(str(e), 409)
            return {"ok": True, "id": out["id"], "left_in_place": out["left_in_place"], "days": D.RETENTION_DAYS}

        @app.get("/api/deleted")
        async def deleted():
            from . import probant_delete as D
            return {"deleted": D.list_deleted(), "days": D.RETENTION_DAYS}

        @app.post("/api/deleted/restore")
        async def restore_deleted(request: Request):
            from . import probant_delete as D
            d = await body(request)
            try:
                return {"ok": True, "id": D.restore(str(d.get("id") or ""))}
            except S.ProbantError as e:
                return problem(str(e), 409)

        @app.post("/api/deleted/erase")
        async def erase_deleted(request: Request):
            from . import probant_delete as D
            d = await body(request)
            try:
                D.erase(str(d.get("id") or ""))
            except S.ProbantError as e:
                return problem(str(e), 404)
            return {"ok": True}

        # ── reading a document: source-checked drafts created through the host, then reviewed by the professional ──
        @app.post("/api/intake")
        async def intake(request: Request):
            """Stage a document the person gave the page, and start a session that reads it."""
            import asyncio
            from . import probant_intake as I
            d = await body(request)
            if not key_status()["present"]:
                # Before the text is staged: a document nobody can read yet should not be sitting in a
                # staging folder, and the person should be told where to add the key, not shown a launcher's
                # last words.
                return problem(NEEDS_KEY_WORDS, 409, extra={"needs_key": True})
            try:
                client = S.sanitize(str(d.get("client") or "Personal"), "client")
                meta = await asyncio.to_thread(I.stage, str(d.get("text") or ""), str(d.get("name") or ""))
            except S.ProbantError as e:
                return problem(str(e), 400)
            it = home.launches.start(f"document · {meta['source_name']}", intake_dir=str(I.path_of(meta["id"])), draft_client=client)
            return {"ok": True, "id": meta["id"], "chars": meta["chars"], "launch": home.launches.view(it)}

        # ── choosing a repository from GitHub (the Anteriora GitHub App, read-only; see github_link) ──
        @app.get("/api/github")
        async def github_status():
            from . import github_link as G
            return G.status()

        @app.post("/api/github/connect")
        async def github_connect():
            import asyncio
            from . import github_link as G
            try:
                return await asyncio.to_thread(G.connect)
            except S.ProbantError as e:
                return problem(str(e), 400)

        @app.post("/api/github/poll")
        async def github_poll():
            import asyncio
            from . import github_link as G
            try:
                return await asyncio.to_thread(G.poll)
            except S.ProbantError as e:
                return problem(str(e), 400)

        @app.get("/api/github/repos")
        async def github_repos():
            import asyncio
            from . import github_link as G
            try:
                return await asyncio.to_thread(G.repos)
            except S.ProbantError as e:
                return problem(str(e), 400)

        @app.post("/api/github/disconnect")
        async def github_disconnect():
            from . import github_link as G
            G.disconnect()
            return {"ok": True}

        @app.get("/api/fs/dirs")
        async def fs_dirs(path: str = ""):
            """Folder names for the repository picker: the page cannot see this disk, so it asks here."""
            import asyncio
            from . import probant_repo as R
            try:
                return await asyncio.to_thread(R.list_dirs, path)
            except S.ProbantError as e:
                return problem(str(e), 400)

        @app.post("/api/intake/repo")
        async def intake_repo(request: Request):
            """A git repository: first a preview of exactly which files would be read and which are left out,
            then, with `confirm`, the same snapshot staged and a reading started. The preview stages nothing."""
            import asyncio
            from . import probant_intake as I
            from . import probant_repo as R
            d = await body(request)
            if not key_status()["present"]:
                return problem(NEEDS_KEY_WORDS, 409, extra={"needs_key": True})
            only = [str(x) for x in (d.get("only") or []) if str(x).strip()][:400]
            try:
                client = S.sanitize(str(d.get("client") or "Personal"), "client")
                path = str(d.get("path") or "")
                if str(d.get("github") or "").strip():
                    # A repository chosen from GitHub: copied with the App's read-only token, passed to git
                    # through the environment only.
                    from . import github_link as G
                    path = str(await asyncio.to_thread(R.fetch, G.clone_url(str(d["github"]).strip()),
                                                       not d.get("confirm"), G.git_env()))
                elif str(d.get("url") or "").strip():
                    # A git link: fetched on the preview, and the same copy read on confirm (commit_seen guards it).
                    path = str(await asyncio.to_thread(R.fetch, str(d["url"]), not d.get("confirm")))
                text, info = await asyncio.to_thread(R.snapshot, path, str(d.get("commit") or "HEAD"), only)
            except S.ProbantError as e:
                return problem(str(e), 400)
            lines = R.describe(info, text, surface="page")
            if not d.get("confirm"):
                return {"ok": True, "preview": lines, "files": len(info["files"]), "chars": len(text),
                        "commit": info["commit"], "too_large": len(text) > I.MAX_CHARS, "limit": I.MAX_CHARS,
                        "choices": R.folder_choices(info, I.MAX_CHARS) if not only and len(text) > I.MAX_CHARS else []}
            if str(d.get("commit_seen") or "") != info["commit"]:
                return problem("The repository changed since the preview. Preview it again.", 409)
            if not info["files"]:
                return problem("Nothing in this commit can be read: every file was left out.", 400)
            try:
                meta = await asyncio.to_thread(I.stage, text, f"{info['repo_name']}@{info['commit'][:12]}", info)
            except S.ProbantError as e:
                return problem(str(e), 400)
            it = home.launches.start(f"repository · {meta['source_name']}", intake_dir=str(I.path_of(meta["id"])),
                                     draft_client=client)
            return {"ok": True, "id": meta["id"], "chars": meta["chars"], "launch": home.launches.view(it)}

        @app.get("/api/intake")
        async def intake_view(id: str = ""):
            from . import probant_intake as I
            try:
                meta = I.meta_of(id)
                proposals = I.read_proposals(id)
            except S.ProbantError as e:
                return problem(str(e), 404)
            running = home.launches.running_intake(meta["id"])
            finished = None
            try:
                finished = json.loads((I.path_of(meta["id"]) / "reading-finished.json").read_text())
            except (OSError, ValueError):
                pass
            return {"meta": meta, "proposals": proposals, "drafts": I.created_drafts(id), "dropped": I.dropped_count(id),
                    "finished": finished,
                    "running": home.launches.view(running) if running else None,
                    "last_launch": home.launches.latest_intake_result(meta["id"]) if not running else None}

        @app.get("/api/intakes")
        async def intakes():
            """Documents read on this computer, newest first — so a reading is not lost when the page moves."""
            from . import probant_intake as I
            out = []
            root = I.intake_root()
            for d in (sorted(root.iterdir(), reverse=True) if root.is_dir() else [])[:20]:
                try:
                    meta = I.meta_of(d.name)
                    out.append({**meta, "proposals": len(I.read_proposals(meta["id"])),
                                "drafts": len(I.created_drafts(meta["id"]))})
                except (OSError, ValueError, S.ProbantError):
                    continue
            return {"documents": out}

        @app.post("/api/intake/review")
        async def review_draft(request: Request):
            from . import probant_intake as I
            d = await body(request)
            text = str(d.get("text") or "").strip()
            date = str(d.get("priority_date") or "").strip()
            if not text or len(text) > MAX_DISCLOSURE:
                return problem("Enter a disclosure of 1–200,000 characters before saving your review.", 400)
            try:
                if date:
                    S._to_yyyymmdd(date)
                client, matter, _ = matter_of(str(d.get("id") or ""))
                with I.draft_lock():
                    rec = S.load_record(client, matter)
                    if not rec.get("needs_review"):
                        return problem("This matter has already been reviewed. Refresh the page to edit it.", 409)
                    workspace = Path(rec["workspace"])
                    if not workspace.is_dir():
                        return problem("This draft's folder is missing. Restore it before saving your review.", 409)
                    # Write the human's disclosure before clearing the gate. A failed save leaves
                    # needs_review set, so a partially saved review cannot launch a search.
                    target = workspace / "disclosure.md"
                    temporary = workspace / (".review-" + secrets.token_hex(6) + ".tmp")
                    try:
                        temporary.write_text(f"# Disclosure\n\n{text}\n", encoding="utf-8")
                        os.chmod(temporary, 0o600)
                        os.replace(temporary, target)
                    finally:
                        temporary.unlink(missing_ok=True)
                    old = rec["date_bound"]
                    rec["date_bound"] = date or S._today()
                    rec["pre_filing_default"] = not bool(date)
                    rec["needs_review"] = False
                    rec["reviewed_at"] = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    rec.setdefault("changes", []).append({"at": rec["reviewed_at"], "field": "draft_review",
                                                         "old_date": old, "new_date": rec["date_bound"]})
                    I._atomic_json(S.record_path(client, matter), rec)
            except S.ProbantError as error:
                return problem(str(error), 400)
            except OSError:
                return problem("Your review could not be saved. Check free disk space and try again.", 500)
            return {"ok": True, "id": f"{client}/{matter}"}

        @app.post("/api/intake/create")
        async def intake_create(request: Request):
            import asyncio
            from . import probant_intake as I
            d = await body(request)
            errors = matter_form_errors(d)
            if errors:
                return problem("Check the highlighted fields.", extra={"fields": errors})
            try:
                made = await asyncio.to_thread(I.create_matter, str(d.get("id") or ""), str(d.get("client") or ""),
                                               str(d.get("matter") or ""), int(d.get("index") or 0),
                                               str(d.get("priority_date") or "") or None)
            except S.ProbantError as e:
                return problem(str(e), 400)
            except (TypeError, ValueError):
                return problem("that proposal is not one this document has", 400)
            return {"ok": True, "id": made}

        def corpus_documents() -> List[Dict[str, Any]]:
            """The documents this installation can send WITH a corpus: what a cluster run wrote about the
            whole cluster (its matter list, its reading guide).

            The page chooses by ID from this list and never sends a path. A path from a browser page is a
            path someone can edit, and "seal this file to a stranger" is the last place to accept one.
            """
            from . import probant_cluster as PF
            out: List[Dict[str, Any]] = []
            root = PF.cluster_root()
            if not root.is_dir():
                return out
            for run in sorted(root.iterdir(), reverse=True):
                for name in ("MATTERS.txt", "READING-GUIDE.txt"):
                    f = run / name
                    if f.is_file():
                        out.append({"id": f"{run.name}/{name}", "name": name, "run": run.name,
                                    "bytes": f.stat().st_size, "path": str(f)})
            return out

        # ── sharing a corpus of matters with another Probant user ──
        @app.get("/api/sharing")
        async def sharing():
            """This installation's identity and the people it can share with. Public material only."""
            from . import probant_share as SH
            me = SH.identity()
            contacts = []
            for name, contact in SH.contacts().items():
                try:
                    SH.read_card(contact)
                    valid = True
                except S.ProbantError:
                    valid = False
                contacts.append({"name": name, **contact, "key_valid": valid})
            return {"fingerprint": me["fingerprint"], "card": SH.public_card(me),
                    "contacts": contacts,
                    # Offered by id; the page never sends a path back (see corpus_documents).
                    "documents": [{k: v for k, v in x.items() if k != "path"} for x in corpus_documents()],
                    # The deliveries themselves. The page could send one and open one and never show you
                    # that any existed — which is what "I don't see the corpus integration" was about.
                    "corpora": SH.corpora()}

        @app.post("/api/sharing/contact")
        async def add_contact(request: Request):
            from . import probant_share as SH
            d = await body(request)
            card = d.get("card")
            if isinstance(card, str):
                try:
                    card = json.loads(card)
                except ValueError:
                    return problem("that is not a public key: paste the whole block they sent you", 400)
            try:
                got = SH.add_contact(str(d.get("name") or ""), card or {})
            except S.ProbantError as e:
                return problem(str(e), 400)
            return {"ok": True, "name": d.get("name"), "fingerprint": got["fingerprint"]}

        @app.post("/api/sharing/contact/remove")
        async def remove_contact(request: Request):
            from . import probant_share as SH
            d = await body(request)
            try:
                SH.remove_contact(str(d.get("name") or ""), str(d.get("fingerprint") or ""))
            except S.ProbantError as e:
                return problem(str(e), 400)
            return {"ok": True}

        @app.post("/api/sharing/contact/preview")
        async def preview_contact(request: Request):
            """The fingerprint a pasted card gives, without recording anything. This exists so the box a
            person pastes into answers them — a blank textarea that stays blank is the part of this page
            people do not finish. It adds no contact and writes no file."""
            from . import probant_share as SH
            d = await body(request)
            card = d.get("card")
            if isinstance(card, str):
                if not card.strip():
                    return {"ok": False, "reason": ""}
                try:
                    card = json.loads(card)
                except ValueError:
                    return {"ok": False, "reason": "that is not the whole key yet — paste the whole block, "
                                                   "from the first { to the last }"}
            try:
                return {"ok": True, "fingerprint": SH.read_card(card or {})}
            except S.ProbantError as e:
                return {"ok": False, "reason": str(e)}

        @app.get("/api/search-status")
        async def search_status():
            """Whether the search machine is up, and when it is meant to be. Never names the machine."""
            import asyncio
            from . import pi_attested
            # The config is read FIRST: the availability mode comes out of it, and building `out` before
            # loading it used `cfg` a line before it existed.
            try:
                cfg = json.loads(pi_attested.search_config_path().read_text())
            except (OSError, ValueError):
                cfg = {}
            out: Dict[str, Any] = {"configured": False, **_search_window(avail=search_availability(cfg))}
            if not cfg:
                return out
            enclave = str(cfg.get("enclave") or "")
            if not enclave:
                return out
            out["configured"] = True
            state = await asyncio.to_thread(_search_probe_state, enclave)
            out["reachable"] = state == "up"
            out["found"] = state != "unknown-host"
            wake = str(cfg.get("wake") or "")
            if wake and not out["reachable"] and out.get("mode") == "always":
                import time as _t
                out["startable"] = True
                out["remote"] = await asyncio.to_thread(_wake_status, wake)
                req_at = _wake.get("requested_at") or 0.0
                if req_at and _t.time() - req_at < 40 * 60:
                    out["requested_at"] = dt.datetime.fromtimestamp(req_at, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            return out

        @app.post("/api/search-start")
        async def search_start():
            """Ask for the search machine to be started. Sends the saved InferRoute key to the wake service named
            in search.json (which the client accepts only on InferRoute's own hosts), and nothing else."""
            import asyncio
            from . import pi_attested
            try:
                cfg = json.loads(pi_attested.search_config_path().read_text())
            except (OSError, ValueError):
                cfg = {}
            wake = str(cfg.get("wake") or "")
            if not wake:
                return {"ok": False, "reason": "This search machine cannot be started from here."}
            return await asyncio.to_thread(_wake_request, wake)

        @app.post("/api/sharing/share")
        async def share(request: Request):
            """Seal the chosen matters to a contact. The file lands beside the matters, for the person to
            send however they like — the channel cannot read it."""
            import asyncio
            from . import probant_share as SH
            d = await body(request)
            to = str(d.get("to") or "")
            known = SH.contacts()
            if to not in known:
                return problem("no such contact", 404)
            ids = [str(x) for x in (d.get("matters") or [])]
            if not ids:
                return problem("choose at least one matter to share", 400)
            # Resolve the chosen documents against OUR list, by id — never against a path from the page.
            offered = {x["id"]: x for x in corpus_documents()}
            chosen = [offered[str(x)] for x in (d.get("documents") or []) if str(x) in offered]

            def build() -> Dict[str, Any]:
                me = SH.identity()
                entries = []
                for mid in ids:
                    client, matter, _ = matter_of(mid)
                    entries.append(SH.matter_payload(client, matter, include_marks=d.get("include_marks") is True))
                files = SH.corpus_files([Path(x["path"]) for x in chosen])
                payload = SH.build_share(entries, note=str(d.get("note") or ""), files=files,
                                         corpus_name=str(d.get("corpus_name") or ""))
                cards = [known[to]] + ([SH.public_card(me)] if d.get("keep_copy", True) else [])
                blob = SH.seal_to(cards, payload, me)
                stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                dest = S.probant_root() / f"anteriora-corpus-for-{to}-{stamp}{SH.SUFFIX}"
                dest.write_bytes(blob)
                os.chmod(dest, 0o600)
                # The SENDER's own trace of an outbound disclosure: what went, to whom, when, with which
                # documents. Only the CLI wrote one (probant.py), so a corpus sealed from this page left no
                # record at all and the page's own Deliveries list stayed empty after sealing it.
                SH.record_sent(payload, to, known[to]["fingerprint"], dest)
                return {"path": str(dest), "matters": len(entries), "bytes": len(blob),
                        "documents": [x["name"] for x in chosen], "corpus": payload["corpus"]["id"],
                        "marks_shared": sum(len(e.get("marks") or {}) for e in entries),
                        "to_fingerprint": known[to]["fingerprint"], "from_fingerprint": me["fingerprint"]}

            try:
                return {"ok": True, **await asyncio.to_thread(build)}
            except S.ProbantError as e:
                return problem(str(e), 400)

        @app.post("/api/sharing/open")
        async def open_share(request: Request):
            """Open a share sealed to this installation: every matter in it becomes one of the reader's own."""
            import asyncio
            from . import probant_share as SH
            d = await body(request)
            # The page reads the chosen file itself and sends its bytes: a browser never gives a page a file's path, and
            # asking a professional to type one was the last place the sharing dialog made them hunt for a file. A typed
            # path still works for the terminal-minded.
            if d.get("data_b64"):
                import base64
                import binascii
                raw = str(d["data_b64"])
                if len(raw) > SHARE_FILE_LIMIT * 4 // 3 + 8:
                    return problem(f"that file is larger than {SHARE_FILE_LIMIT // 1000000} MB, which is more than a share is", 413)
                try:
                    blob = base64.b64decode(raw, validate=True)
                except (binascii.Error, ValueError):
                    return problem("that file did not arrive intact; choose it again", 400)
            else:
                if not str(d.get("path") or "").strip():
                    return problem("choose the file you were sent", 400)
                path = Path(str(d.get("path") or "")).expanduser()
                try:
                    blob = await asyncio.to_thread(path.read_bytes)
                except OSError:
                    return problem("could not read that file on this computer", 400)
            try:
                payload = SH.open_sealed(blob)
            except S.ProbantError as e:
                return problem(str(e), 400)
            if not d.get("client"):
                # A look before the leap: who signed it, whether we know them, and what is inside.
                return {"ok": True, "preview": True, "from": payload.get("from_fingerprint"),
                        "from_name": payload.get("from_name"), "known": payload.get("from_known"),
                        "made_at": payload.get("made_at"), "note": payload.get("note"),
                        "corpus": (payload.get("corpus") or {}).get("name", ""),
                        "documents": [{"name": f.get("name"), "bytes": f.get("bytes")}
                                      for f in ((payload.get("corpus") or {}).get("files") or [])],
                        "matters": [{"matter": m.get("matter"), "date_bound": m.get("date_bound"),
                                     "claims": len(m.get("claims") or []),
                                     "marks": len(m.get("marks") or {})} for m in payload.get("matters") or []]}
            try:
                made = await asyncio.to_thread(SH.create_matters_from_share, payload, str(d["client"]))
                # The corpus documents describe the WHOLE delivery. Opening the matters and not writing them
                # loses, in silence, the material the delivery was made for.
                wrote = await asyncio.to_thread(SH.write_corpus, payload, str(d["client"]))
            except S.ProbantError as e:
                return problem(str(e), 409)
            return {"ok": True, "opened": made, "documents": wrote.get("written") or [],
                    "corpus": wrote.get("id") or "", "corpus_dir": wrote.get("dir") or ""}

        @app.get("/record")
        async def record(id: str = "", name: str = "", v: str = ""):
            # A capability link for ONE exported record (a new tab cannot send the key header). The record is
            # our own escaped HTML; it is still served sandboxed: no scripts, no forms, no navigation of the tab.
            if not hmac.compare_digest(v, home.record_cap(id, name)):
                return Response("this record link is not valid for this home page", status_code=403)
            try:
                client, matter, _ = matter_of(id)
            except S.ProbantError:
                return Response("no such matter", status_code=404)
            match = next((e for e in list_exports(client, matter) if e["name"] == name), None)
            if not match:
                return Response("no such record", status_code=404)
            resp = Response((Path(match["folder"]) / "record.html").read_bytes(), media_type="text/html; charset=utf-8")
            resp.headers["Content-Security-Policy"] = RECORD_CSP
            return resp

        return app


# ───────────────────────── one home page per computer ─────────────────────────
#
# Started from the app menu, a second click must bring back the page that is already running, not start a second
# server beside it (two servers would each start sessions the other cannot see or end). The running server says
# where it is in one owner-only file: its process, port and page key. That key is the one already printed in the
# terminal and put in the link the browser opened; it is written to a 0600 file in the same folder as the account
# key, and removed when the server stops. Linux only in 0.9.142: on a Mac the app owns this server's life.

def running_file() -> Path:
    return S._irhome() / "anteriora-home.json"


def _reuse_enabled() -> bool:
    return sys.platform.startswith("linux") and os.environ.get("IR_PROBANT_NO_BROWSER") != "1"


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def write_running(port: int, token: str) -> None:
    f = running_file()
    f.parent.mkdir(parents=True, exist_ok=True)
    tmp = f.with_name(f".{f.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as out:
        json.dump({"pid": os.getpid(), "port": port, "token": token}, out)
    os.chmod(tmp, 0o600)
    os.replace(tmp, f)


def clear_running(token: str) -> None:
    """Remove the file, but only if it is still ours: a server started after this one may have written its own."""
    f = running_file()
    if (_json(f) or {}).get("token") == token:
        try:
            f.unlink()
        except OSError:
            pass


def running_home(timeout: float = 2.0) -> Optional[str]:
    """The link of the home page already running on this computer, or None. It counts as running only if its
    process is alive AND it answers on its port with the key the file names, so a file left by a server that was
    killed outright (or a port since taken by something else) starts a new home page instead."""
    d = _json(running_file()) or {}
    try:
        pid, port, token = int(d["pid"]), int(d["port"]), str(d["token"])
    except (KeyError, TypeError, ValueError):
        return None
    if not token or not 0 < port < 65536 or pid == os.getpid() or not _pid_alive(pid):
        return None
    req = urllib.request.Request(f"http://127.0.0.1:{port}/api/quit", headers={"authorization": f"Bearer {token}"})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout) as r:
            if r.status != 200 or "offered" not in json.loads(r.read(4096) or b"{}"):
                return None
    except (OSError, ValueError, urllib.error.URLError):
        return None
    return f"http://127.0.0.1:{port}/#k={token}"


def run(open_browser: bool = True) -> int:
    import socket
    import uvicorn
    if _reuse_enabled():
        again = running_home()
        if again:
            print(f"\n  Anteriora is already running. Its page: {again}", flush=True)
            if not (open_browser and launch_browser(again)):
                print("  Open that link in your browser.", flush=True)
            print("", flush=True)
            return 0
    home = Home()
    from . import probant_delete
    for gone in probant_delete.erase_expired():           # deleted more than RETENTION_DAYS ago: erased now
        print(f"  Erased a matter deleted more than {probant_delete.RETENTION_DAYS} days ago ({gone}).", flush=True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        home.port = sock.getsockname()[1]
    url = home.url
    home.launches.home_url = url
    # flush: a terminal shows these at once, but anything reading this output through a pipe would wait for a
    # full buffer, and the link is the one thing it needs.
    print(f"\n  Anteriora home:  {url}", flush=True)
    if os.environ.get("IR_PROBANT_NO_BROWSER") == "1":      # inside the Anteriora app: quitting the app ends the service
        print("  The link works on this computer only; don't share it. Quitting Anteriora also ends any session started from the page.\n", flush=True)
    else:
        print("  The link works on this computer only; don't share it. Keep this terminal open while you work:", flush=True)
        print("  closing it (Ctrl+C) also ends any session started from the page.\n", flush=True)
    # SAY IT HERE, NOT AT THE CLICK. Started from inside a coding assistant, the page comes up, hands out a
    # working link and looks healthy — and then refuses the one action it exists for, because every session it
    # launches inherits CLAUDECODE=1 and `ir` will not nest agent sessions. Henry hit exactly that on 1 Oct
    # after I started it from my own tool: the failure arrived at "Start a session", several minutes and one
    # browser round-trip after the decision that caused it. The page is still worth having for reading records,
    # so this warns rather than refuses — but it warns where the mistake is still cheap to undo.
    if os.environ.get("CLAUDECODE") == "1" and os.environ.get("IR_ALLOW_NESTED") != "1":
        print("  ⚠ Started from inside a coding assistant (CLAUDECODE=1). You can read matters and records,", flush=True)
        print("    but STARTING A SESSION FROM THIS PAGE WILL BE REFUSED: sessions must not nest. Stop this", flush=True)
        print("    and run `anteriora home` in an ordinary terminal window instead.\n", flush=True)
    class HomeServer(uvicorn.Server):
        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            # Uvicorn sets started only after binding the listening socket. Opening the browser
            # before this point gives Firefox a connection refusal on its first request.
            if self.started and reuse:
                write_running(home.port, home.token)
            if self.started and open_browser:
                await asyncio.to_thread(launch_browser, url)

    reuse = _reuse_enabled()
    # timeout_graceful_shutdown: Ctrl-C and `kill` must end this, not wait on whatever request a
    # browser tab happens to be holding open.
    server = HomeServer(uvicorn.Config(home.app(), host="127.0.0.1", port=home.port,
                                      log_level="warning", timeout_graceful_shutdown=5))
    if os.environ.get("IR_PROBANT_NO_BROWSER") != "1":    # the Mac app quits as an app; the page offers no Quit there
        home.quit = lambda: setattr(server, "should_exit", True)
    try:
        server.run()
    finally:
        if reuse:
            clear_running(home.token)
    return 0
