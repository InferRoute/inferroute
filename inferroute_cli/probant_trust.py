"""What the user is told about a Probant session's protection — in plain words, derived from checks.

One summary, rendered twice: as the terminal card `anteriora open` shows before the agent starts, and as
the trust panel of the local browser page (`anteriora open --web`). Both read the dict `build()` returns,
so the two surfaces cannot say different things.

The rules this module keeps:

- Every ✓ comes from a check that ran for THIS launch: the model enclave's receipt, the search verifier's
  live `/enclave` result, the confinement label the launcher decided. No line is drawn from intent.
- A plain sentence may only claim what its check proves. Where the honest sentence is conditional (the AI
  machine's software; what any machine does with data it holds), the condition is on the page, not in a
  footnote the reader must go looking for.
- The operator of the AI machine is "its operator". The page never names a provider or prints a host.
- The technical detail is kept, one level down (`technical` rows, `anteriora proof`), for the reader who
  wants it. It is never the first thing a reader meets.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

# Item states. "info" is for lines that describe how the session works rather than a check.
OK, WARN, FAIL, OFF, INFO = "ok", "warn", "fail", "off", "info"


def machines_served(receipt) -> int:
    """How many DISTINCT enclaves served this session, from the record rather than from intent.

    Not a continuity question. Measured across 955 receipts on one device, 20% of sessions were already
    served by more than one machine — up to five — because a session re-pins when its instance stops
    offering nonces or fails a re-check. "Only that machine can open it" was shown to those users too.
    """
    seen = set()
    for row in (getattr(receipt, "served_by", None) or []):
        iid = ((row or {}).get("instance") or {}).get("id")
        if iid:
            seen.add(iid)
    if not seen:
        inst = (getattr(receipt, "instance", None) or {}).get("id")
        return 1 if inst else 0
    return len(seen)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hhmm(iso: str) -> str:
    """Local wall-clock HH:MM for a UTC ISO stamp — the reader's clock, not UTC."""
    try:
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone().strftime("%H:%M")
    except (TypeError, ValueError):
        return (iso or "")[11:16]


def _local_stamp(iso: str) -> str:
    try:
        return datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).astimezone().strftime("%d %b %Y, %H:%M")
    except (TypeError, ValueError):
        return iso


def _check(receipt: Any, name: str) -> Optional[dict]:
    c = (getattr(receipt, "checks", None) or {}).get(name)
    return c if isinstance(c, dict) else None


def _ok(receipt: Any, name: str) -> bool:
    c = _check(receipt, name)
    return bool(c and c.get("ok"))


def ai_item(receipt: Any) -> Dict[str, Any]:
    from inferroute_local.confidential import attest
    names = [n for n in (*attest.REQUIRED, *attest.REQUIRED_ONLINE) if _check(receipt, n) is not None]
    technical = [{"label": (_check(receipt, n) or {}).get("label") or attest.LABELS.get(n, (n, ""))[0],
                  "ok": _ok(receipt, n), "value": str((_check(receipt, n) or {}).get("why", ""))} for n in names]
    verified = getattr(receipt, "verdict", "") == "confidential" and bool(names) and all(_ok(receipt, n) for n in names)
    if not verified:
        reason = getattr(receipt, "refusal", "") or "the checks did not pass"
        return {"key": "ai", "state": FAIL, "title": "AI assistant",
                "summary": "Could not be verified, so nothing was sent to it.",
                "points": [f"Reason: {reason}."], "more": [], "technical": technical}
    more = ["The assistant program runs on this computer; the AI model answers inside sealed hardware."]
    if _ok(receipt, "tdx_shape"):
        gpus = " Its GPUs were checked by NVIDIA." if _ok(receipt, "gpu_verified") else ""
        more.append("Genuine sealed hardware (Intel TDX), with debugging switched off." + gpus)
    if _ok(receipt, "build_recorded"):
        more.append("Its measured firmware and start-up match a build InferRoute has on record. "
                    "This does not measure all the software that handles your text.")
    # "IS ANYTHING KEPT?" — asked by four of five naive readers and answered on no screen. One of them:
    # "It says opened, never says deleted. Does it sit there?" It is the question a person with an
    # unfiled invention actually has, and the card talked about encryption instead.
    #
    # The honest answer differs by lane and the difference is the point. For the SEARCH machine there is
    # a signed, graded plaintext-handling contract: logging, crash dumps and unencrypted scratch are
    # denied by the policy the hardware signature covers. For the AI machine there is nothing
    # comparable — retention is its operator's claim, which is exactly what attest.LIMITATIONS
    # build-review already says in a parenthetical nobody reaches.
    # Where it belongs: a description of how the session behaves, beside the other descriptions, not
    # filed under Limitations where the word itself told four readers it was bad news.
    more.append("A session is not tied to one machine. If the one serving it stops responding, this "
                "computer checks another and the session continues there — which may mean a different "
                "model. Each is checked before anything is sent to it, and the receipt names them all.")
    if _ok(receipt, "e2e_key_bound"):
        more.append("Your text is encrypted on this computer to a key the machine's own hardware report "
                    "commits to. The network receives ciphertext; software inside the machine handles plaintext.")
    points = []
    if _ok(receipt, "tdx_shape") and _ok(receipt, "build_recorded"):
        # "SO WHICH IS IT — YOU CHECKED WHAT'S RUNNING, OR YOU CHECKED THE DOORFRAME AND NOT THE ROOM?"
        # A reader put that to the old tick, which said "running a build InferRoute has on record" while
        # the limitation underneath said the measurements cover firmware, boot chain and a short list of
        # configuration files, NOT the filesystem the model runs from. Both were written by us and they
        # do not agree; the tick was claiming the room.
        # 2026-10-13: the accepted builds (guest 1.4.x) measure the operating system too, not only firmware and
        # start-up; what stays unmeasured is what the machine loads after starting. Same facts as build-review.
        points.append("Genuine sealed hardware. The parts of its software that are measured — firmware, "
                      "start-up and the operating system — match a build InferRoute has on record.")
    if _ok(receipt, "e2e_key_bound"):
        # THE CONDITION IS ON THE PAGE, which is this module's own rule and the one this sentence broke.
        # It read "only that machine can open it" — singular, unconditional. A session re-pins whenever
        # its machine stops offering nonces or fails a re-check, so across 955 receipts on one device
        # 20% were served by MORE THAN ONE machine, up to five. Those users were shown the singular
        # sentence too. This is a correction, not a concession to a new feature.
        #
        # What survives is the guarantee that was always the real one and is stronger than it sounds:
        # never an UNVERIFIED machine. The count is stated rather than hedged, so the ordinary
        # single-machine session still says something definite.
        # THE COUNT WAS NEVER THE GUARANTEE. Henry, 2026-09-30: "i dont understand why allowing
        # machines to switch has to weaken the claim." It does not, and four rounds of wording were
        # spent on a problem I invented.
        #
        # Every request is sealed to ONE machine's key (session.py: seal_request(pinned.pubkey_b64)),
        # and `e2e_key_bound` verifies that that machine's hardware quote commits to that key before
        # anything is sent. So for every request, exactly one machine can open it, and it proved it held
        # the key first. That is identical whether a session uses one machine or five.
        #
        # The old sentence conflated the guarantee — only verified hardware can open your text — with an
        # incidental fact about how many machines happened to be involved. Conditioning it meant
        # apologising for a number that was never the promise, and the readers reacted to the apology
        # rather than to any risk: "the effort is what worries me."
        #
        # So: the guarantee is stated unconditionally, and the count is reported as a fact, the way a
        # meter reading is. It is NOT a limitation — a limitation is something we cannot prove, and this
        # is something we do and can show.
        n = machines_served(receipt)
        points.append("Your text leaves this computer sealed, and can be opened only inside hardware "
                      "this computer checked first.")
        # A COUNT UNDER A TICK READS AS A PROMISE. The fifth reader: "'One machine has opened it' up
        # top versus 'a session is not tied to one machine' — one, or several? Which is it?" Both were
        # true and they still fought, because a ✓ announces a guarantee and this is data. Written as a
        # field, which nobody reads as a promise.
        # ONE LINE, so there is no second statement to argue with. As a separate line the count kept
        # reading as a guarantee — "I read it as a guarantee the first time. It isn't" — because it sat
        # beside a description saying another machine may take over. Merged, it is plainly a running
        # count with its own condition attached.
        points.append(f"Machines that have opened it so far: {n}. If one stops responding another takes "
                      f"over, checked the same way first; the receipt names them all.")
    warn_ids = {"new-build", "pending-build"}
    caveats = [str(lim.get("text", "")) for lim in (getattr(receipt, "limitations", None) or [])
               if isinstance(lim, dict) and lim.get("id") in warn_ids]
    return {"key": "ai", "state": WARN if caveats else OK, "title": "AI assistant",
            "summary": "Sealed machine, checked locally at "
                       f"{_hhmm(getattr(receipt, 'verified_at', '') or getattr(receipt, 'started_at', ''))}.",
            "points": points + caveats, "more": more + caveats, "technical": technical}


def _plain_search_refusal(refusal: str) -> str:
    r = (refusal or "").lower()
    if any(m in r for m in ("did not answer", "unreachable", "connection", "timed out", "timeout", "refused to connect")):
        return "The search machine isn't answering; it may not be running right now."
    return f"Reason: {refusal or 'the checks did not pass'}."


IDENTITY_STEP = "enclave identity"
CONTRACT_STEP = "plaintext-handling contract is present"
TOO_OLD_WORDS = ("This version of Anteriora is too old for the current search machine. Run the install command "
                 "again to update.")


def search_contract_too_new(search: Optional[dict]) -> bool:
    """True when the search machine proved it is InferRoute's (its identity step passed) but its handling contract
    is not one this client knows. The verifier reports "missing or unrecognized" as one step; a machine on the
    signed reference whose contract is unknown here is, in practice, a NEWER machine than this client (a contract
    leaves the known set only with a client release). An unidentified machine never gets this advice."""
    if not isinstance(search, dict) or search.get("ok"):
        return False
    rows = [s for s in (search.get("steps") or []) if isinstance(s, dict)]
    contract_failed = any(str(s.get("step", "")) == CONTRACT_STEP and not s.get("ok") for s in rows)
    identity = [s for s in rows if str(s.get("step", "")).startswith(IDENTITY_STEP)]
    return contract_failed and bool(identity) and all(s.get("ok") for s in identity)


REACHABLE_STEP = "search enclave reachable"


def search_offline(search: Optional[dict]) -> bool:
    """True when the search machine was NOT REACHED at all: no answer at its address (the name does not
    resolve, the connection is refused, or it timed out). That is an outage, not a trust failure, and it is
    said as one.

    Decided from the verifier's own first step, which already tells the two apart: "nothing answered" is a
    connection failure, while an HTTP error or an unreadable reply means something IS listening there, and
    that stays a failed verification. Any other failed step, or any step that passed, means the machine was
    reached, so the answer is False. This changes the wording only: either way nothing was sealed or sent,
    because nothing is sent before every check passes."""
    if not isinstance(search, dict) or search.get("ok"):
        return False
    steps = [s for s in (search.get("steps") or []) if isinstance(s, dict)]
    return (len(steps) == 1 and steps[0].get("step") == REACHABLE_STEP and not steps[0].get("ok")
            and str(steps[0].get("detail") or "").startswith("nothing answered"))


def search_is_inferroutes(search: Optional[dict]) -> bool:
    """Two facts, both required: the signed reference is authentic (signature and kind, checked by the
    verifier at startup) AND this enclave matches it (the identity step, run live). The first alone would
    assert an identity nobody compared against the machine."""
    if not search or not search.get("ok"):
        return False
    authentic = bool((search.get("reference") or {}).get("ok"))
    matched = any(isinstance(st, dict) and str(st.get("step", "")).startswith(IDENTITY_STEP) and st.get("ok")
                  for st in search.get("steps") or [])
    return authentic and matched


# What the TDX search lane may say about outside verification. ONE place, because the day someone outside
# InferRoute rebuilds the image this sentence changes, and two copies would disagree with each other.
TDX_OUTSIDE_CHECK = ("An independent check is under way: InferRoute has asked outside security researchers to "
                     "rebuild the image and check the live machine. No one outside InferRoute has completed it yet.")
TDX_CAVEAT = "All of this holds unless Intel's chip or Google's firmware were compromised."
TDX_PUBLIC_LOG = ("InferRoute's signed list of the machines this computer accepts is on a public log that independent "
                  "witnesses countersign, so it cannot have been shown to you alone; this computer refuses a list "
                  "that is not there.")


def search_is_tdx(search: Optional[dict]) -> bool:
    """The verifier reports which hardware answered; only a checked Intel TDX offer carries tee=intel-tdx."""
    return bool(search) and (search.get("enclave") or {}).get("tee") == "intel-tdx"


def search_item(search: Optional[dict], date_bound: str = "", mode: str = "matter") -> Dict[str, Any]:
    if search is None and mode == "names":
        return {"key": "search", "state": INFO, "title": "Trademark search",
                "summary": "Runs on this computer, against a local copy of public trademark registers.",
                "points": ["A name the assistant searches is not sent to any register, search engine or website."],
                "more": ["Patent search is not used for a name check."],
                "technical": []}
    if search is None and mode == "intake":
        # Reading a document is not searching, and saying "not set up" here would be false as well as
        # alarming: no search tool is offered in this mode, so none can be used.
        return {"key": "search", "state": INFO, "title": "Patent search",
                "summary": "Not used while reading a document.",
                "points": ["The assistant has no search tool in this mode, so this session sends none of the "
                           "document to a search machine."],
                "more": ["Open a matter from what it proposes, and the search machine is checked then."],
                "technical": []}
    if search is None:
        return {"key": "search", "state": OFF, "title": "Patent search",
                "summary": "Not set up on this computer, so nothing is sent to a search machine.",
                "points": ["The assistant cannot search, so none of this matter is sent to a search machine."],
                "more": ["You can still work with the assistant on the disclosure.",
                         "Set a search machine up when you want prior art; this computer will check it then."],
                "technical": []}
    steps = search.get("steps") or []
    technical = [{"label": str(s.get("step", "")), "ok": bool(s.get("ok")), "value": str(s.get("detail", ""))}
                 for s in steps if isinstance(s, dict)]
    if search_offline(search):
        # AN OUTAGE IS NOT A TRUST FAILURE. The 0.9.124 test read a red cross and "Could not be verified" for
        # a machine that was simply switched off, and took it for a security problem. Neutral, and it says the
        # one thing that matters: nothing went to it.
        return {"key": "search", "state": OFF, "title": "Patent search", "offline": True,
                "summary": "Not available right now, nothing was sent to it.",
                "points": ["This computer could not reach the search machine, so the assistant cannot search "
                           "for now. Nothing about this matter was sent to it."],
                "more": ["Before any search, this computer checks the search machine. It did not answer, so "
                         "it was not checked and nothing was sent. Searches can run again once it answers and "
                         "passes its checks; use \"Check the machines again\" to look."],
                "technical": []}
    if not search.get("ok") and isinstance(search.get("gate_refusal"), dict):
        # REFUSED BY INFERROUTE'S SEARCH SERVICE (the gate in front of the machine): an account, permit or service
        # answer, not a check of the machine. Never "could not be verified" (ir_search_gate).
        return {"key": "search", "state": OFF, "title": "Patent search",
                "summary": "Not available right now, nothing was sent to it.",
                "points": [str(search.get("refusal") or "InferRoute's search service did not let the search through.")],
                "more": ["This is InferRoute's search service answering, not a check of the search machine: the "
                         "machine itself is checked before every search, and nothing is sent unless it passes."],
                "technical": technical}
    if not search.get("ok"):
        points = [_plain_search_refusal(str(search.get("refusal") or ""))]
        if search_contract_too_new(search):
            # 15 Nov 2026, the v19 switch: 0.9.139 met a genuine InferRoute machine whose handling contract it did not
            # know, and said only "plaintext-handling contract … refusing to seal". Nothing told the person to update.
            # Wording cleared by anteriora-lead. Still refused, still nothing sent; only the advice is new.
            points.insert(0, TOO_OLD_WORDS)
        return {"key": "search", "state": FAIL, "title": "Patent search",
                "summary": "Could not be verified, so no search will be sent.",
                "points": points, "more": [], "technical": technical}
    # The item's state is derived from every row it shows. The verifier's `ok` is the conjunction of its steps,
    # so this should never fire; if the two ever disagree, a red cross under "More" must not sit below a tick.
    unpassed = [r["label"] for r in technical if not r["ok"]]
    enclave = search.get("enclave") or {}
    ref = {"ok": search_is_inferroutes(search)}
    identity = ("with a deployment fingerprint matching InferRoute's signed reference" if ref.get("ok")
                else f"with the deployment fingerprint this computer expects ({str(enclave.get('host_data', ''))[:8]})")
    points = [f"Genuine sealed hardware, {identity}."]
    if date_bound:
        points.append(f"Only documents published before {date_bound}; the assistant can't change that.")
    if search_is_tdx(search):
        # THE LIVE LANE since 1 Nov 2026: InferRoute's own boot image on Intel TDX at Google Cloud. Said as
        # established only what the checks above establish; the outside check is REQUESTED, not done, and the
        # page says so until someone outside InferRoute has rebuilt the image (REBUILD.md "Status").
        more = ["Genuine sealed hardware (Intel TDX on Google Cloud), confirmed with Intel's and Google's own "
                "keys, with debugging switched off.",
                ("Its boot image matches InferRoute's signed reference. That image is built from source "
                 "InferRoute publishes, and anyone can rebuild it and compare (inferroute.ai/build/REBUILD.md)."
                 if ref.get("ok") else
                 "Its boot image matches this computer's configuration. InferRoute's signed reference has not "
                 "been verified here."),
                "Your search text is encrypted here and only that machine can open it; each answer comes back "
                "encrypted to this computer alone. Not InferRoute, not Google, can read it on the way or inside.",
                "The machine's software is written to keep no copy of your text; you can read that in the "
                "published source.",
                # 0.9.138: setup refuses a reference that is not on the log (probant_search_setup.check_on_public_log),
                # so on this client every TDX search ran under a reference that was publicly logged.
                TDX_PUBLIC_LOG,
                TDX_OUTSIDE_CHECK,
                TDX_CAVEAT]
    else:
        more = ["Genuine sealed hardware (AMD SEV-SNP on Microsoft Azure), confirmed with AMD's and Microsoft's own keys.",
                ("Its deployment fingerprint matches InferRoute's signed reference. This is not an independent "
                 "rebuild of the software that ran."
                 if ref.get("ok") else
                 "Its deployment fingerprint matches this computer's configuration. InferRoute's signed "
                 "reference has not been verified here."),
                "Your search text is encrypted here and only that machine can open it; each answer comes back "
                "encrypted to this computer alone.",
                # The strong half of the retention answer, and it is ENFORCED rather than promised: those
                # three denials are in the container policy that the signed HOST_DATA is the hash of.
                "Hardware and fingerprint checks do not independently establish whether the software "
                "retains or discloses plaintext."]
    if date_bound:
        more.append(f"Only documents published before {date_bound} are returned. The limit is kept on this "
                    "computer, out of the assistant's reach.")
    if search.get("test_roots"):
        return {"key": "search", "state": WARN, "title": "Patent search",
                "summary": "TEST machine: checked against test keys, not a real verification.",
                "points": points, "more": more, "technical": technical}
    if unpassed:
        return {"key": "search", "state": WARN, "title": "Patent search",
                "summary": ("One of its checks did not pass; see More." if len(unpassed) == 1 else
                            f"{len(unpassed)} of its checks did not pass; see More."),
                "points": points, "more": more, "technical": technical}
    return {"key": "search", "state": OK, "title": "Patent search",
            # "run by InferRoute" is an identity claim: only the signed reference, checked here, earns it.
            "summary": (f"Sealed machine run by InferRoute, checked locally at {_hhmm(_now())}." if ref.get("ok")
                        else f"Sealed machine, checked locally at {_hhmm(_now())}."),
            "points": points, "more": more, "technical": technical}


BROWSER_POINT = ("This page is served by this computer alone. It loads nothing from the internet and never turns "
                 "what the assistant writes into a link.")


# WHETHER A RECORDED CONFINEMENT LINE MEANS "CLOSED BOX" — decided HERE and nowhere else.
#
# Three places asked this of the same string, each with its own copy of the test: this panel, the home page's
# session list, and the exported record's "At a glance". When the macOS VM label was added, one copy learned
# it and two did not, so a VM session would have read "closed box" on the page that ran it, "not fully boxed"
# on the home page, and "only partly boxed" in the record its user keeps. Two instruments that share one
# belief are one instrument; three copies of one belief are three chances to disagree with yourself.
#
# Both lines are stamped host-side and only where the mechanism actually applied: the Linux one by the netns
# sandbox, the VM one only while the guest has reported its own confinement preflight and is still running.
CLOSED_BOX_LABELS = ("require, address-level", "require, Linux VM")


def closed_box(label: str) -> bool:
    return str(label or "").startswith(CLOSED_BOX_LABELS)


def computer_item(confinement: str, surface: str = "terminal") -> Dict[str, Any]:
    label = confinement or ""
    technical = [{"label": "confinement", "ok": True, "value": label}]
    browser = [BROWSER_POINT] if surface == "browser" else []
    if closed_box(label):
        return {"key": "computer", "state": OK, "title": "This computer",
                "summary": "The assistant works in a closed box.",
                "points": ["No internet, and no files beyond this matter's folder."] + browser,
                "more": ["It has no internet connection. Its only ways out are the two sealed machines above, "
                         "through this computer's own checks.",
                         "It sees only this matter's folder. Your other files don't exist inside the box."] + browser,
                "technical": technical}
    # A PLATFORM WITHOUT OS CONFINEMENT IS NOT A DEVELOPER BYPASS. Those were one state, so a macOS
    # session — where Landlock never existed to disable — was told "developer mode, don't use this with a
    # client matter". That is wrong twice: the professional disabled nothing, and the sentence describes an
    # exposure that is not theirs. What is still enforced there is the tool set, and it covers the two
    # things that matter: the assistant cannot read files beyond this matter (no `read`, no `grep`, no
    # shell) and has no way to reach the internet (no fetch tool), with writes fenced to the matter folder
    # by the tool itself. What is missing is the kernel backstop UNDER those limits.
    if label.startswith("tool-level only"):
        return {"key": "computer", "state": WARN, "title": "This computer",
                "summary": "Limited by the assistant's own tools, not by this operating system.",
                "points": ["It has no way to reach the internet, and cannot read files beyond this matter.",
                           "Its writes are confined to this matter's folder."] + browser,
                "more": ["The assistant has no shell and no way to fetch anything: its only ways out are "
                         "the two sealed machines above, through this computer's own checks.",
                         "It cannot open your other files — the tool that reads is restricted to this "
                         "matter, and the general-purpose read and search tools are not given to it.",
                         "What is missing here, and present on Linux, is the operating system enforcing "
                         "those limits underneath. On Linux the kernel refuses the access as well as the "
                         "tool; here the tool refuses it alone. A fault in the assistant's own tools would "
                         "therefore have no second barrier behind it."] + browser,
                "technical": technical}
    if label.startswith("unconfined") or label == "not confined":
        return {"key": "computer", "state": FAIL, "title": "This computer",
                "summary": "NOT boxed — confinement was deliberately turned off here. Don't use this with a client matter.",
                "points": ["The assistant could reach the internet and read other files."],
                "more": [], "technical": technical}
    return {"key": "computer", "state": WARN, "title": "This computer",
            "summary": "The assistant is only partly boxed.",
            "points": ["It can read other files here; the full box needs a one-time setup on this machine."],
            "more": ["Its network is limited by port number rather than by address, and file reads are not "
                     "confined. Run scripts/install-confine-profile.sh once (it needs an administrator)."],
            "technical": technical}


# What the professional controls. NOT a fourth item in the chain (Henry, 20 Sep: "do we really need this? it
# doesn't look very positive"): among three verified checks it drew a hollow dot, which reads as something
# that did not pass, and "no search leaves without your OK" reads as a restriction rather than as control.
# One positive line under the chain instead — the facts are unchanged, and each is visible where it acts:
# the approval dialog, the marks panel, the exported record.
CONTROL_NOTE = "You approve the first search, your marks are yours alone, and the record is yours to export."


EXPLAINER = ("Sealed hardware keeps its memory encrypted from the cloud host. This computer checks the hardware "
             "evidence before sending text encrypted to its key. Software inside the machine can read that text; "
             "these checks do not prove what it does with it.")


def limits(search_state: str, search_is_ours: bool = False, surface: str = "terminal",
           search_tdx: bool = False) -> List[str]:
    out = ["These checks establish hardware and key bindings, not end-to-end confidentiality. "
           "They do not prove that software inside a machine cannot retain or disclose plaintext. "
           "Cloud platform components inside that boundary remain part of the trust set.",
           "The AI check measures firmware, start-up and the operating system, not the model-serving "
           "software the machine loads after it starts.",
           "The network carries encrypted text, but timing and message sizes remain visible."]
    if search_state in (OK, WARN) and search_tdx:
        out.append("The search machine's boot image "
                   + ("matches InferRoute's signed reference" if search_is_ours else
                      "matches this computer's configuration")
                   + " and is built from published source; no one outside InferRoute has rebuilt it yet "
                     "(an independent check is under way).")
        out.append("Each search reply is padded to one size and leaves at a fixed time (12 s for a search, "
                   "150 s for a survey), so its size and timing show only which of the two it was. When "
                   "searches are made, and how many, stay visible.")
        out.append("InferRoute's search gate records your account and the time of each search, to count it "
                   "against what you bought. It never sees what you searched.")
        out.append("A search finds related documents. It doesn't prove novelty, or that nothing else exists.")
    elif search_state in (OK, WARN):
        out.append("The search deployment fingerprint "
                   + ("matches InferRoute's signed reference" if search_is_ours else
                      "matches this computer's configuration")
                   + "; an independent source-to-deployed-image proof is still missing.")
        out.append("A search finds related documents. It doesn't prove novelty, or that nothing else exists.")
    if surface == "browser":
        out.append("Browser extensions allowed to read every page can read this one too. For client matters, use "
                   "a browser profile without extensions.")
    return out


def build(receipt: Any, search: Optional[dict], confinement: str, *, matter: str = "", date_bound: str = "",
          surface: str = "terminal", mode: str = "matter") -> Dict[str, Any]:
    """`surface`: "terminal" or "browser" — the browser page adds what it guarantees and what it can't.
    `mode`: "matter" or "intake" (reading a document to propose matters; no search tool is offered)."""
    items = [ai_item(receipt), search_item(search, date_bound, mode), computer_item(confinement, surface)]
    states = {i["key"]: i["state"] for i in items}
    if states["ai"] == FAIL:
        verdict, headline = "blocked", "Not opened: the AI machine could not be verified, so nothing was sent."
    elif any(i["state"] in (FAIL, WARN) for i in items):        # every item shown, none left out by name
        verdict, headline = "limited", "Partly checked. Read the items marked below before sending an invention's details."
    else:
        # A MISSING search is not a WEAKENED protection (Henry, 22 Sep: "if this is just the mcp not being up
        # why do we need to tell the user 'Partly protected'"). With no search there is no second machine and
        # no route off this computer at all — strictly MORE confidentiality, and reporting it as "Partly
        # protected" tells a professional their client's invention is at risk when the opposite is true.
        # The same reasoning is already written into search_item()'s intake branch; this path contradicted it.
        # What changes is the COUNT of sealed machines, which must not claim two when one was checked.
        verdict = "private"
        if mode == "names":
            headline = ("Sealed hardware checked for this session: the AI model. Text is sealed on this computer to "
                        "the verified machine, and the trademark search runs on this computer.")
        elif states["search"] == OK:
            headline = ("Sealed hardware checked for this session: the AI model and the patent search service. "
                        "Text is sealed on this computer to the verified machine it goes to.")
        else:
            missing = ("no patent search is set up on this computer" if states["search"] == OFF
                       else "no search tool is offered while reading a document")
            # Said precisely (claims-v3: never an absolute "nothing leaves this computer"): this SESSION sends
            # nothing to a search machine, because it has no way to. Text does go to the checked AI machine.
            headline = ("Sealed hardware checked for this session: the AI model. Text is sealed on this "
                        f"computer to the verified machine; {missing}, so this session sends nothing to a "
                        "search machine.")
            if items[1].get("offline"):
                headline = ("Sealed hardware checked for this session: the AI model. Text is sealed on this "
                            "computer to the verified machine. Patent search is offline right now, so "
                            "nothing is sent to it.")
    return {"schema": "inferroute.probant-trust/1", "verdict": verdict, "headline": headline, "explainer": EXPLAINER,
            "items": items, "control_note": CONTROL_NOTE,
            "limits": limits(states["search"], search_is_inferroutes(search), surface, search_tdx=search_is_tdx(search)), "mode": mode, "surface": surface, "matter": matter, "date_bound": date_bound, "checked_at": _now()}


# ───────────────────────── terminal ─────────────────────────

_MARK = {OK: ("✓", "spring_green3"), WARN: ("◐", "dark_orange"), FAIL: ("✗", "red"), OFF: ("○", "grey58"), INFO: ("●", "grey70")}


def render_card(summary: Dict[str, Any], console: Any = None) -> None:
    from rich import box
    from rich.console import Console, Group
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    console = console or Console()
    colour = {"private": "spring_green3", "limited": "dark_orange", "blocked": "red"}[summary["verdict"]]
    t = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1), expand=False)
    t.add_column(width=2)
    t.add_column(width=15)
    t.add_column(overflow="fold")
    for it in summary["items"]:
        sym, style = _MARK[it["state"]]
        t.add_row(Text(sym, style=style), Text(it["title"], style="bold"), Text(it["summary"], style="bold" if it["state"] in (FAIL, WARN) else None))
        for w in it["points"]:
            t.add_row(Text(""), Text(""), Text(w, style="grey58"))
    lim = Table(box=None, show_header=False, pad_edge=False, padding=(0, 1), expand=False)
    lim.add_column(width=2)
    lim.add_column(overflow="fold", style="grey58")
    for line in summary["limits"]:
        lim.add_row(Text("○", style="grey58"), Text(line))
    title = "🔒 " + (summary.get("matter") or "Anteriora session").replace("/", " / ")
    body = Group(Text(summary["headline"], style=f"bold {colour}"), Text(summary["explainer"], style="grey58"), Text(""), t,
                 Text("  " + summary.get("control_note", ""), style="grey58"), Text(""),
                 Text("What this can't prove", style="bold"), lim, Text(""),
                 Text(f"Full technical proof: anteriora proof {summary.get('matter') or ''}".rstrip(), style="grey58"))
    width = min(console.width, 88)
    console.print(Panel(body, title=f"[bold]{title}[/]", subtitle=f"[grey58]checked {_local_stamp(summary['checked_at'])}[/]",
                        border_style=colour, box=box.ROUNDED, width=width, padding=(1, 2)))


def render_howto(matter: str, console: Any = None) -> None:
    from rich.console import Console
    from rich.text import Text
    console = console or Console()
    rows = [("In the session", "ask for a prior-art survey of the disclosure in this folder"),
            ("", "/relevant US-1234567-B2  mark a result (also /not-relevant, /known, /marks)"),
            ("", "/next 2  send the assistant's suggested next step number 2"),
            ("", "/proof  show the checks again · /quit  leave"),
            ("Afterwards", f"anteriora export {matter}   the record to keep")]
    for head, text in rows:
        console.print(Text.assemble((f"  {head:<16}", "bold"), (text, "grey70")), soft_wrap=True)
    console.print("")
