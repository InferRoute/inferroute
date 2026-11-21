"""TEST-ONLY. The 0.9.144 drafting-length check (anteriora-lead, 21 Nov): what does the APP's assistant write
for the head query and the features, on the corpus in tests/fixtures/drafting-corpus/?

For each disclosure: a fresh temp matter folder holding only disclosure.md; Pi launched the way the app
launches it (pi_attested.env_argv: -ne -e <extension> -na -nc, the pinned contract as the system prompt, the
matter tool set with the search tools); the extension is a PATCHED COPY (patch_extension.py) whose two search
tools record what the assistant wrote, with the shipped refusal functions, and stop the process before any
search call. The first message is the app's own "Search deeply" button text (probant_web/app.js DEEP).

Two lanes:
  --fake   a local scripted model (no network at all): proves the plumbing. Free.
  --live   the real confidential lane (confidential._open_session, PROBANT_MODEL), single session.
           Costs money; needs --budget-usd and --i-have-approval. Never run by default.

Search never leaves this machine: IR_SEARCH_ENDPOINT points at a local stub that answers 503 to everything
and counts what it was asked; no search verifier is started, so no wake, permit or unit path exists.

Output: one JSON line per disclosure in <out>/drafts.jsonl (lengths and counts only, never text), plus
<out>/summary.json (per language max and p95).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import patch_extension  # noqa: E402

CORPUS = ROOT / "tests" / "fixtures" / "drafting-corpus"
# The app's "Search deeply" button (probant_web/app.js const DEEP), checked against the page source below.
DEEP = "Search deeply: put the whole disclosure, its features, and my marks to the search machine"
MAX_MODEL_REQUESTS = 8          # per disclosure: read the file, maybe think, then the search call
TIMEOUT_S = 420


def deep_button_text() -> str:
    js = (ROOT / "inferroute_cli" / "probant_web" / "app.js").read_text()
    if f'const DEEP = "{DEEP}";' not in js:
        raise SystemExit("the page's DEEP button text changed: update run.py so the first message is the app's")
    return DEEP


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ── the search stub: fails closed, counts every request ──────────────────────────────────────────────────
class _SearchStub(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, *a):
        pass

    def _refuse(self):
        type(self).hits.append((self.command, self.path))
        body = b'{"ok": false, "refusal": "drafting-check stub: no search machine"}'
        self.send_response(503)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _refuse


def start_search_stub():
    srv = ThreadingHTTPServer(("127.0.0.1", _free_port()), _SearchStub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


# ── the fake model (dry run) ─────────────────────────────────────────────────────────────────────────────
def start_fake_model(script):
    """`script(n, body) -> (name, args) | None`: the n-th chat request's tool call, or None for plain text."""
    seen = {"n": 0}

    class Model(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path != "/confidential/receipt":
                self.send_error(404)
                return
            body = json.dumps({
                "verdict": "confidential", "model_short": "fake", "verified_at": "2026-11-21T00:00:00Z",
                "transport": "drafting-check fake", "instance": {"id": "00000000", "gpu_count": 0},
                "checks": {"fake": {"ok": True, "label": "fake check", "why": "drafting-check dry run"}},
                "limitations": [], "e2ee": {}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))) or b"{}")
            seen["n"] += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()

            def chunk(delta, finish=None):
                obj = {"id": "fake", "object": "chat.completion.chunk", "model": "fake",
                       "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
                if finish:
                    obj["usage"] = {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
                self.wfile.write(b"data: " + json.dumps(obj).encode() + b"\n\n")
                self.wfile.flush()

            call = script(seen["n"], body)
            if call:
                name, args = call
                chunk({"role": "assistant", "content": None, "tool_calls": [
                    {"index": 0, "id": f"call_{seen['n']}", "type": "function",
                     "function": {"name": name, "arguments": json.dumps(args)}}]})
                chunk({}, "tool_calls")
            else:
                chunk({"role": "assistant", "content": "fake answer"})
                chunk({}, "stop")
            self.wfile.write(b"data: [DONE]\n\n")
            self.wfile.flush()
            self.close_connection = True

    srv = ThreadingHTTPServer(("127.0.0.1", _free_port()), Model)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", seen


def fake_script_for(disclosure: str, head_chars: int):
    """Read the file, then a deep search whose head text is `head_chars` long, with two features."""
    words = (disclosure.split() * 50)
    head = "Test title. " + " ".join(words)
    head = head[:head_chars].rstrip()
    feats = ["First feature. " + " ".join(words[:60]), "Second feature. " + " ".join(words[60:130])]

    def script(n, body):
        if n == 1:
            return ("read_matter_file", {})
        if n == 2:
            return ("deep_prior_art_search", {"text": head, "features": feats})
        return None
    return script


# ── one disclosure ───────────────────────────────────────────────────────────────────────────────────────
class Budget:
    """Conservative spend estimate on the live lane: request and response BYTES/4 as tokens, priced at the
    catalog's input and output rates. SSE framing makes the response count high, which errs on the safe side."""

    def __init__(self, cap_usd: float, price: dict):
        self.cap = cap_usd
        self.inp = float(price.get("input") or 0)
        self.out = float(price.get("output") or 0)
        self.in_bytes = 0
        self.out_bytes = 0
        # The lane's own usage figures (the `usage` object the sealed endpoint returns per request), summed.
        # This is what the run reports as spend; the byte count is kept beside it as the over-estimate.
        self.usage_in = 0
        self.usage_out = 0
        self.requests_without_usage = 0
        # When the lane reports no usage: output tokens estimated from the generated TEXT in the SSE deltas
        # (content, reasoning, tool-call arguments) at 3 characters per token, which over-counts; input from
        # the request bytes at 4 per token, which over-counts too (JSON escaping).
        self.out_text_chars = 0

    @property
    def spent_bytes(self) -> float:
        return (self.in_bytes / 4 * self.inp + self.out_bytes / 4 * self.out) / 1e6

    @property
    def spent_usage(self) -> float:
        return (self.usage_in * self.inp + self.usage_out * self.out) / 1e6

    @property
    def spent_text(self) -> float:
        return (self.in_bytes / 4 * self.inp + self.out_text_chars / 3 * self.out) / 1e6

    @property
    def spent(self) -> float:
        # Reported usage when every request reported it; otherwise the text-based estimate.
        return self.spent_text if self.requests_without_usage else self.spent_usage

    def left(self) -> bool:
        return self.spent < self.cap


def _generated_chars(raw: bytes) -> int:
    """Characters the model generated in an SSE (or plain JSON) chat-completions body."""
    n = 0
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith(b"data:"):
            line = line[5:].strip()
        if not line.startswith(b"{"):
            continue
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        for ch in doc.get("choices") or []:
            part = ch.get("delta") or ch.get("message") or {}
            for k in ("content", "reasoning_content", "reasoning"):
                n += len(str(part.get(k) or ""))
            for tc in part.get("tool_calls") or []:
                n += len(str((tc.get("function") or {}).get("arguments") or "")) + len(str((tc.get("function") or {}).get("name") or ""))
    return n


def _last_usage(raw: bytes):
    """(input, output) tokens of the LAST usage chunk, read with the lane's OWN parser
    (translate.scan_openai_usage). The first version matched `"usage":{...}` with no nested braces and so
    missed every real chunk, which carries `prompt_tokens_details: {...}` (21 Nov: 34/34 "no usage")."""
    from inferroute_local.confidential import translate
    u: dict = {}
    for line in raw.splitlines():
        translate.scan_openai_usage(line, u)
    if not u:
        return None
    return (int(u.get("input_tokens") or 0) + int(u.get("cache_read_input_tokens") or 0), int(u.get("output_tokens") or 0))


def metered(app, budget: Budget, per_run: dict):
    """ASGI wrapper on the local sealed endpoint: counts bytes, refuses (429) once the budget or the per-run
    request cap is reached, so Pi stops instead of spending."""
    async def wrapped(scope, receive, send):
        if scope["type"] != "http" or scope.get("path") != "/v1/chat/completions":
            return await app(scope, receive, send)
        if not budget.left() or per_run["requests"] >= MAX_MODEL_REQUESTS:
            per_run["capped"] = True
            await send({"type": "http.response.start", "status": 429,
                        "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": b'{"error":"drafting-check cap"}'})
            return
        per_run["requests"] += 1

        async def rec():
            m = await receive()
            if m["type"] == "http.request":
                budget.in_bytes += len(m.get("body") or b"")
            return m

        body = bytearray()

        async def snd(m):
            if m["type"] == "http.response.body":
                b = m.get("body") or b""
                budget.out_bytes += len(b)
                body.extend(b)
            await send(m)
        try:
            return await app(scope, rec, snd)
        finally:
            budget.out_text_chars += _generated_chars(bytes(body))
            u = _last_usage(bytes(body))
            if u is None:
                budget.requests_without_usage += 1
            else:
                budget.usage_in += u[0]
                budget.usage_out += u[1]
    return wrapped


def run_pi(argv, env, cwd: Path, log: Path) -> dict:
    try:
        p = subprocess.run(argv, cwd=str(cwd), env=env, capture_output=True, text=True, timeout=TIMEOUT_S)
        rc, err = p.returncode, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, err = "timeout", (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else str(e.stderr or "")
    lines = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    return {"rc": rc, "stopped": patch_extension.STOP_MESSAGE in (err or ""), "calls": lines,
            "stderr_tail": "" if lines else (err or "")[-400:]}


def launch_env(base_url: str, key: str, alias, search_url: str, ext: Path, cfg_home: Path, log: Path,
               context_window: int, binary: str):
    from inferroute_cli import agents as agents_mod, pi_attested, confidential
    env = os.environ.copy()
    confidential.strip_provider_route(env)
    env["IR_CONFIDENTIAL"] = "1"
    env["IR_PROBANT_SURFACE"] = "terminal"
    for k in ("IR_INTAKE_DIR", "IR_CLUSTER_OUT", "IR_TM_SEARCH", "IR_INTAKE_CREATE_DRAFTS", "IR_MATTER_RECORD_DIR"):
        env.pop(k, None)
    env["INFERROUTE_HOME"] = str(cfg_home)          # config_dir scrubs <home>/pi-attested: never the user's
    env["DRAFTING_CHECK_LOG"] = str(log)
    agents_mod.put_agent_on_path(binary, env)
    old_home, old_ext = os.environ.get("INFERROUTE_HOME"), pi_attested.EXTENSION
    os.environ["INFERROUTE_HOME"] = str(cfg_home)
    pi_attested.EXTENSION = ext
    try:
        argv = pi_attested.env_argv(binary, env, ["-p", deep_button_text()], base_url=base_url, api_key=key,
                                    alias=alias, upstream_name=f"{alias.model_id} [confidential]",
                                    search_endpoint=search_url, general=False, context_window=context_window)
    finally:
        pi_attested.EXTENSION = old_ext
        if old_home is None:
            os.environ.pop("INFERROUTE_HOME", None)
        else:
            os.environ["INFERROUTE_HOME"] = old_home
    assert str(ext) in argv and "deep_prior_art_search" in argv[argv.index("--tools") + 1]
    return argv, env


def corpus_items(only: list[str] | None = None):
    """ONLY the committed synthetic corpus, never a matter folder (privacy, 21 Nov): there is no path
    argument, and a disclosure that resolves outside CORPUS (a symlink to a real matter) is refused."""
    root = CORPUS.resolve()
    for d in sorted(p for p in CORPUS.iterdir() if p.is_dir()):
        if only and d.name not in only:
            continue
        f = (d / "disclosure.md").resolve()
        if d.is_symlink() or (d / "disclosure.md").is_symlink() or root not in f.parents:
            raise SystemExit(f"{d.name}: not a file of the synthetic corpus; refusing (never a real matter)")
        meta = json.loads((d / "meta.json").read_text())
        yield d.name, meta["lang"], (d / "disclosure.md").read_text()


def summarise(rows: list[dict]) -> dict:
    def pct(xs, q):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, max(0, math.ceil(q * len(xs)) - 1))] if xs else None
    out = {}
    for lang in sorted({r["lang"] for r in rows}) + ["all"]:
        rs = [r for r in rows if (lang == "all" or r["lang"] == lang) and r.get("head_chars") is not None]
        hc = [r["head_chars"] for r in rs]
        out[lang] = {"n": len(rs), "head_chars_max": max(hc) if hc else None, "head_chars_p95": pct(hc, 0.95),
                     "refused": sum(1 for r in rs if r["refused"]),
                     "no_search_call": sum(1 for r in rows if (lang == "all" or r["lang"] == lang)
                                           and r.get("head_chars") is None)}
    return out


def row_of(name, lang, res) -> dict:
    first = res["calls"][0] if res["calls"] else None
    return {"id": name, "lang": lang, "rc": res["rc"], "stopped_before_search": res["stopped"],
            "tool": first and first["tool"], "head_chars": first and first["text_chars"],
            "head_words": first and first["text_words"], "refused": bool(first and first["refused"]),
            "refusal": first["refusal"] if first else [], "features_n": first and first["features_n"],
            "features_words": first and first["features_words"],
            "features_type": first and first["features_type"],
            "model_requests": res.get("requests"), "capped": res.get("capped", False),
            "search_stub_hits": res.get("stub_hits", 0), "search_stub_paths": res.get("stub_paths", []), "stderr_tail": res.get("stderr_tail", ""),
            "receipt_counters": res.get("receipt_counters", {})}


async def main_async(a) -> int:
    from inferroute_cli import agents as agents_mod, confidential
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="drafting-check-"))
    ext = patch_extension.write_patched(work / "ext")
    stub, search_url = start_search_stub()
    binary = agents_mod.binary_for("pi", repair=False)
    rows = []
    try:
        if a.fake:
            from types import SimpleNamespace
            alias = SimpleNamespace(short="fake", model_id="fake")
            for name, lang, text in corpus_items(a.only):
                for head_chars in (a.fake_head_chars or [1100]):
                    _SearchStub.hits.clear()
                    srv, url, seen = start_fake_model(fake_script_for(text, head_chars))
                    run_dir = work / f"{name}-{head_chars}"
                    (run_dir / "matter").mkdir(parents=True)
                    (run_dir / "matter" / "disclosure.md").write_text(text)
                    log = run_dir / "drafts.jsonl"
                    argv, env = launch_env(url, "fake-key", alias, search_url, ext, run_dir / "home", log, 0, binary)
                    res = run_pi(argv, env, run_dir / "matter", log)
                    res["requests"], res["stub_hits"] = seen["n"], len(_SearchStub.hits)
                    res["stub_paths"] = sorted({f"{m} {pth}" for m, pth in _SearchStub.hits})
                    srv.shutdown()
                    rows.append({**row_of(name, lang, res), "fake_head_chars": head_chars})
        else:
            if not a.i_have_approval or a.budget_usd is None:
                raise SystemExit("--live needs --budget-usd and --i-have-approval")
            import httpx
            import uvicorn
            from rich.console import Console
            from inferroute_local.confidential.server import SEALED_KEEPALIVE_S, create_app
            alias = confidential._resolve_model(confidential.PROBANT_MODEL)
            # The lane may serve a fallback model (kimi-k3 -> glm-5.2 on 21 Nov); price at the dearer of every
            # catalog model on the confidential lane so the gate never under-counts.
            from inferroute_cli import models as models_mod
            rows_p = [dict(m.get("standard") or {}) for m in models_mod._rows() if m.get("standard")]
            price = {"input": max([float(r.get("input") or 0) for r in rows_p] + [float(confidential._lane_price(alias, economy=False).get("input") or 0)]),
                     "output": max([float(r.get("output") or 0) for r in rows_p] + [float(confidential._lane_price(alias, economy=False).get("output") or 0)])}
            budget = Budget(a.budget_usd - a.already_spent_usd, price)
            if budget.inp <= 0 or budget.out <= 0:
                raise SystemExit("no catalog price for the model: refusing to run without a spend estimate")
            console = Console(stderr=True)
            async with httpx.AsyncClient(timeout=httpx.Timeout(600.0, connect=30.0)) as http:
                for name, lang, text in corpus_items(a.only):
                    if not budget.left():
                        rows.append({"id": name, "lang": lang, "skipped": "budget reached"})
                        continue
                    _SearchStub.hits.clear()
                    from inferroute_cli import launch as launch_mod
                    sid = launch_mod._new_session_id()
                    from inferroute_local.confidential.transport import BillingRefusal
                    try:
                        session, receipt = await confidential._open_session(alias, sid, http, console,
                                                                            continuity=False, permit="")
                    except BillingRefusal as e:
                        rows.append({"id": name, "lang": lang, "stopped": f"lane refused: {e.sentence}"})
                        break
                    if not receipt.is_confidential:
                        session.close()
                        rows.append({"id": name, "lang": lang, "stopped": "session not confidential"})
                        break
                    key = "dc-" + os.urandom(16).hex()
                    per_run = {"requests": 0}
                    app = metered(create_app(session, key), budget, per_run)
                    port = _free_port()
                    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical",
                                                           timeout_keep_alive=SEALED_KEEPALIVE_S))
                    task = asyncio.create_task(server.serve())
                    while not server.started:
                        await asyncio.sleep(0.05)
                    run_dir = work / name
                    (run_dir / "matter").mkdir(parents=True)
                    (run_dir / "matter" / "disclosure.md").write_text(text)
                    log = run_dir / "drafts.jsonl"
                    argv, env = launch_env(f"http://127.0.0.1:{port}", key, alias, search_url, ext,
                                           run_dir / "home", log, confidential.lane_context_window(session), binary)
                    res = await asyncio.to_thread(run_pi, argv, env, run_dir / "matter", log)
                    res.update(requests=per_run["requests"], capped=per_run.get("capped", False),
                               stub_hits=len(_SearchStub.hits),
                               stub_paths=sorted({f"{m} {pth}" for m, pth in _SearchStub.hits}))
                    server.should_exit = True
                    await task
                    # The session's own receipt: the counters the lane accounted (and reported to the relay).
                    res["receipt_counters"] = {k: v for k, v in (getattr(session.receipt, "counters", None) or {}).items()
                                               if k in ("input_tokens", "output_tokens", "cache_read_input_tokens",
                                                        "estimated_cost_usd")}
                    session.close()
                    rows.append({**row_of(name, lang, res), "model": getattr(receipt, "model_short", ""),
                                 "spent_usage_usd_cum": round(budget.spent_usage, 4),
                                 "spent_bytes_usd_cum": round(budget.spent_bytes, 4),
                                 "spent_text_usd_cum": round(budget.spent_text, 4),
                                 "in_bytes_cum": budget.in_bytes, "out_text_chars_cum": budget.out_text_chars,
                                 "usage_tokens_cum": [budget.usage_in, budget.usage_out],
                                 "requests_without_usage_cum": budget.requests_without_usage})
                    if a.fail_fast_on_lane_error and res["rc"] not in (0,) and not res["calls"]:
                        break
    finally:
        stub.shutdown()
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    (out / "drafts.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    summary = {"lane": "fake" if a.fake else "live", "rows": len(rows),
               "search_stub_hits_total": sum(r.get("search_stub_hits", 0) for r in rows),
               "by_language": summarise([r for r in rows if "head_chars" in r])}
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    lane = ap.add_mutually_exclusive_group(required=True)
    lane.add_argument("--fake", action="store_true")
    lane.add_argument("--live", action="store_true")
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--fake-head-chars", nargs="*", type=int)
    ap.add_argument("--budget-usd", type=float)
    ap.add_argument("--already-spent-usd", type=float, default=0.0,
                    help="spend of earlier runs in the same check, counted against --budget-usd")
    ap.add_argument("--i-have-approval", action="store_true")
    ap.add_argument("--fail-fast-on-lane-error", action="store_true", default=True)
    ap.add_argument("--keep", action="store_true")
    return asyncio.run(main_async(ap.parse_args()))


if __name__ == "__main__":
    raise SystemExit(main())
