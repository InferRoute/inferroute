"""tm_claims_dates.py: the ft-unreachable path writes a one-host claim ONLY with this run's matching skip marker."""
import json, os, subprocess, sys, time, types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import tm_claims_dates as T  # noqa: E402

REPORT = {"ok": True, "index": "index-20261206.sqlite", "built": "2026-12-06T04:14:22Z",
          "data_date": "US 2026-12-03, FR 2026-12-04, EU 2026-12-01, WO 2026-11-19, AU 2026-11-08"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    served = tmp_path / "index.sqlite"; served.write_bytes(b"served-index")
    sha = T.sha_local(str(served))
    reports = tmp_path / "weekly"; reports.mkdir()
    (reports / "index-20261206.report.json").write_text(json.dumps({**REPORT, "sha256": sha}))
    claims = tmp_path / "claims.json"
    claims.write_text(json.dumps({"updated_at": "x", "claims": {
        "tm_data_dates": {"value": "old", "served_sha": "old", "status": "cleared"}, "other": {"v": 1}}}, indent=2))
    decisions = tmp_path / "DECISIONS.md"; decisions.write_text("")
    marker = tmp_path / "peer-down.json"
    monkeypatch.setattr(T, "SERVED", str(served))
    monkeypatch.setattr(T, "PEER_DOWN", str(marker))
    argv = ["tm_claims_dates.py", "--claims", str(claims), "--reports", str(reports), "--peer", "henry-ft",
            "--decisions", str(decisions)]
    monkeypatch.setattr(sys, "argv", argv)
    return types.SimpleNamespace(sha=sha, claims=claims, marker=marker)


def ssh_result(monkeypatch, rc, out=""):
    monkeypatch.setattr(T.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, rc, out, ""))


def entry(env):
    return json.loads(env.claims.read_text())["claims"]["tm_data_dates"]


def test_unreachable_peer_with_this_runs_marker_writes_a_one_host_claim(env, monkeypatch):
    ssh_result(monkeypatch, 255)
    env.marker.write_text(json.dumps({"peer": "henry-ft", "sha256": env.sha, "utc": "now"}))
    T.main()
    e = entry(env)
    assert e["served_sha"] == env.sha and e["value"].startswith("Trade mark data up to 3 Dec (US)")
    assert "mgld only (henry-ft unreachable" in e["source"]
    assert json.loads(env.claims.read_text())["claims"]["other"] == {"v": 1}


@pytest.mark.parametrize("case", ["no_marker", "stale_marker", "wrong_sha", "wrong_peer", "other_ssh_error"])
def test_every_other_failure_still_refuses(env, monkeypatch, case):
    rc = 1 if case == "other_ssh_error" else 255
    ssh_result(monkeypatch, rc)
    if case != "no_marker":
        m = {"peer": "henry-ft", "sha256": env.sha, "utc": "now"}
        if case == "wrong_sha": m["sha256"] = "f" * 64
        if case == "wrong_peer": m["peer"] = "henry-nm"
        env.marker.write_text(json.dumps(m))
        if case == "stale_marker":
            old = time.time() - 7 * 3600; os.utime(env.marker, (old, old))
    before = env.claims.read_text()
    with pytest.raises(SystemExit) as ex:
        T.main()
    assert ex.value.code == 1
    assert env.claims.read_text() == before


def test_reachable_peer_that_disagrees_refuses_even_with_a_marker(env, monkeypatch):
    ssh_result(monkeypatch, 0, "a" * 64 + "  /x\n")
    env.marker.write_text(json.dumps({"peer": "henry-ft", "sha256": env.sha, "utc": "now"}))
    before = env.claims.read_text()
    with pytest.raises(SystemExit):
        T.main()
    assert env.claims.read_text() == before


def test_reachable_peer_that_agrees_writes_the_two_host_claim(env, monkeypatch):
    ssh_result(monkeypatch, 0, env.sha + "  /x\n")
    T.main()
    assert "same sha on mgld and henry-ft" in entry(env)["source"]
