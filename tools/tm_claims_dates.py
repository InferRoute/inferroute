"""Write claims.tm_data_dates in the shared claims file from the build report of the index BOTH hosts serve.

Run by weekly_run.sh after the rollout. Fail-closed: if the served sha differs between hosts, if no
kept report has that sha, or if the report is not ok, nothing is written and the exit code is 1, so the
old value stays and the run shows red.
One exception (Henry, 8 Dec 2026): if ft is UNREACHABLE (ssh rc 255) AND weekly_install.sh recorded skipping it in
this run (peer-down.json, < 6 h old, naming the sha mgld serves), the claim is written from mgld alone and its source
says so. A reachable ft that disagrees, any other ssh failure, or a missing/stale/mismatched marker still refuses.

Writes only value, served_sha, built_utc, generated_utc, source (old value moved to previous) and the
top-level updated_at. status, note, au_note and every other key are left as they are. Registers: US, France,
EU, international (AU deliberately left out: tm_coverage does not name Australia).
Atomic: temp file, re-validate, re-read the claims file just before the rename (abort if anyone changed it
meanwhile), dated .bak, rename. A changed value appends an "auto:" line to the decisions file.
Status stays "cleared" for this key only (lead ruling 23 Nov: mechanically derived, fail-closed).
"""
import argparse, datetime, hashlib, json, os, subprocess, sys, time
from pathlib import Path

SERVED = "/home/henry/.local/share/anteriora-names/data/index.sqlite"
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]  # not locale %b
ORDER = [("US", "US"), ("FR", "France"), ("EU", "EU"), ("WO", "international")]


def die(msg):
    print(f"tm_claims_dates: NOT WRITTEN: {msg}", file=sys.stderr)
    sys.exit(1)


def sha_local(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


PEER_DOWN = os.path.expanduser("~/anteriora-tmdata/weekly/peer-down.json")
PEER_DOWN_MAX_AGE = 6 * 3600   # the marker must come from THIS run's install, not an old one


def sha_remote(host, p):
    """The peer's served sha, or None when the peer is unreachable AND this run's installer recorded skipping it.
    ssh exits 255 on a connection failure; any other failure (or no marker) stays fatal."""
    r = subprocess.run(["timeout", "300", "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, f"sha256sum {p}"],
                       capture_output=True, text=True)
    if r.returncode == 0 and r.stdout:
        return r.stdout.split()[0]
    if r.returncode == 255 and peer_down_marker(host) is not None:
        return None
    die(f"could not hash {host}:{p} (rc {r.returncode})")


def peer_down_marker(host):
    try:
        m = json.loads(Path(PEER_DOWN).read_text())
    except (OSError, ValueError):
        return None
    if m.get("peer") != host or time.time() - os.path.getmtime(PEER_DOWN) > PEER_DOWN_MAX_AGE:
        return None
    return m


def prose(data_date):
    # "US 2026-11-19, FR 2026-11-20, EU 2026-11-15, WO 2026-11-10, AU 2026-11-08"
    d = dict(part.strip().split(" ", 1) for part in data_date.split(","))
    out = []
    for key, label in ORDER:
        if key not in d:
            die(f"report data_date has no {key}: {data_date!r}")
        day = datetime.date.fromisoformat(d[key].strip())
        out.append(f"{day.day} {MONTHS[day.month - 1]} ({label})")
    return "Trade mark data up to " + ", ".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--claims", default="/home/henry/workspaces/inferroute/shared/anteriora-claims.json")
    ap.add_argument("--reports", default="/home/henry/anteriora-tmdata/weekly")
    ap.add_argument("--peer", default="henry-ft")
    ap.add_argument("--decisions", default="/home/henry/workspaces/inferroute/shared/DECISIONS-2026-11-12-fable.md")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    local, peer = sha_local(SERVED), sha_remote(a.peer, SERVED)
    if peer is None:   # peer unreachable and skipped by THIS run's installer: the marker must name what mgld serves
        if peer_down_marker(a.peer).get("sha256") != local:
            die(f"{a.peer} unreachable, but the skip marker does not match mgld's served sha {local[:12]}")
        hosts = f"mgld only ({a.peer} unreachable at rollout, still on its previous index)"
    elif local != peer:
        die(f"hosts disagree: mgld {local[:12]} vs {a.peer} {peer[:12]}")
    else:
        hosts = f"same sha on mgld and {a.peer}"

    reps = []
    for p in Path(a.reports).glob("index-*.report.json"):
        r = json.loads(p.read_text())
        if r.get("sha256") == local:
            reps.append((p, r))
    if len(reps) != 1:
        die(f"{len(reps)} kept reports carry the served sha {local[:12]}")
    rp, rep = reps[0]
    if rep.get("ok") is not True:
        die(f"{rp.name} is not ok")

    value = prose(rep["data_date"])
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    src = (f"served TM index {local[:8]} ({rep['index'].removesuffix('.sqlite')}, built {rep['built']}), "
           f"{hosts}; report data_date (generated by tools/tm_claims_dates.py)")

    path = Path(a.claims)
    raw = path.read_text()
    doc = json.loads(raw)
    entry = doc["claims"]["tm_data_dates"]
    if entry.get("served_sha") == local and entry.get("value") == value:
        print(f"tm_claims_dates: unchanged ({value})")
        return
    changed = entry.get("value") != value
    if changed:
        entry["previous"] = entry.get("value")
    entry.update(value=value, served_sha=local, built_utc=rep["built"], generated_utc=now, source=src)
    doc["updated_at"] = now

    if a.dry_run:
        print(json.dumps(entry, indent=2, ensure_ascii=False))
        return
    out = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_text(out)
        chk = json.loads(tmp.read_text())                  # re-validate what landed
        old = json.loads(raw)
        for d in (chk, old):                               # only tm_data_dates and updated_at may differ
            d["claims"] = {k: v for k, v in d["claims"].items() if k != "tm_data_dates"}
            d.pop("updated_at", None)
        if chk != old:
            die("a key other than claims.tm_data_dates / updated_at would change")
        before_replace()                                   # test seam (no-op in production)
        if path.read_text() != raw:                        # lost-update guard: someone edited it meanwhile
            die("claims file changed while this ran; not overwriting it")
        bak = path.with_name(f"{path.name}.bak-{now[:10].replace('-', '')}-tmdates")
        bak.write_text(raw)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    print(f"tm_claims_dates: wrote {value} (served {local[:12]}, backup {bak.name})")
    if changed:
        with open(a.decisions, "a") as f:
            f.write(f"- {now[:10]} {now[11:16]}Z: auto: tm_data_dates → \"{value}\", served {local[:12]} "
                    f"(tools/tm_claims_dates.py)\n")


def before_replace():
    pass

if __name__ == "__main__":
    main()
