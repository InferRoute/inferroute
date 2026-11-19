"""A signed refusal from the search machine (v20's "swap", or any code) is said as the machine's refusal, never as
"not verified, so nothing was sent": the sealed query did reach the machine (lead, 19 Nov; wording cleared by lead).
Runs the extension's real plainRefusal / enclaveRefusal, fed the exact text the vendored verifier writes."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import inferroute_cli.pi_attested as PA

TS = (Path(PA.__file__).resolve().parent / "pi_attested" / "ir-attested.ts").read_text()
SV = (Path(PA.__file__).resolve().parent / "_vendor" / "sealedresearch" / "search_verifier.py").read_text()


def _fn(ts: str, name: str) -> str:
    i = ts.index("function " + name)
    return ts[i:ts.index("\n}\n", i) + 3]


def _run(ts: str, refusals, kind: str = "search"):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    js = (_fn(ts, "enclaveRefusal") + _fn(ts, "plainRefusal")
          + f"\nconst rs = {json.dumps(refusals)};\n"
          f"console.log(JSON.stringify(rs.map((r) => [plainRefusal(r, {json.dumps(kind)}), enclaveRefusal(r, {json.dumps(kind)})])));")
    r = subprocess.run([node, "--experimental-strip-types", "--input-type=module-typescript", "-e", js],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0 and "input-type" in r.stderr:
        pytest.skip("this node cannot run TypeScript from -e")
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


SWAP_SEARCH = "enclave searched: the enclave refused the search: 'swap' (signed)"
SWAP_READ = "enclave read: the enclave refused the read: 'swap' (signed)"
OTHER = "enclave searched: the enclave refused the search: 'engine_error' (signed)"
NOT_VERIFIED = "enclave identity: the image does not match the signed reference"

SWAP_SEARCH_WORDS = ("The search machine refused this search because it could not confirm that its memory stays off disk. "
                     "Your query was not searched. Try again in a few minutes; if it keeps happening, contact support (code: swap).")
OTHER_WORDS = ("The search machine refused this search (code: engine_error). Your query was not searched. "
               "Try again in a few minutes; if it keeps happening, contact support.")


def test_the_verifier_still_writes_the_text_the_extension_matches():
    # If the vendored verifier rewords its step, the extension would fall back to "not verified": catch it here.
    assert 'f"the enclave refused the search: {st.get(\'refusal\')!r} (signed)"' in SV
    assert 'f"the enclave refused the read: {st.get(\'refusal\')!r} (signed)"' in SV


def test_an_enclave_refusal_is_the_machines_never_not_verified():
    (s_plain, s_err), (r_plain, r_err), (o_plain, o_err), (n_plain, n_err) = _run(
        TS, [SWAP_SEARCH, SWAP_READ, OTHER, NOT_VERIFIED])
    assert s_plain == s_err == SWAP_SEARCH_WORDS
    assert r_plain == r_err == SWAP_SEARCH_WORDS.replace("this search", "this read").replace("not searched", "not read")
    assert o_plain == o_err == OTHER_WORDS
    for said in (s_plain, r_plain, o_plain):
        assert "not verified" not in said and "nothing was sent" not in said
    # a real verification failure keeps its own words, and gets no machine sentence
    assert n_plain.startswith("not verified, so nothing was sent") and n_err is None


def test_mutant_routing_the_refusal_back_to_not_verified_fails():
    """The mutant drops the machine branch from plainRefusal; the assertions above must then fail."""
    mutant = TS.replace("\tconst machine = enclaveRefusal(refusal, kind);\n\tif (machine) return machine;\n", "", 1)
    assert mutant != TS, "the mutant did not apply: the branch moved"
    (s_plain, _), = _run(mutant, [SWAP_SEARCH])
    assert s_plain != SWAP_SEARCH_WORDS and "not verified, so nothing was sent" in s_plain


def test_both_tool_errors_use_the_machine_sentence_first():
    assert 'throw new Error(enclaveRefusal(why, "read") ?? `the sealed read was refused (${why})`);' in TS
    assert ('throw new Error(enclaveRefusal(String(sp.refusal ?? "")) ?? `the sealed search was refused '
            '(${sp.refusal})`);') in TS


# ───────────── the UNSIGNED form: what v20 actually sends for "swap" (HTTP 200 {"refused": "swap", "pad": …}) ─────────────

U_SWAP = "enclave answered: an unsigned refusal ('swap'); it cannot be attributed to the enclave"
U_BUSY = "enclave answered: an unsigned refusal ('busy'); it cannot be attributed to the enclave"
U_OTHER = "enclave answered: an unsigned refusal ('unreadable'); it cannot be attributed to the enclave"

U_SWAP_WORDS = ("This search was turned away and no results came back (unsigned reply, code: swap; the reply says the search "
                "machine could not confirm that its memory stays off disk). Try again in a few minutes; if it keeps happening, contact support.")
U_BUSY_WORDS = "This search was turned away; the unsigned reply says the search machine is busy. Try again in a few minutes."
U_OTHER_WORDS = ("This search was turned away and no results came back (unsigned reply, code: unreadable). Try again in a few "
                 "minutes; if it keeps happening, contact support.")


def test_the_verifier_still_writes_the_unsigned_text_the_extension_matches():
    assert SV.count("f\"an unsigned refusal ({str(answer.get('refused'))[:40]!r}); it cannot be attributed to the enclave\"") == 2


def test_an_unsigned_refusal_claims_only_what_is_certain():
    got = _run(TS, [U_SWAP, U_BUSY, U_OTHER])
    assert [g[0] for g in got] == [g[1] for g in got] == [U_SWAP_WORDS, U_BUSY_WORDS, U_OTHER_WORDS]
    for said, _ in got:
        assert "not verified" not in said and "nothing was sent" not in said
        assert "was not searched" not in said and "was not read" not in said      # unprovable for an unsigned reply
    reads = _run(TS, [U_SWAP, U_BUSY], kind="read")
    assert reads[0][0] == U_SWAP_WORDS.replace("This search", "This read")
    assert reads[1][0] == U_BUSY_WORDS.replace("This search", "This read")
    # the signed sentences are unchanged by the unsigned branch
    (s_plain, _), = _run(TS, [SWAP_SEARCH])
    assert s_plain == SWAP_SEARCH_WORDS


def test_mutant_without_the_unsigned_branch_falls_back_to_not_verified():
    start = TS.index("\tconst u = /an unsigned refusal")
    end = TS.index("\tconst m = /the enclave refused the", start)
    mutant = TS[:start] + TS[end:]
    (plain, err), = _run(mutant, [U_SWAP])
    assert plain != U_SWAP_WORDS and plain.startswith("not verified, so nothing was sent") and err is None


def test_the_status_bar_and_read_error_pass_the_kind():
    assert TS.count('plainRefusal(p.refusal, p.read ? "read" : "search")') == 2
    assert "sp.like = key;\n\t\tsp.read = true;" in TS
    assert 'enclaveRefusal(why, "read")' in TS
