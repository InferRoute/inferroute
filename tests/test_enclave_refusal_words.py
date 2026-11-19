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


def _run(ts: str, refusals):
    node = shutil.which("node")
    if not node:
        pytest.skip("node is not on PATH here")
    js = (_fn(ts, "enclaveRefusal") + _fn(ts, "plainRefusal")
          + f"\nconst rs = {json.dumps(refusals)};\n"
          "console.log(JSON.stringify(rs.map((r) => [plainRefusal(r), enclaveRefusal(r)])));")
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
    mutant = TS.replace("\tconst machine = enclaveRefusal(refusal);\n\tif (machine) return machine;\n", "", 1)
    assert mutant != TS, "the mutant did not apply: the branch moved"
    (s_plain, _), = _run(mutant, [SWAP_SEARCH])
    assert s_plain != SWAP_SEARCH_WORDS and "not verified, so nothing was sent" in s_plain


def test_both_tool_errors_use_the_machine_sentence_first():
    assert "throw new Error(enclaveRefusal(why) ?? `the sealed read was refused (${why})`);" in TS
    assert ('throw new Error(enclaveRefusal(String(sp.refusal ?? "")) ?? `the sealed search was refused '
            '(${sp.refusal})`);') in TS
