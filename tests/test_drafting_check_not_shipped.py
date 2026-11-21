"""The 0.9.144 drafting-length check (tests/drafting_check/, tests/fixtures/drafting-corpus/) is TEST-ONLY.

anteriora-lead, 21 Nov: the hook that makes the search tools stop before searching must never reach a user. It
lives only in a patched COPY made at test time; this test proves (1) the shipped extension carries no trace of
it, (2) the wheel's package config cannot pick tests/ up, and (3) a wheel actually built from this tree holds
none of its files and no "drafting-check" string anywhere.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "drafting_check"))

import patch_extension  # noqa: E402


def test_the_shipped_extension_has_no_drafting_hook_and_the_patch_only_touches_a_copy():
    shipped = (ROOT / "inferroute_cli" / "pi_attested" / "ir-attested.ts").read_text()
    assert patch_extension.MARKER not in shipped and "drafting-check" not in shipped
    patched = patch_extension.patched_source(shipped)
    # The hook is the FIRST statement of both search tools, ahead of every check and every network call.
    for name in ("prior_art_search", "deep_prior_art_search"):
        start = patched.index(f'\t\tname: "{name}",\n')
        body = patched[patched.index("async execute(", start):]
        first = body.split("\n", 2)[1].strip()
        assert first == f'return {patch_extension.MARKER}("{name}", params);', first
    with pytest.raises(ValueError):
        patch_extension.patched_source(patched)


def test_the_wheel_config_cannot_include_tests():
    py = (ROOT / "pyproject.toml").read_text()
    assert 'packages = ["inferroute_cli", "inferroute_local"]' in py
    force = py[py.index("[tool.hatch.build.targets.wheel.force-include]"):]
    force = force[:force.index("\n[", 1)] if "\n[" in force[1:] else force
    assert "tests" not in force, "a force-include names tests/"


def test_a_built_wheel_holds_no_drafting_check_file_or_string(tmp_path):
    uv = shutil.which("uv")
    if not uv:
        pytest.skip("uv is not on PATH here")
    r = subprocess.run([uv, "build", "--wheel", "--out-dir", str(tmp_path), str(ROOT)],
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stderr[-800:]
    wheels = list(tmp_path.glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as z:
        names = z.namelist()
        assert not [n for n in names if "drafting_check" in n or "drafting-corpus" in n or n.startswith("tests/")]
        for n in names:
            data = z.read(n)
            assert b"drafting-check" not in data and patch_extension.MARKER.encode() not in data, n


def test_the_harness_reads_only_the_synthetic_corpus():
    """privacy, 21 Nov: the drafting check sends disclosures to a model lane, so it must never be pointed at a
    real matter folder. It has no path option, and anything that resolves outside the corpus is refused."""
    import inspect
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent / "drafting_check"))
    import run
    assert list(inspect.signature(run.corpus_items).parameters) == ["only"]
    src = (Path(__file__).resolve().parent / "drafting_check" / "run.py").read_text()
    assert "never a real matter" in src and "is_symlink()" in src
    items = list(run.corpus_items())
    assert len(items) == 20 and {lang for _, lang, _ in items} == {"en", "de", "fr"}
    gen = (run.CORPUS / "GENERATOR.md").read_text().lower()
    assert "synthetic" in gen
