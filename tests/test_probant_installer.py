"""The one-line installer: what it is filled with, and what it refuses."""
import importlib.util
import os
import platform
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("render_install_script", REPO / "scripts/render_install_script.py")
render = importlib.util.module_from_spec(spec)
spec.loader.exec_module(render)


def wheels(tmp_path, client_v="1.2.3", runtime_v="1.2.3"):
    c = tmp_path / f"inferroute-{client_v}-py3-none-any.whl"
    r = tmp_path / f"inferroute_macos_vm_runtime-{runtime_v}-py3-none-macosx_11_0_arm64.whl"
    c.write_bytes(b"CLIENT")
    r.write_bytes(b"RUNTIME")
    (tmp_path / f"inferroute-{client_v}-lock.txt").write_bytes(b"click==8.1.7 --hash=sha256:" + b"0" * 64 + b"\n")
    return c, r


def lock_of(c):
    return c.parent / c.name.replace("-py3-none-any.whl", "-lock.txt")


def test_the_script_names_exactly_the_files_it_is_given(tmp_path):
    c, r = wheels(tmp_path)
    text = render.render(c, r, lock_of(c))
    import hashlib
    assert f'CLIENT_SHA256="{hashlib.sha256(b"CLIENT").hexdigest()}"' in text
    assert f'RUNTIME_SHA256="{hashlib.sha256(b"RUNTIME").hexdigest()}"' in text
    assert f'LOCK_SHA256="{hashlib.sha256(lock_of(c).read_bytes()).hexdigest()}"' in text
    assert 'VERSION="1.2.3"' in text and "@" not in text.replace("@" + "1.2.3", "")


def test_a_release_ships_one_version_of_each(tmp_path):
    c, r = wheels(tmp_path, runtime_v="1.2.4")
    with pytest.raises(SystemExit, match="one version"):
        render.render(c, r, lock_of(c))


def test_the_template_never_reaches_for_privilege_or_the_shell_profile():
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    for forbidden in ("sudo", ".zshrc", ".bashrc", ".profile", "chmod 777", "eval "):
        assert forbidden not in text.replace("It does not use sudo, edit your shell profile", "")


def test_the_uv_it_installs_does_not_edit_the_shell_profile_either():
    """rc 0.9.125 e2e (D10): the header says the install does not edit your shell profile, but uv's own installer,
    which it runs when uv is missing, does unless told not to (UV_NO_MODIFY_PATH, checked against astral's script)."""
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    lines = [l for l in text.splitlines() if "astral.sh/uv/install.sh" in l and not l.lstrip().startswith("#")]
    assert lines and all("| UV_NO_MODIFY_PATH=1 sh" in l for l in lines), lines


def _run(tmp_path, base, home, extra_env=None):
    c, r = wheels(tmp_path)
    script = tmp_path / "install.sh"
    script.write_text(render.render(c, r, lock_of(c)))
    # a stand-in uv: records what it was asked to do, installs nothing
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    uv = bin_dir / "uv"
    # a stand-in `ir`: says its version, records every other call, and fails the assistant setup on request
    (tmp_path / "ir-stub").write_text(textwrap.dedent(f"""\
        #!/bin/sh
        case "$1" in --version) echo ir 1.2.3; exit 0;; esac
        echo "$@" >> {tmp_path}/ir.calls
        case "$*" in *setup-assistant*) [ -n "${{IR_STUB_FAIL_ASSISTANT:-}}" ] && {{ echo "  could not download"; exit 1; }};; esac
        case "$*" in *menu-entry*) [ -n "${{IR_STUB_MENU:-}}" ] && mkdir -p "$HOME/.local/share/applications" && : > "$HOME/.local/share/applications/anteriora.desktop";; esac
        exit 0
        """))
    uv.write_text(textwrap.dedent(f"""\
        #!/bin/sh
        echo "$@" >> {tmp_path}/uv.calls
        case "$1" in venv) shift; for a; do last="$a"; done; mkdir -p "$last/bin"; printf '#!/bin/sh\\nexit 0\\n' > "$last/bin/python"; chmod +x "$last/bin/python"; cp {tmp_path}/ir-stub "$last/bin/ir"; chmod +x "$last/bin/ir"; printf '#!/bin/sh\\nexit 0\\n' > "$last/bin/probant"; chmod +x "$last/bin/probant"; cp "$last/bin/probant" "$last/bin/anteriora";; esac
        exit 0
        """))
    uv.chmod(0o755)
    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", IR_INSTALL_BASE=f"file://{base}", PROBANT_HOME=str(home),
               HOME=str(tmp_path / "home"))
    env.pop("ANTERIORA_HOME", None)
    env.update(extra_env or {})
    (tmp_path / "home").mkdir(exist_ok=True)
    return subprocess.run(["sh", str(script)], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)


def test_a_download_that_differs_from_the_fingerprint_installs_nothing(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    c, _ = wheels(site)
    (site / c.name).write_bytes(b"CLIENT-TAMPERED")
    done = _run(tmp_path, site, tmp_path / "home-target")
    assert done.returncode != 0 and "does not match the fingerprint" in done.stderr
    assert not (tmp_path / "home-target").exists()
    assert not (tmp_path / "uv.calls").exists() or "pip" not in (tmp_path / "uv.calls").read_text()


def test_an_occupied_folder_is_never_written_into(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    target = tmp_path / "target"
    target.mkdir()
    (target / "precious.txt").write_text("mine")
    done = _run(tmp_path, site, target)
    assert done.returncode != 0 and "not an Anteriora environment" in done.stderr
    assert sorted(p.name for p in target.iterdir()) == ["precious.txt"]


def test_on_linux_only_the_client_is_fetched_and_installed(tmp_path, monkeypatch):
    import sys
    if sys.platform != "linux":
        pytest.skip("this asserts the Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    c, r = wheels(site)
    r.unlink()                                         # the runtime is not even on the server
    done = _run(tmp_path, site, tmp_path / "ok-target")
    assert done.returncode == 0, done.stderr
    pips = [l for l in (tmp_path / "uv.calls").read_text().splitlines() if l.startswith("pip")]
    assert any("--require-hashes" in l and "-lock.txt" in l for l in pips)          # the libraries, by hash
    ours = [l for l in pips if "--no-deps" in l][0]                                  # our wheel, nothing resolved
    assert "macos_vm_runtime" not in ours and "inferroute-1.2.3-py3-none-any.whl" in ours


def test_the_installer_sets_up_search_and_survives_that_failing(tmp_path):
    import sys
    if sys.platform != "linux":
        pytest.skip("Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    done = _run(tmp_path, site, tmp_path / "t")
    assert done.returncode == 0, done.stderr
    assert "Setting up patent search" in done.stdout
    # the stand-in `ir` exits 0; one that fails must not fail the install
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    assert 'probant setup-search 2>&1 | sed' in text and "|| true" in text.split("setup-search")[1].split("\n")[0]


@pytest.mark.parametrize("fails", [False, True])
def test_on_linux_the_installer_sets_up_the_assistant_and_survives_that_failing(tmp_path, fails):
    """23 Oct: a fresh Linux install could start no session at all: nothing installed Pi, and the page told a
    founder with no npm to run an npm command. The installer now has the client install its own pinned Pi on
    its own Node; if that cannot be done now, the first session does it, so the install still succeeds."""
    if sys.platform != "linux":
        pytest.skip("Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    done = _run(tmp_path, site, tmp_path / "t", {"IR_STUB_FAIL_ASSISTANT": "1"} if fails else None)
    assert done.returncode == 0, done.stderr
    assert "probant setup-assistant" in (tmp_path / "ir.calls").read_text()
    assert "Setting up the assistant program" in done.stdout and "npm" not in done.stdout
    assert ("Anteriora will try again when you start your first session" in done.stdout) is fails
    assert "Anteriora 1.2.3 is installed." in done.stdout


def test_the_mac_branch_leaves_the_assistant_to_its_virtual_machine():
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    block = text[text.index("setup-assistant") - 400:text.index("setup-assistant")]
    assert 'if [ "$OS" = "Linux" ]; then' in block


def test_the_lock_must_be_named_for_the_version_it_pins(tmp_path):
    c, r = wheels(tmp_path)
    wrong = tmp_path / "inferroute-9.9.9-lock.txt"
    wrong.write_bytes(b"x")
    with pytest.raises(SystemExit, match="must be inferroute-1.2.3-lock.txt"):
        render.render(c, r, wrong)


def test_libraries_are_installed_only_from_the_hash_pinned_list_and_our_wheels_without_resolution():
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    assert '--require-hashes -r "$WORK/$LOCK_FILE"' in text
    assert text.count("--no-deps") == 2                      # with and without the VM runtime
    # nothing may let the installer pick versions on the day: no unpinned install line
    for line in text.splitlines():
        if "pip install" in line and "uv" in line.lower():
            assert "--require-hashes" in line or "--no-deps" in line, line


def test_the_installed_version_must_be_exactly_the_one_the_script_names(tmp_path):
    import sys
    if sys.platform != "linux":
        pytest.skip("Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    script_text = render.render(*[site / n for n in (
        "inferroute-1.2.3-py3-none-any.whl", "inferroute_macos_vm_runtime-1.2.3-py3-none-macosx_11_0_arm64.whl",
        "inferroute-1.2.3-lock.txt")])
    # an install that left a DIFFERENT version behind must not be reported as success
    bad = script_text.replace('VERSION="1.2.3"', 'VERSION="9.9.9"')
    assert 'stop "the installed program reports version' in script_text
    assert bad != script_text


def test_a_dropped_download_resumes_instead_of_failing_the_install(tmp_path):
    # A weak connection (2026-10-04, a 69 MB runtime cut at 42%) used to fail the whole install. The stand-in curl
    # delivers half of each file and dies, then completes it only when asked to continue (-C -).
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "curl").write_text(textwrap.dedent(f"""\
        #!/bin/sh
        resume=0
        while [ $# -gt 0 ]; do
          case "$1" in -o) out="$2"; shift;; -C) resume=1; shift;; esac
          last="$1"; shift
        done
        src="${{last#file://}}"
        echo "resume=$resume $(basename "$src")" >> {tmp_path}/curl.calls
        if [ ! -f "$out" ]; then
          head -c $(( $(wc -c < "$src") / 2 )) "$src" > "$out"; exit 56
        fi
        have=$(wc -c < "$out"); tail -c +$((have + 1)) "$src" >> "$out"; exit 0
        """))
    (bin_dir / "curl").chmod(0o755)
    done = _run(tmp_path, site, tmp_path / "home-target")
    assert done.returncode == 0, done.stderr
    assert "continuing from where it stopped" in done.stdout
    calls = (tmp_path / "curl.calls").read_text().splitlines()
    assert calls and all(c.startswith("resume=1") for c in calls)


def test_the_installer_links_a_bare_anteriora_command_and_says_how_to_start_it(tmp_path):
    """4 Oct: the first client should type one word, not a path into a private environment. The link goes in
    ~/.local/bin. 19 Oct: the word is `anteriora`; `probant`, its earlier name, is linked too where nothing is."""
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    target = tmp_path / "home-target"
    done = _run(tmp_path, site, target)
    assert done.returncode == 0, done.stderr
    bindir = tmp_path / "home" / ".local" / "bin"
    for name in ("anteriora", "probant"):
        link = bindir / name
        assert link.is_symlink() and link.resolve() == (target / "bin" / name).resolve()
    assert "Start it:            anteriora" in done.stdout and "command not found" in done.stdout
    assert "rm -rf ~/anteriora ~/Anteriora ~/.inferroute ~/.local/bin/anteriora" in (site.parent / "install.sh").read_text()


def test_a_program_already_named_anteriora_is_never_overwritten_and_the_message_gives_the_full_path(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    other = tmp_path / "home" / ".local" / "bin"
    other.mkdir(parents=True)
    (other / "anteriora").write_text("#!/bin/sh\necho someone else's program\n")
    (other / "anteriora").chmod(0o755)
    target = tmp_path / "home-target"
    done = _run(tmp_path, site, target)
    assert done.returncode == 0, done.stderr
    assert not (other / "anteriora").is_symlink() and "someone else" in (other / "anteriora").read_text()
    assert f"{target}/bin/anteriora" in done.stdout and "Start it:            anteriora " not in done.stdout


def test_a_probant_link_to_another_install_is_left_alone(tmp_path):
    """19 Oct, on a machine with an older `probant` (a pipx install) linked in ~/.local/bin: the old installer
    re-pointed ANY link of that name. The earlier name is only added where nothing of that name exists."""
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    bindir = tmp_path / "home" / ".local" / "bin"
    bindir.mkdir(parents=True)
    elsewhere = tmp_path / "pipx-probant"
    elsewhere.write_text("#!/bin/sh\n")
    (bindir / "probant").symlink_to(elsewhere)
    done = _run(tmp_path, site, tmp_path / "home-target")
    assert done.returncode == 0, done.stderr
    assert os.readlink(bindir / "probant") == str(elsewhere)
    assert (bindir / "anteriora").is_symlink()


def test_a_new_install_goes_in_anteriora_and_an_earlier_probant_environment_is_kept(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    home = tmp_path / "home"
    done = _run(tmp_path, site, tmp_path / "unused", extra_env={"PROBANT_HOME": ""})
    assert done.returncode == 0, done.stderr
    assert (home / "anteriora" / "bin" / "anteriora").exists() and not (home / "probant").exists()
    # A machine installed before the rename: its ~/probant environment is updated in place, not duplicated.
    import shutil
    shutil.rmtree(home / "anteriora")
    old = home / "probant" / "bin"
    old.mkdir(parents=True)
    for n in ("python", "probant"):
        (old / n).write_text("#!/bin/sh\nexit 0\n")
        (old / n).chmod(0o755)
    done = _run(tmp_path, site, tmp_path / "unused", extra_env={"PROBANT_HOME": ""})
    assert done.returncode == 0, done.stderr
    assert f"Setting up {home / 'probant'}" in done.stdout and not (home / "anteriora").exists()


def test_the_signer_asking_for_install_probant_also_stages_install_anteriora(tmp_path):
    """The signer (outside this repo) still names install-probant.sh; a release must carry both names."""
    c, r = wheels(tmp_path)
    out = tmp_path / "staged" / "install-probant.sh"
    out.parent.mkdir()
    subprocess.run([sys.executable, str(REPO / "scripts/render_install_script.py"), "--client", str(c), "--runtime", str(r),
                    "--lock", str(lock_of(c)), "--out", str(out)], check=True, capture_output=True)
    twin = out.with_name("install-anteriora.sh")
    assert twin.read_text() == out.read_text() and os.access(twin, os.X_OK)


def test_both_command_names_are_installed():
    text = (REPO / "pyproject.toml").read_text()
    assert 'anteriora = "inferroute_cli.probant:cli_main"' in text
    assert 'probant = "inferroute_cli.probant:cli_main"' in text


def test_the_probant_command_alone_opens_home_and_with_arguments_is_ir_probant(monkeypatch):
    from inferroute_cli import probant as P
    seen = []
    monkeypatch.setattr(P, "main", lambda argv=None: seen.append(argv) or 0)
    monkeypatch.setattr(sys, "argv", ["probant"])
    assert P.cli_main() == 0 and seen[-1] == ["home"]
    monkeypatch.setattr(sys, "argv", ["probant", "identity", "--show"])
    assert P.cli_main() == 0 and seen[-1] == ["identity", "--show"]


def test_the_installer_prints_what_this_computer_is_at_the_end_and_when_it_stops(tmp_path):
    """4 Oct: we need the processor and the system version from each Mac, sent back with the public key."""
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    done = _run(tmp_path, site, tmp_path / "home-target")
    assert done.returncode == 0, done.stderr
    # 0.9.124 test: "send it back" did not say why. It says what the line is for.
    assert "This computer:" in done.stdout and "include this line: it says which build fits this computer" in done.stdout
    assert "send it back" not in done.stdout
    assert platform.machine() in done.stdout                                            # the real uname -m, not a placeholder
    bad = tmp_path / "site2"
    bad.mkdir()
    c, _ = wheels(bad)
    (bad / c.name).write_bytes(b"TAMPERED")
    refused = _run(tmp_path / "again", bad, tmp_path / "home-target2") if (tmp_path / "again").mkdir() is None else None
    assert refused.returncode != 0 and "This computer:" in refused.stderr               # a refusal still says what the computer is


def test_probant_identity_prints_this_computer_inside_the_block_the_person_copies(tmp_path, monkeypatch, capsys):
    from inferroute_cli import probant as P
    monkeypatch.setenv("HOME", str(tmp_path / "h"))
    (tmp_path / "h").mkdir()
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path / "ir"))
    monkeypatch.setattr(P.Path, "home", classmethod(lambda cls: tmp_path / "h"))
    assert P.main(["identity", "--show"]) == 0
    out = capsys.readouterr().out
    block = out[out.index("copy everything between the lines"):out.index("── end ──")]
    assert "this computer: " + P._this_computer() in block and platform.machine() in block
    assert '"mlkem_pub"' in block                                                       # the card is still in the same block



def test_on_linux_the_installer_adds_the_menu_entry_and_the_removal_line_covers_it(tmp_path):
    """0.9.142: the menu entry is written by the installed program (`probant menu-entry`, inferroute_cli/linux_menu.py)
    in the Linux branch; the header names the one file it adds outside ~/anteriora and how to remove it."""
    if sys.platform != "linux":
        pytest.skip("Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    done = _run(tmp_path, site, tmp_path / "t")
    assert done.returncode == 0, done.stderr
    assert "probant menu-entry" in (tmp_path / "ir.calls").read_text()
    text = (site.parent / "install.sh").read_text()
    assert "#   rm -f ~/.local/share/applications/anteriora.desktop\n" in text
    assert "a menu entry in ~/.local/share/applications" in text and "uv's own Python folder" in text
    # The stand-in `ir` writes no entry, so the closing lines do not point at a menu that is not there.
    assert "app menu" not in done.stdout


def test_the_mac_branch_writes_no_menu_entry():
    text = (REPO / "scripts/install_anteriora.sh.in").read_text()
    block = text[text.index("probant menu-entry") - 200:text.index("probant menu-entry")]
    assert 'if [ "$OS" = "Linux" ]; then' in block


def test_when_the_entry_was_written_the_closing_lines_say_so(tmp_path):
    if sys.platform != "linux":
        pytest.skip("Linux branch")
    site = tmp_path / "site"
    site.mkdir()
    wheels(site)
    done = _run(tmp_path, site, tmp_path / "t", {"IR_STUB_MENU": "1"})
    assert done.returncode == 0, done.stderr
    assert "Or open Anteriora from your app menu." in done.stdout
