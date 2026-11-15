"""Anteriora in the Linux app menu (0.9.142): exactly the two files the cleared removal line covers, by absolute path."""
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from inferroute_cli import linux_menu as M


@pytest.fixture
def install(tmp_path):
    target = tmp_path / "anteriora"
    (target / "bin").mkdir(parents=True)
    prog = target / "bin" / "anteriora"
    prog.write_text("#!/bin/sh\n")
    prog.chmod(0o755)
    home = tmp_path / "home"
    home.mkdir()
    return target, home


def _files(root: Path):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_it_writes_exactly_the_entry_and_the_icon_inside_the_install_folder(install, tmp_path):
    target, home = install
    before = _files(tmp_path)
    got = M.write_menu_entry(target, home, platform="linux")
    entry = home / ".local/share/applications/anteriora.desktop"
    icon = target / "share/anteriora/anteriora.svg"
    assert got["entry"] == str(entry) and got["icon"] == str(icon) and sorted(got["changed"]) == sorted([str(entry), str(icon)])
    assert sorted(set(_files(tmp_path)) - set(before)) == sorted([
        "anteriora/share/anteriora/anteriora.svg", "home/.local/share/applications/anteriora.desktop"])
    assert icon.read_bytes() == M.ICON_SOURCE.read_bytes() and b"<svg" in icon.read_bytes()
    lines = entry.read_text().splitlines()
    assert lines[0] == "[Desktop Entry]"
    exec_line = next(l for l in lines if l.startswith("Exec="))
    icon_line = next(l for l in lines if l.startswith("Icon="))
    assert exec_line == f"Exec={target}/bin/anteriora" and Path(exec_line[5:]).is_absolute()
    assert icon_line == f"Icon={icon}" and Path(icon_line[5:]).is_absolute()
    assert "Terminal=false" in lines and "Name=Anteriora" in lines
    for f in (entry, icon):
        assert stat.S_IMODE(f.stat().st_mode) == 0o644


def test_running_it_again_changes_nothing(install):
    target, home = install
    M.write_menu_entry(target, home, platform="linux")
    entry = home / ".local/share/applications/anteriora.desktop"
    first = entry.read_bytes(), entry.stat().st_mtime_ns
    again = M.write_menu_entry(target, home, platform="linux")
    assert again["changed"] == [] and (entry.read_bytes(), entry.stat().st_mtime_ns) == first
    entry.write_text("[Desktop Entry]\nName=stale\n")             # an older or damaged copy is put right
    assert M.write_menu_entry(target, home, platform="linux")["changed"] == [str(entry)]
    assert entry.read_bytes() == first[0]


@pytest.mark.parametrize("platform", ["darwin", "win32"])
def test_it_is_linux_only(install, platform):
    target, home = install
    with pytest.raises(M.MenuEntryError, match="for Linux"):
        M.write_menu_entry(target, home, platform=platform)
    assert not (home / ".local").exists() and not (target / "share").exists()


def test_without_the_program_it_writes_nothing(tmp_path):
    with pytest.raises(M.MenuEntryError, match="not found"):
        M.write_menu_entry(tmp_path / "nowhere", tmp_path, platform="linux")
    assert not (tmp_path / ".local").exists()


def test_a_path_with_spaces_is_quoted_as_the_spec_says(tmp_path):
    entry = M.desktop_entry(Path("/home/a b/anteriora/bin/anteriora"), Path("/home/a b/anteriora/share/anteriora/anteriora.svg"))
    assert 'Exec="/home/a b/anteriora/bin/anteriora"' in entry
    assert "Icon=/home/a b/anteriora/share/anteriora/anteriora.svg" in entry
    assert 'Exec="/x/50%%$/a"'.replace("$", "\\\\$") in M.desktop_entry(Path("/x/50%$/a"), Path("/i.svg"))


@pytest.mark.skipif(not shutil.which("desktop-file-validate"), reason="desktop-file-validate is not installed")
def test_the_entry_validates(install):
    target, home = install
    got = M.write_menu_entry(target, home, platform="linux")
    done = subprocess.run(["desktop-file-validate", got["entry"]], capture_output=True, text=True)
    assert done.returncode == 0 and not done.stdout.strip(), done.stdout + done.stderr


def test_the_icon_ships_in_the_package():
    # hatch ships every file under inferroute_cli/ (packages = ["inferroute_cli", ...]); the icon is one of them.
    assert M.ICON_SOURCE.is_file() and M.ICON_SOURCE.parent.name == "desktop"
    assert "Anteriora mark" in M.ICON_SOURCE.read_text()


def test_the_command_runs_it():
    from inferroute_cli import probant
    src = Path(probant.__file__).read_text()
    assert 'sub.add_parser("menu-entry"' in src and "linux_menu.main()" in src
