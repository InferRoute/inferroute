"""Anteriora in the Linux app menu, for installs made with the curl installer (0.9.142).

Writes two files and nothing else:

  ~/.local/share/applications/anteriora.desktop   the menu entry (the removal line names exactly this file)
  <install folder>/share/anteriora/anteriora.svg   its icon, INSIDE the install folder, so `rm -rf ~/anteriora`
                                                   takes it away with everything else

Both are referred to by absolute path. `Exec` is the install folder's own `bin/anteriora`, not a bare
`anteriora`: ~/.local/bin, where the installer links that name, is not on the PATH of every desktop session,
and an entry that fails there does so silently. The path is fixed on purpose rather than taken from
$XDG_DATA_HOME, because the removal line privacy cleared names this path and no other.

Linux only. Running it again rewrites the same two files with the same bytes.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Dict, Optional

ENTRY_NAME = "anteriora.desktop"
ICON_NAME = "anteriora.svg"
ICON_SOURCE = Path(__file__).resolve().parent / "desktop" / ICON_NAME


class MenuEntryError(Exception):
    pass


def entry_path(home: Optional[Path] = None) -> Path:
    return (home or Path.home()) / ".local" / "share" / "applications" / ENTRY_NAME


def icon_path(target: Path) -> Path:
    return target / "share" / "anteriora" / ICON_NAME


def install_folder() -> Path:
    """The environment this program runs from (~/anteriora for a curl install). sys.prefix, not resolved: the
    venv's own path is what the person knows and what `rm -rf` names, even if its python is a link elsewhere."""
    return Path(sys.prefix)


def _exec_quote(path: str) -> str:
    """One Exec argument, per the Desktop Entry spec: quoted if it holds a space or a reserved character, with
    `"`, `` ` ``, `$` and `\\` escaped inside the quotes; a literal `%` is written `%%` either way. Then the
    general string escaping applies to the value, which doubles each backslash again."""
    arg = path.replace("%", "%%")
    if any(c in arg for c in " \t\n\"'\\><~|&;$*?#()`"):
        arg = '"' + "".join("\\" + c if c in '"`$\\' else c for c in arg) + '"'
    return arg.replace("\\", "\\\\")


def _string_value(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n").replace("\t", "\\t").replace("\r", "\\r")


def desktop_entry(program: Path, icon: Path) -> str:
    # Terminal=false. `anteriora` (= `anteriora home`) needs no terminal: it asks for the Anteriora key in the
    # PAGE (the key box on the Matters page, POST /api/key), never on the command line; what it prints is the link
    # it also opens in the browser, plus warnings meant for someone who started it from a shell; and it is stopped
    # with the page's "Quit Anteriora" button. A terminal window would give a non-technical person a screen of
    # text they do not need and a second, easy-to-close thing whose closing silently ends every open session.
    # Starting it again from the menu while it runs reopens the page (probant_home.running_home), so a closed
    # tab is never a dead end.
    return "\n".join([
        "[Desktop Entry]",
        "Type=Application",
        "Version=1.5",
        "Name=Anteriora",
        "GenericName=Prior-art and name check",
        "Comment=Prior-art survey and trademark name check, with the assistant on a verified sealed machine",
        f"Exec={_exec_quote(str(program))}",
        f"Icon={_string_value(str(icon))}",
        "Terminal=false",
        "Categories=Office;",
        "Keywords=patent;prior art;trademark;name check;invention;",
        "StartupNotify=false",
        "",
    ])


def _write_if_changed(path: Path, data: bytes, mode: int) -> bool:
    """Atomically write `data` unless the file already holds exactly it. Returns whether it was written."""
    try:
        if path.read_bytes() == data:
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            tmp.unlink()
    return True


def write_menu_entry(target: Optional[Path] = None, home: Optional[Path] = None,
                     platform: Optional[str] = None) -> Dict[str, object]:
    """Write the icon and the menu entry. Returns {"entry", "icon", "exec", "changed": [paths written]}."""
    if not (platform or sys.platform).startswith("linux"):
        raise MenuEntryError("The app-menu entry is for Linux. Nothing was written.")
    target = Path(target) if target is not None else install_folder()
    program = target / "bin" / "anteriora"
    if not program.is_file():
        raise MenuEntryError(f"{program} was not found, so there is nothing for a menu entry to start. Nothing was written.")
    if not program.is_absolute():
        raise MenuEntryError(f"{program} is not an absolute path. Nothing was written.")
    icon, entry = icon_path(target), entry_path(home)
    changed = []
    # 0644 / 0644: nothing in either file is private (the program's path and a logo), and the desktop's menu
    # reads them as the same user anyway. Set explicitly because Anteriora's commands run under umask 077.
    if _write_if_changed(icon, ICON_SOURCE.read_bytes(), 0o644):
        changed.append(str(icon))
    if _write_if_changed(entry, desktop_entry(program, icon).encode("utf-8"), 0o644):
        changed.append(str(entry))
    return {"entry": str(entry), "icon": str(icon), "exec": str(program), "changed": changed}


def main() -> int:
    try:
        got = write_menu_entry()
    except MenuEntryError as e:
        sys.stderr.write(f"\n  {e}\n\n")
        return 2
    state = "written" if got["changed"] else "already up to date"
    print(f"  Anteriora is in the app menu ({state}):")
    print(f"    menu entry: {got['entry']}")
    print(f"    icon:       {got['icon']}")
    print(f"    starts:     {got['exec']}")
    return 0
