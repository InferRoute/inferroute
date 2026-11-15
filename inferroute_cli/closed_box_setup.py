"""`anteriora closed-box`: the optional one-time step that lets the assistant work in a closed box on Linux.

WHY THIS EXISTS (15 Nov 2026). On a fresh Ubuntu 24.04, measured on a clean Google Cloud VM with the live 0.9.141
install: kernel.apparmor_restrict_unprivileged_userns = 1 and bubblewrap is not installed, so the empty network
namespace (the "closed box") cannot be built and the assistant runs only partly boxed (Landlock, by port). The app
said "run scripts/install-confine-profile.sh once", but that script was never in the download.

The rules (anteriora-privacy): the installer never runs sudo; this step is separate, optional, and says exactly what
it changes before it does anything; until it is done the app says "partly boxed", never "closed box". By default this
command only EXPLAINS and PRINTS the commands. With --install it runs those same commands, each through the
person's own sudo prompt.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

PROFILE_NAME = "ir-pi-bwrap"
PROFILE_DEST = Path("/etc/apparmor.d") / PROFILE_NAME
BWRAP = "/usr/bin/bwrap"
# The profile's sha256, pinned here AND published on the download page (anteriora-privacy, 15 Nov). The file sits in
# the user-writable ~/anteriora, so something in the user's account could swap it for a permissive one before root
# installs it: the command refuses any other bytes, and root is handed the VERIFIED bytes (sudo tee from memory), never
# asked to copy the file itself, so nothing can change between the check and the install.
PROFILE_SHA256 = "d1445c953602e7b46b944047375111d18ee708b124c4d22b9fc2b36a93b1fd41"


def packaged_profile() -> Path:
    return Path(__file__).resolve().parent / "apparmor" / PROFILE_NAME


def _restricted() -> bool:
    try:
        return Path("/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read_text().strip() == "1"
    except OSError:
        return False


def status() -> dict:
    from inferroute_local import confinement
    return {"linux": sys.platform.startswith("linux"),
            "restricted": _restricted(),
            "bwrap": os.path.exists(BWRAP),
            "profile_installed": PROFILE_DEST.exists(),
            "apparmor": shutil.which("apparmor_parser") is not None,
            "closed_box_available": bool(confinement.netns_bind_available())}


def verified_profile() -> bytes:
    """The profile's bytes, refused unless they hash to the pinned value."""
    data = packaged_profile().read_bytes()
    got = hashlib.sha256(data).hexdigest()
    if got != PROFILE_SHA256:
        raise ValueError(f"the profile in this install does not match Anteriora's published fingerprint "
                         f"(expected {PROFILE_SHA256}, found {got})")
    return data


def commands() -> List[List[str]]:
    """Exactly what --install runs, in order. Printed first, the same list, so nothing runs that was not shown.
    The tee step is fed the verified bytes on its standard input."""
    out: List[List[str]] = []
    if not os.path.exists(BWRAP):
        out.append(["sudo", "apt-get", "install", "-y", "bubblewrap"])
    out.append(["sudo", "tee", str(PROFILE_DEST)])
    out.append(["sudo", "chmod", "0644", str(PROFILE_DEST)])
    out.append(["sudo", "apparmor_parser", "-r", "-W", str(PROFILE_DEST)])
    return out


WHAT_IT_CHANGES = (
    "What this changes on this computer:\n"
    "  - installs bubblewrap, a standard Ubuntu package, if it is missing;\n"
    "  - adds one AppArmor profile, /etc/apparmor.d/ir-pi-bwrap, which lets bubblewrap create the empty network\n"
    "    namespace the assistant runs in. It applies to bubblewrap for every user and program on this computer,\n"
    "    not only Anteriora: it relaxes, for bubblewrap only, a restriction Ubuntu 24.04 turned on.\n"
    "    That restriction protects against some attacks on the Linux kernel; with this profile, any program on this\n"
    "    computer can use bubblewrap to get around it.\n"
    "It needs an administrator (sudo) once. Anteriora's installer never runs it for you.\n"
    "To undo:  sudo rm /etc/apparmor.d/ir-pi-bwrap && sudo systemctl reload apparmor")


def main(install: bool = False) -> int:
    st = status()
    if not st["linux"]:
        print("This step is for Linux only. On a Mac the assistant always runs in a closed box (a virtual machine).")
        return 0
    if st["closed_box_available"]:
        print("The closed box is already available on this computer: the assistant runs with no internet and no "
              "files beyond its matter's folder. Nothing to do.")
        return 0
    if not st["apparmor"]:
        print("This computer does not use AppArmor, and the closed box is still not available: bubblewrap or "
              "unprivileged network namespaces are missing. The assistant runs partly boxed. Nothing was changed.")
        return 1
    print("The assistant on this computer runs PARTLY boxed. Its network is limited by port number, not by address, so "
          "a computer elsewhere on an allowed port could still be reached. It cannot write outside its matter's folder, "
          "but it can read other files on this computer.\n")
    print(WHAT_IT_CHANGES)
    try:
        profile = verified_profile()
    except (OSError, ValueError) as e:
        print(f"\nRefusing: {e}. Nothing was changed. Reinstall Anteriora, then try again.", file=sys.stderr)
        return 1
    print(f"\nThe profile that would be installed, in full (sha256 {PROFILE_SHA256}; compare it with the one on "
          "anteriora.inferroute.ai/download):\n")
    print(profile.decode("utf-8", "replace"))
    cmds = commands()
    print("The commands, in order (the tee step receives exactly the profile shown above):")
    for c in cmds:
        print("  " + " ".join(c))
    if not install:
        print("\nTo run them now:  anteriora closed-box --install   (each asks for your password through sudo)")
        return 0
    for c in cmds:
        print("\n$ " + " ".join(c), flush=True)
        rc = (subprocess.run(c, input=profile, stdout=subprocess.DEVNULL).returncode if c[1] == "tee"
              else subprocess.call(c))
        if rc != 0:
            print("That command failed; stopping here. Nothing after it ran.", file=sys.stderr)
            return 1
    ok = status()["closed_box_available"]
    print("\nDone. The closed box is now available." if ok else
          "\nInstalled, but the closed box is still not available here. A reboot or `sudo systemctl reload "
          "apparmor` may be needed. Until then the assistant runs partly boxed, and Anteriora says so.")
    return 0 if ok else 1
