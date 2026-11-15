"""`anteriora closed-box` (15 Nov 2026): a fresh Ubuntu 24.04 (measured on a clean VM: userns restricted, no
bubblewrap) runs the assistant partly boxed. The command explains what the one-time step changes, prints the exact
commands, and runs nothing unless asked (anteriora-privacy: never run by the installer, said before it is done)."""
from inferroute_cli import closed_box_setup as C


def fresh_ubuntu(monkeypatch):
    monkeypatch.setattr(C, "status", lambda: {"linux": True, "restricted": True, "bwrap": False,
                                              "profile_installed": False, "apparmor": True,
                                              "closed_box_available": False})
    monkeypatch.setattr(C.os.path, "exists", lambda p: False if p == C.BWRAP else True)


def test_by_default_it_explains_and_prints_and_runs_nothing(monkeypatch, capsys):
    fresh_ubuntu(monkeypatch)
    ran = []
    monkeypatch.setattr(C.subprocess, "call", lambda c: ran.append(c) or 0)
    assert C.main(install=False) == 0
    out = capsys.readouterr().out
    assert ran == []
    assert "PARTLY boxed" in out and "for every user and program on this computer" in out and "To undo" in out
    assert "sudo apt-get install -y bubblewrap" in out and "/etc/apparmor.d/ir-pi-bwrap" in out


def test_install_runs_exactly_the_printed_commands_in_order(monkeypatch, capsys):
    fresh_ubuntu(monkeypatch)
    ran = []
    monkeypatch.setattr(C.subprocess, "call", lambda c: ran.append(c) or 0)
    C.main(install=True)
    assert ran == C.commands() and ran[0][:3] == ["sudo", "apt-get", "install"]
    assert all(c[0] == "sudo" for c in ran)


def test_the_profile_ships_inside_the_package():
    assert C.packaged_profile().is_file()
    assert "profile ir-pi-bwrap /usr/bin/bwrap" in C.packaged_profile().read_text()
