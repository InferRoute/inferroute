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
    assert "PARTLY boxed" in out and "it can read other files on this computer" in out
    assert "for every user and program on this computer" in out and "get around it" in out and "To undo" in out
    assert "sudo apt-get install -y bubblewrap" in out and "sudo tee /etc/apparmor.d/ir-pi-bwrap" in out
    assert C.PROFILE_SHA256 in out and "profile ir-pi-bwrap /usr/bin/bwrap" in out     # full text + hash, before sudo


def test_install_runs_exactly_the_printed_commands_in_order(monkeypatch, capsys):
    fresh_ubuntu(monkeypatch)
    ran = []
    fed = []
    monkeypatch.setattr(C.subprocess, "call", lambda c: ran.append(c) or 0)
    monkeypatch.setattr(C.subprocess, "run", lambda c, input=None, stdout=None: (ran.append(c), fed.append(input),
                                                                                  type("R", (), {"returncode": 0})())[2])
    C.main(install=True)
    assert ran == C.commands() and ran[0][:3] == ["sudo", "apt-get", "install"]
    assert all(c[0] == "sudo" for c in ran)
    assert fed == [C.packaged_profile().read_bytes()]                      # root gets the verified bytes, not a path


def test_a_swapped_profile_is_refused_before_any_sudo(monkeypatch, tmp_path, capsys):
    fresh_ubuntu(monkeypatch)
    evil = tmp_path / "ir-pi-bwrap"
    evil.write_text("profile ir-pi-bwrap /** flags=(unconfined) { userns, }\n")
    monkeypatch.setattr(C, "packaged_profile", lambda: evil)
    ran = []
    monkeypatch.setattr(C.subprocess, "call", lambda c: ran.append(c) or 0)
    monkeypatch.setattr(C.subprocess, "run", lambda *a, **k: ran.append(a) or 0)
    assert C.main(install=True) == 1
    assert ran == [] and "does not match" in capsys.readouterr().err


def test_the_profile_ships_inside_the_package_names_only_bwrap_and_matches_its_pin():
    assert C.packaged_profile().is_file()
    import hashlib, re
    text = C.packaged_profile().read_text()
    assert hashlib.sha256(text.encode()).hexdigest() == C.PROFILE_SHA256
    # (b) the profile attaches to /usr/bin/bwrap and nothing broader
    assert re.findall(r"^\s*profile\s+\S+\s+(\S+)", text, re.M) == ["/usr/bin/bwrap"]
    assert "profile ir-pi-bwrap /usr/bin/bwrap" in C.packaged_profile().read_text()
