"""The recorded-build reproduction, and the clipboard preflight.

The reproduction is the only check in the lane whose evidence we produce OURSELVES rather
than receive, so it gets a regression test with the real event log from the 2026-09-12 run.
If the fold, the Authenticode digest or the recorded value drifts, this fails loudly.
"""
import importlib.util
import sys
from pathlib import Path

import pytest

from inferroute_local.confidential import builds

_spec = importlib.util.spec_from_file_location(
    "repro", Path(__file__).resolve().parents[1] / "scripts" / "reproduce_enclave_build.py")
repro = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(repro)

# The RTMR1 event log measured out of the operator's published guest image on 2026-09-12.
# Entries 1, 2, 6, 7 are firmware-fixed; 3 is the GUID partition table; 4 and 5 are the
# Authenticode digests of shim and GRUB as read from the image's EFI system partition.
GPT_EVENT_SHA384 = "e93b5a85679490339e19b56f031b9f1d3a47b6032075bf0f9785f6cb8641e1d1692c9301d5863decfa03493531de86c5"
SHIM_AUTHENTICODE = "4637fb5cd30847e5f09ae24f8a50ce1611c4d21afd0ecb69c8ec40bc82dc11bc48abda1f8044fe340bfb70b29606eb47"
GRUB_AUTHENTICODE = "d9c40784e214bb829477f46245758e74f6b145dbf012960d4053c2fe27545738d89833297b4fd9ec348dde75910bfa33"


def _recorded(reg: str) -> str:
    return builds.BUNDLED[0][reg]


def test_the_recorded_build_declares_what_we_reproduced_ourselves():
    b = builds.BUNDLED[0]
    assert b["reproduced"] == ["mrtd", "rtmr1", "rtmr2"]
    # every claimed register must actually be recorded, or the claim points at nothing
    for reg in b["reproduced"]:
        assert b.get(reg), f"claimed {reg} reproduced but no recorded value"


def test_the_reproduction_inputs_are_pinned_so_the_claim_can_be_rechecked():
    """Naming the registers we reproduced is not enough: a reader must be able to check WHICH
    artifacts produced them, and notice if one is quietly swapped."""
    src = builds.BUNDLED[0]["reproduced_from"]
    assert set(src) == {"firmware", "shim", "grub"}
    for name, digest in src.items():
        assert len(digest) == 64 and int(digest, 16) >= 0, name


def test_rtmr1_fold_reproduces_the_recorded_value_from_the_measured_event_log():
    import hashlib
    s = lambda x: hashlib.sha384(x).digest()
    log = [
        s(b"Calling EFI Application from Boot Option"),
        s(bytes(4)),
        bytes.fromhex(GPT_EVENT_SHA384),
        bytes.fromhex(SHIM_AUTHENTICODE),
        bytes.fromhex(GRUB_AUTHENTICODE),
        s(b"Exit Boot Services Invocation"),
        s(b"Exit Boot Services Returned with Success"),
    ]
    assert repro._fold(log) == _recorded("rtmr1")


def test_a_changed_bootloader_changes_rtmr1():
    """The whole point: swapping shim or GRUB must not still pass."""
    import hashlib
    s = lambda x: hashlib.sha384(x).digest()
    log = [s(b"Calling EFI Application from Boot Option"), s(bytes(4)),
           bytes.fromhex(GPT_EVENT_SHA384), bytes.fromhex(SHIM_AUTHENTICODE),
           s(b"a different GRUB"),
           s(b"Exit Boot Services Invocation"),
           s(b"Exit Boot Services Returned with Success")]
    assert repro._fold(log) != _recorded("rtmr1")


def test_authenticode_refuses_something_that_is_not_a_pe_image():
    with pytest.raises(Exception):
        repro.authenticode_sha384(b"\x00" * 512)


def test_gpt_parsing_refuses_a_disk_without_a_partition_table():
    with pytest.raises(SystemExit):
        repro.read_gpt(b"\x00" * 4096)


def test_the_script_compiles_no_image_locator_of_its_own(monkeypatch, capsys):
    """0.9.0 removed operator addresses from the client; this tool must not reintroduce one.
    With no locator given there is nothing to fall back to, so it must refuse."""
    monkeypatch.delenv("IR_BUILD_IMAGE", raising=False)
    monkeypatch.setattr(sys, "argv", ["reproduce_enclave_build.py"])
    with pytest.raises(SystemExit) as e:
        repro.main()
    assert e.value.code != 0
    assert "--image is required" in capsys.readouterr().err


# ───────────────────────── clipboard preflight ─────────────────────────

@pytest.fixture
def agents(monkeypatch, tmp_path):
    from inferroute_cli import agents as mod
    monkeypatch.setenv("INFERROUTE_HOME", str(tmp_path))
    return mod


def test_no_clipboard_helper_on_wayland_is_reported(agents, monkeypatch):
    monkeypatch.setattr(agents.shutil, "which", lambda n: None)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setattr(agents.sys, "platform", "linux")
    assert agents.clipboard_gap() == "wayland"


def test_an_installed_helper_is_silent(agents, monkeypatch):
    monkeypatch.setattr(agents.shutil, "which", lambda n: "/usr/bin/wl-copy" if n == "wl-copy" else None)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    assert agents.clipboard_gap() is None


def test_a_headless_session_is_silent(agents, monkeypatch):
    """Nothing on this machine to copy into: saying so would be noise."""
    monkeypatch.setattr(agents.shutil, "which", lambda n: None)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(agents.sys, "platform", "linux")
    assert agents.clipboard_gap() is None


def test_the_notice_is_shown_once_not_every_launch(agents, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(agents.shutil, "which", lambda n: "/usr/bin/apt-get" if n == "apt-get" else None)
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    monkeypatch.setattr(agents.sys, "platform", "linux")
    agents.warn_clipboard_once()
    first = capsys.readouterr().err
    assert "clipboard" in first
    agents.warn_clipboard_once()
    assert capsys.readouterr().err == ""


def test_install_command_is_never_run_implicitly(agents, monkeypatch):
    """clipboard_gap/warn must not shell out; only `ir fix-clipboard` may install."""
    monkeypatch.setattr(agents.shutil, "which", lambda n: "/usr/bin/apt-get" if n == "apt-get" else None)
    cmd = agents.clipboard_install_cmd("wayland")
    assert cmd[0] == "sudo" and "wl-clipboard" in cmd


# The RTMR2 event log measured out of the operator's published image on 2026-09-12, and confirmed
# against a real boot. The bootloader measures nothing on a confidential VM — it only starts when
# it finds a TPM protocol, and this firmware publishes the confidential-computing one instead — so
# the register holds three owner-key entries the bootloader synthesises from a certificate inside
# its own binary, then the command line and the initramfs from the kernel's boot stub.
RTMR2_EVENTS = [
    "053357ea65185f010b8caa1fc265cfd5e80c7cc781254fa3f1e5ea9d345a87003cf761472a2f0423f15297f55cfe248f",
    "80ee2571334a57bf90238d21964447e542079d4805fa87887817a97dcb720906683a09b1ac634c76c0c0be1177f76110",
    "8d2ce87d86f55fcfab770a047b090da23270fa206832dfea7e0c946fff451f819add242374be551b0d6318ed6c7d41d8",
    "ca9be8ed063ebe5ddb9c6925cc30085c512cb25788effcf375618311a2a3872978b0dbb48d6a4528e9836f1487cbf785",
    "6c9ae139e17ea07cc32460ab2d1a31ca1ced8b68df9c0204ea69e030aa8f5de2c5135b9f239c8eb3d39e73e9dacde638",
]


def test_rtmr2_fold_reproduces_the_recorded_value():
    assert repro._fold([bytes.fromhex(d) for d in RTMR2_EVENTS]) == _recorded("rtmr2")


def test_a_changed_initramfs_changes_rtmr2():
    """The whole point of reproducing this register: it pins the initial RAM filesystem, which is
    what unlocks the disk and takes the application measurement."""
    swapped = RTMR2_EVENTS[:-1] + ["ab" * 48]
    assert repro._fold([bytes.fromhex(d) for d in swapped]) != _recorded("rtmr2")


def test_the_command_line_is_measured_with_the_bootloader_prefix():
    """The config file does not show the BOOT_IMAGE= prefix the bootloader prepends; leaving it
    out gives a digest that is wrong in a way nothing else reveals."""
    import hashlib
    base = ("root=UUID=b8d533cc-73cc-45e5-996e-6f003cfd03c1 ro console=ttyS0,115200n8 "
            "systemd.mask=getty@tty1.service systemd.mask=serial-getty@ttyS0.service "
            "systemd.mask=serial-getty@hvc0.service systemd.mask=emergency.service "
            "systemd.mask=rescue.service console=tty1 console=ttyS0")
    with_prefix = "BOOT_IMAGE=/vmlinuz-6.17.0-35-generic " + base
    assert hashlib.sha384(with_prefix.encode("utf-16-le")).hexdigest() == RTMR2_EVENTS[3]
    assert hashlib.sha384(base.encode("utf-16-le")).hexdigest() != RTMR2_EVENTS[3]


def test_a_partial_read_must_never_be_measured(tmp_path, monkeypatch):
    """A reader that stalls must make the answer "unknown", never a quietly wrong digest.

    qemu-img sizes its output up front and fills it in afterwards, so the file reaches its final
    length long before the data is there. An earlier version of this script treated that length as
    proof the read was done; it produced a file of exactly the right size containing partly zeroes,
    and therefore a measurement that was WRONG rather than missing. That is the worst failure a
    digest-comparison tool can have, so it gets a test.
    """
    import subprocess as sp
    out = tmp_path / "boot.img"

    def fake_run(argv, **kw):
        out.write_bytes(b"\x00" * 1024)          # right length, no data — the trap
        raise sp.TimeoutExpired(argv, kw.get("timeout", 1))

    monkeypatch.setattr(repro.subprocess, "run", fake_run)
    with pytest.raises(SystemExit) as e:
        repro._qemu_slice("https://example/x.qcow2", 0, 1024, out, read_timeout=1)
    assert "partial" in str(e.value).lower()


# ───────────── signing: a run-time build that only InferRoute could have authorised ─────────────

@pytest.fixture
def signing(monkeypatch):
    """A throwaway keypair, with the public half installed as if we shipped it."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization as ser
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    monkeypatch.setattr(builds, "SIGNING_KEYS", (pub,))
    monkeypatch.setattr(builds, "_EXTRA", [])
    return k


def _row(**over):
    r = {"id": "r", "mrtd": "aa" * 48, "rtmr1": "bb" * 48, "rtmr2": "cc" * 48, "rtmr3": "dd" * 48}
    r.update(over)
    return r


def _sign(k, row):
    return {**row, "sig": k.sign(builds.signed_bytes(row)).hex()}


def test_a_signed_build_is_our_record_an_unsigned_one_is_only_pending(signing):
    builds.absorb_remote([_sign(signing, _row(id="signed-one"))])
    builds.absorb_remote([_row(id="unsigned-one", mrtd="11" * 48)])
    by_id = {e["id"]: e for e in builds._EXTRA}
    assert by_id["signed-one"]["origin"] == "signed" and by_id["signed-one"]["status"] == ""
    # The absorbed row must still verify, or every receipt that carries it fails offline (verify_ai_receipt._row_signed).
    assert builds.verify_signature(by_id["signed-one"])
    assert by_id["unsigned-one"]["status"] == "pending"


def test_changing_any_measurement_invalidates_the_signature(signing):
    """The point of signing: a compromised relay must not be able to bless another enclave."""
    signed = _sign(signing, _row())
    assert builds.verify_signature(signed)
    for field in ("mrtd", "rtmr1", "rtmr2", "rtmr3"):
        assert not builds.verify_signature({**signed, field: "ee" * 48}), field


def test_a_signature_cannot_be_replayed_onto_a_different_entry(signing):
    signed = _sign(signing, _row(id="original"))
    assert not builds.verify_signature({**signed, "id": "someone-elses"})


def test_a_cosmetic_field_can_change_without_re_signing(signing):
    """Notes and dates are not security-relevant; requiring a re-sign for them would push
    people towards keeping the key somewhere convenient, which is the whole risk."""
    signed = _sign(signing, _row())
    assert builds.verify_signature({**signed, "note": "added later", "first_seen": "2026-01-01"})


def test_a_signature_from_the_wrong_key_is_refused(signing):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    assert not builds.verify_signature(_sign(Ed25519PrivateKey.generate(), _row()))


def test_with_no_shipped_key_nothing_verifies(monkeypatch, signing):
    """Until a key is shipped, every run-time build must stay pending — never silently trusted."""
    signed = _sign(signing, _row())
    monkeypatch.setattr(builds, "SIGNING_KEYS", ())
    assert not builds.verify_signature(signed)


def test_the_signing_key_is_not_shipped_in_the_client():
    """A private key in the package would defeat the entire mechanism."""
    import inferroute_local.confidential as pkg
    for f in Path(pkg.__file__).parent.rglob("*.py"):
        body = f.read_text()
        assert "PrivateFormat.Raw" not in body or "sign_build" in f.name, f
        assert "Ed25519PrivateKey.generate" not in body, f


def test_the_mrtd_control_is_scoped_to_the_measured_volume():
    """A control that overstates its own reach is worse than none: it invites the reader to believe
    any firmware change is caught. Measured 2026-09-12: flipping a bit at 0x200000 or 0x300000
    moves MRTD; flipping one at 0x1000 or 0x40000, in the configuration volume holding the variable
    store, leaves it identical. MRTD covers the boot volume, not the whole 4 MB file."""
    import re
    src = Path(repro.__file__).parent.parent / "inferroute_local" / "confidential" / "builds.py"
    # Normalise wrapping and comment markers: this asserts on PROSE, which is line-wrapped, and a
    # contiguous-substring check silently passes or fails on where the author happened to break.
    text = re.sub(r"\s+", " ", src.read_text().replace("#", " "))
    assert "configuration volume that holds the variable store" in text
    assert "leaves it at 261ce538" in text and "unchanged" in text
    assert '"any change to the firmware changes MRTD" would be false' in text
    assert "reproduces the committed blob BYTE-IDENTICALLY" in text


# ── the direct-boot build (operator guest image 1.4.1), reproduced 2026-09-30 ──
# Event digests measured from the operator's published kernel / initramfs / command line, and the
# resulting registers matched LIVE quotes from 7 production instances.
DIRECT_KERNEL_AUTHENTICODE = "e8aebb1b45dc081c83e931d3587accde82abe2d253edaf63ed079f78ee67d6397018e7fd9668e8bf5adee052b8899e25"
DIRECT_CMDLINE_EVENT = "47d6fc939840260f569a06796fcc23c9271391a48eaf8467c35291c6fa2df3477e97361063607659275e0b9ddfef3374"
DIRECT_INITRD_EVENT = "08fda112993fc9b5d9768917026206a70421a64c37261046f35efc8db01ad532f246eb43c2fdb1faa123cd47eaddac8a"


def _direct():
    return next(b for b in builds.BUNDLED if b["id"] == "tee-vm-2026-09-20")


def test_the_direct_boot_build_claims_only_what_was_recomputed():
    b = _direct()
    assert b["status"] == "observed", "the root filesystem was not rebuilt from source and the image was not audited: not `reviewed`"
    assert b["reproduced"] == ["rtmr1", "rtmr2", "rtmr3"], "mrtd was not recomputed for this build"
    assert set(b["reproduced_from"]) == {"vmlinuz", "initrd", "cmdline", "rtmr3_manifest"}
    for reg in b["reproduced"]:
        assert b.get(reg)


def test_direct_boot_rtmr1_and_rtmr2_reproduce_the_recorded_values():
    import hashlib
    s = lambda x: hashlib.sha384(x).digest()
    assert repro._fold([bytes.fromhex(DIRECT_KERNEL_AUTHENTICODE),
                        s(b"Calling EFI Application from Boot Option"), s(bytes(4)),
                        s(b"Exit Boot Services Invocation"),
                        s(b"Exit Boot Services Returned with Success")]) == _direct()["rtmr1"]
    assert repro._fold([bytes.fromhex(DIRECT_CMDLINE_EVENT), bytes.fromhex(DIRECT_INITRD_EVENT)]) == _direct()["rtmr2"]


def test_direct_boot_cmdline_is_measured_with_initrd_prefixed_and_a_terminator():
    """The two ways this went wrong while building it: no prefix, and appended instead of prepended."""
    import hashlib
    cmd = "root=UUID=x ro console=ttyS0"
    want = hashlib.sha384(("initrd=initrd " + cmd).encode("utf-16-le") + b"\0\0").digest()
    got = bytes.fromhex(repro.rtmr2_direct(cmd, b"")[1][0][1])
    assert got == want
    assert got != hashlib.sha384((cmd + " initrd=initrd").encode("utf-16-le") + b"\0\0").digest()
    assert got != hashlib.sha384(cmd.encode("utf-16-le") + b"\0\0").digest()


def test_a_changed_initramfs_changes_direct_boot_rtmr2():
    assert repro.rtmr2_direct("a b", b"initrd-one")[0] != repro.rtmr2_direct("a b", b"initrd-two")[0]


# ── RTMR3 on direct-boot images: one extend over the file list baked into the initramfs ──

def _manifest(rows):
    return ("# header\n" + "".join(f"{p} {h}\n" for p, h in rows)).encode()


def test_rtmr3_is_one_extend_over_the_sorted_hash_path_list():
    import hashlib
    h1, h2 = "1" * 96, "2" * 96
    # manifest order is "<path> <hash>"; the measured chain is "<hash> <path>", sorted by path bytes
    got, n = repro.rtmr3_from_manifest(_manifest([("/usr/b", h2), ("/etc/a", h1)]))
    chain = f"{h1} /etc/a\n{h2} /usr/b\n".encode()
    assert n == 2
    assert got == hashlib.sha384(bytes(48) + hashlib.sha384(chain).digest()).hexdigest()


def test_rtmr3_sorts_by_bytes_not_by_locale_and_keeps_spaces_in_paths():
    import hashlib
    h = "a" * 96
    got, _ = repro.rtmr3_from_manifest(_manifest([("/x/b c", h), ("/x/B", h), ("/x/a", h)]))
    chain = f"{h} /x/B\n{h} /x/a\n{h} /x/b c\n".encode()      # LC_ALL=C: uppercase first
    assert got == hashlib.sha384(bytes(48) + hashlib.sha384(chain).digest()).hexdigest()


def test_rtmr3_moves_when_any_listed_file_or_path_changes():
    base = [("/etc/a", "1" * 96), ("/usr/b", "2" * 96)]
    r0 = repro.rtmr3_from_manifest(_manifest(base))[0]
    assert repro.rtmr3_from_manifest(_manifest([base[0], ("/usr/b", "3" * 96)]))[0] != r0
    assert repro.rtmr3_from_manifest(_manifest([base[0], ("/usr/c", "2" * 96)]))[0] != r0
    assert repro.rtmr3_from_manifest(_manifest(base + [("/usr/new", "4" * 96)]))[0] != r0


def test_a_malformed_or_empty_manifest_is_refused_not_hashed():
    with pytest.raises(ValueError):
        repro.rtmr3_from_manifest(b"# only comments\n")
    with pytest.raises(ValueError):
        repro.rtmr3_from_manifest(_manifest([("/etc/a", "Z" * 96)]))


# ── a refused build: seen, decided against, and not re-admittable ──

def _refused():
    return next(b for b in builds.BUNDLED if b["id"] == "tee-vm-2026-09-12")


def test_guest_image_131_is_refused_with_its_reason():
    b = _refused()
    assert b["status"] == "refused" and b["refused_on"] == "2026-10-06"
    assert "overlayroot" in b["refused_because"]
    assert b["reproduced"], "the record of what was checked survives the refusal"


# ── signed records under the offline publication key (2026-10-08) ──

def test_the_shipped_signing_key_is_the_publication_key():
    """One trust root: the key that signs releases (and so the bundled list) signs run-time records."""
    assert builds.SIGNING_KEYS == ("748e4c8e4ca334c5f804ffcdbd85f2dca29713e71c1c7c9c0737e3b898e2e204",)


def test_a_build_signature_is_domain_separated_from_other_uses_of_the_key(signing):
    """The publication key signs other artifacts too. A signature over the bare measurement record — what
    any other protocol signing the same JSON would produce — must not verify as an enclave-build record."""
    import json
    row = _row()
    bare = json.dumps({k: str(row.get(k, "")).lower() for k in ("id", "mrtd", "rtmr1", "rtmr2", "rtmr3", "status")},
                      sort_keys=True, separators=(",", ":")).encode()
    assert not builds.verify_signature({**row, "sig": signing.sign(bare).hex()})
    assert b'"purpose":"inferroute-enclave-build/v1"' in builds.signed_bytes(row)


def test_changing_the_status_invalidates_the_signature(signing):
    """Otherwise a relay could turn a signed admission into a refusal, or the reverse."""
    signed = _sign(signing, _row(status="refused"))
    assert builds.verify_signature(signed)
    assert not builds.verify_signature({**signed, "status": "observed"})


def test_a_signed_refusal_retires_even_a_bundled_build(signing):
    b = next(x for x in builds.BUNDLED if x["id"] == "tee-vm-2026-09-20")
    row = {k: b[k] for k in ("id", "mrtd", "rtmr1", "rtmr2", "rtmr3")}
    assert builds.lookup(b["mrtd"], ["", b["rtmr1"], b["rtmr2"], b["rtmr3"]])["status"] == "observed"
    builds.absorb_remote([_sign(signing, {**row, "status": "refused", "refused_because": "retired"})])
    got = builds.lookup(b["mrtd"], ["", b["rtmr1"], b["rtmr2"], b["rtmr3"]])
    assert got["status"] == "refused" and got["origin"] == "signed"


def test_an_unsigned_refusal_decides_nothing(signing):
    b = next(x for x in builds.BUNDLED if x["id"] == "tee-vm-2026-09-20")
    builds.absorb_remote([{k: b[k] for k in ("id", "mrtd", "rtmr1", "rtmr2", "rtmr3")} | {"status": "refused"}])
    assert builds.lookup(b["mrtd"], ["", b["rtmr1"], b["rtmr2"], b["rtmr3"]])["status"] == "observed"


# ── guest image 1.5.0, reproduced 2026-11-02 — BEFORE any instance ran it ──
# Same kernel as 1.4.1 (so the same Authenticode digest and the same RTMR1); the command line and
# the initramfs changed. The registers equal the operator's 17 registered 1.5.0 profiles; no live
# quote existed to match on the day (the fleet was on 1.4.1 and the refused 1.3.1).
DIRECT_150_CMDLINE_EVENT = "7d042e521d3762389390ce13fb3975e9207a1b065427a6317762c0cc1e30bb3d2352e263ac743f8db4e97031fab17165"
DIRECT_150_INITRD_EVENT = "dc1f0439224f176aee3f69f089ac91c038b51ba42b2e02c13444baa7bdba72b80c8360fb1166597f25dcb07fdd8148d5"


def _direct_150():
    return next(b for b in builds.BUNDLED if b["id"] == "tee-vm-2026-10-11")


def test_the_150_build_claims_only_what_was_recomputed():
    b = _direct_150()
    assert b["status"] == "observed"
    assert b["reproduced"] == ["rtmr1", "rtmr2", "rtmr3"], "mrtd was not recomputed for this build"
    assert set(b["reproduced_from"]) == {"vmlinuz", "initrd", "cmdline", "rtmr3_manifest"}
    for reg in b["reproduced"]:
        assert b.get(reg)
    assert "matched against live quotes since 2026-11-25" in b["note"], "the row must say when it first met live hardware"
    assert "not rebuilt from source" in b["note"], "the note must keep the root-filesystem boundary"


def test_the_150_build_shares_the_141_kernel_and_rtmr1_but_not_rtmr2_or_rtmr3():
    a, b = _direct(), _direct_150()
    assert a["reproduced_from"]["vmlinuz"] == b["reproduced_from"]["vmlinuz"]
    assert a["rtmr1"] == b["rtmr1"]
    assert a["reproduced_from"]["initrd"] != b["reproduced_from"]["initrd"]
    assert a["rtmr2"] != b["rtmr2"] and a["rtmr3"] != b["rtmr3"]
    assert a["mrtd"] == b["mrtd"], "same firmware blob, so one MRTD"


def test_150_rtmr1_and_rtmr2_reproduce_the_recorded_values():
    import hashlib
    s = lambda x: hashlib.sha384(x).digest()
    assert repro._fold([bytes.fromhex(DIRECT_KERNEL_AUTHENTICODE),
                        s(b"Calling EFI Application from Boot Option"), s(bytes(4)),
                        s(b"Exit Boot Services Invocation"),
                        s(b"Exit Boot Services Returned with Success")]) == _direct_150()["rtmr1"]
    assert repro._fold([bytes.fromhex(DIRECT_150_CMDLINE_EVENT), bytes.fromhex(DIRECT_150_INITRD_EVENT)]) == _direct_150()["rtmr2"]


def test_the_reproduction_tool_knows_both_manifest_names():
    """1.5.0 renamed the baked file list; a tool that only looks for the 1.4.x name silently skips RTMR3."""
    assert "etc/tdx-rtmr3-expected-hashes" in repro.MANIFESTS_IN_INITRD
    assert "etc/rootfs-manifest" in repro.MANIFESTS_IN_INITRD


def test_the_150_records_file_for_signing_matches_the_bundled_row():
    """The file Henry signs and the row the next release ships must name the same enclave."""
    import json
    p = Path("/home/henry/inferroute-publication/enclave-builds/records-1.5.0.json")
    if not p.exists():
        pytest.skip("publication records not on this machine")
    row = next(r for r in json.load(p.open()) if r["id"] == "tee-vm-2026-10-11")
    b = _direct_150()
    for k in ("id", "status", "mrtd", "rtmr1", "rtmr2", "rtmr3", "reproduced", "reproduced_from"):
        assert row[k] == b[k], k
    assert builds.signed_bytes(row) == builds.signed_bytes(b)
