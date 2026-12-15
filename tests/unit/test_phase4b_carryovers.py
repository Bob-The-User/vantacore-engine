"""Unit tests for Phase 4B Track A carryover fixes (P4A-01 through P4A-07)."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
from typing import Callable

import pytest

import vantacore_engine.cli as cli
from vantacore_engine.core.audit import ForensicAuditTrail
from vantacore_engine.core.backends.appliances.f5_bigip import F5BIGIPDetector
from vantacore_engine.core.backends.appliances.juniper_junos import JuniperJunosDetector
from vantacore_engine.core.backends.appliances.linux_os import LinuxOSDetector
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.core.backends.windows import WindowsTranslationBackend
from vantacore_engine.extractors._appliance_utils import walk_sentinel_chains
from vantacore_engine.extractors.base import HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper


def test_audit_verify_chain_valid_tampered_wrong_hash_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Trap 1 (P4A-03): verify_chain detects tampering and wrong SHA-256; CLI exits 1."""
    dump_path = tmp_path / "sample.bin"
    dump_bytes = b"VANTACORE_AUDIT_TEST_DUMP" * 64
    dump_path.write_bytes(dump_bytes)
    sha = hashlib.sha256(dump_bytes).hexdigest()

    audit_path = tmp_path / "vantacore_audit.jsonl"
    with ForensicAuditTrail(audit_path, sha) as audit:
        audit.record(ForensicAuditTrail.DUMP_INGESTED, file_size=len(dump_bytes))
        audit.record(ForensicAuditTrail.ARCHITECTURE_DETECTED, arch="x86_64")
        audit.record(ForensicAuditTrail.SCAN_COMPLETED, nodes=4)

    res_ok = ForensicAuditTrail.verify_chain(audit_path, sha)
    assert res_ok == {
        "valid": True,
        "records_verified": 3,
        "first_invalid_line": None,
        "error": None,
    }

    # Wrong dump SHA-256
    wrong_res = ForensicAuditTrail.verify_chain(audit_path, "0" * 64)
    assert wrong_res["valid"] is False
    assert wrong_res["records_verified"] == 0
    assert wrong_res["first_invalid_line"] == 1

    # CLI verify --audit-log valid -> exit 0
    args_ok = argparse.Namespace(dump=str(dump_path), audit_log=str(audit_path), json_output=True)
    with pytest.raises(SystemExit) as exc_ok:
        cli._cmd_verify(args_ok)
    assert exc_ok.value.code == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["audit_chain"]["valid"] is True

    # Tamper line 2 by altering 1 byte in a field value
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    obj2 = json.loads(lines[1])
    obj2["arch"] = "arm64_"
    lines[1] = json.dumps(obj2, sort_keys=True)
    audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res_bad = ForensicAuditTrail.verify_chain(audit_path, sha)
    assert res_bad["valid"] is False
    assert res_bad["records_verified"] == 1
    assert res_bad["first_invalid_line"] == 2

    # CLI verify --audit-log tampered -> exit 1
    args_bad = argparse.Namespace(dump=str(dump_path), audit_log=str(audit_path), json_output=False)
    with pytest.raises(SystemExit) as exc_bad:
        cli._cmd_verify(args_bad)
    assert exc_bad.value.code == 1
    capsys.readouterr()

    # Missing & empty file guards
    missing_res = ForensicAuditTrail.verify_chain(tmp_path / "missing.jsonl", sha)
    assert missing_res["valid"] is False
    assert missing_res["first_invalid_line"] is None

    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("\n  \n", encoding="utf-8")
    empty_res = ForensicAuditTrail.verify_chain(empty_file, sha)
    assert empty_res["valid"] is False
    assert empty_res["error"] == "Audit log is empty"


def test_audit_append_continuity_and_cross_dump_guard(tmp_path: Path) -> None:
    """Trap 12 (ST-06): Appending resumes _prev_hmac for matching dump_hash and rejects mismatches."""
    audit_path = tmp_path / "append_audit.jsonl"
    sha_a = "a" * 64
    sha_b = "b" * 64

    with ForensicAuditTrail(audit_path, sha_a) as first:
        first.record("event_1", step=1)
        first.record("event_2", step=2)

    with ForensicAuditTrail(audit_path, sha_a) as resumed:
        resumed.record("event_3", step=3)

    res = ForensicAuditTrail.verify_chain(audit_path, sha_a)
    assert res == {
        "valid": True,
        "records_verified": 3,
        "first_invalid_line": None,
        "error": None,
    }

    with pytest.raises(ValueError, match="different dump_hash"):
        ForensicAuditTrail(audit_path, sha_b)


def test_windows_kva_shadow_user_proc_before_system_raw_dram() -> None:
    """Trap 2 (P4A-05): User Proc with UDTB before System PID=4 (Server 2019 0x2E0) resolves both."""
    buf = bytearray(256 * 1024)
    # Minimal ntoskrnl/Windows marker so WindowsTranslationBackend.detect() returns True
    buf[0x100:0x120] = b"ntoskrnl.exe\x00Windows NT\x00"

    # First Proc pool block at 0x2000 (User process PID=1234, DTB=0x10000, UserDTB=0x11000)
    buf[0x2002] = 0x90
    buf[0x2003] = 0x02
    buf[0x2004:0x2008] = b"Proc"
    user_ep = 0x2010
    struct.pack_into("<Q", buf, user_ep + 0x28, 0x10000)
    struct.pack_into("<Q", buf, user_ep + 0x280, 0x11000)
    struct.pack_into("<Q", buf, user_ep + 0x2E0, 1234)
    struct.pack_into("<Q", buf, user_ep + 0x440, 1234)

    # Second Proc pool block at 0x4000 (System PID=4 at Server 2019 0x2E0, DTB=0x20000)
    buf[0x4002] = 0x90
    buf[0x4003] = 0x02
    buf[0x4004:0x4008] = b"Proc"
    sys_ep = 0x4010
    struct.pack_into("<Q", buf, sys_ep + 0x28, 0x20000)
    struct.pack_into("<Q", buf, sys_ep + 0x2E0, 4)

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    assert backend.detect(fh) is True
    fh.seek(0)
    backend.initialize(fh)
    try:
        assert backend._kva_shadow_enabled is True
        assert backend._system_dtb == 0x20000
    finally:
        backend.close()


def test_f5_junos_delimited_short_daemon_tokens() -> None:
    """Trap 3 (P4A-06): Substrings like bitmapmd/stmmac/overflowd/srpda must not trigger F5 or Junos."""
    # Valid ELF64 Linux image with deceptive substrings and no vendor banners
    buf = bytearray(64 * 1024)
    buf[0:8] = b"\x7fELF\x02\x01\x01\x00"
    struct.pack_into("<HH", buf, 16, 4, 62)
    payload = b"Linux version 6.6.0\x00bitmapmd\x00stmmac\x00overflowd\x00srpda\x00kmdtest\x00mgdfoo\x00"
    buf[0x200 : 0x200 + len(payload)] = payload

    fh = io.BytesIO(bytes(buf))
    assert F5BIGIPDetector().detect(fh, len(buf)) == 0.0
    fh.seek(0)
    assert JuniperJunosDetector().detect(fh, len(buf)) == 0.0
    fh.seek(0)
    assert LinuxOSDetector().detect(fh, len(buf)) == 0.62

    winner = PlatformDetectorRegistry().detect(fh, len(buf))
    assert winner is not None
    assert winner.platform_name() == "linux"

    # Positive check: delimited short tokens still match when properly bounded
    f5_tok = bytearray(4096)
    f5_tok[0x100:0x120] = b"/usr/sbin/apmd\x00/bin/tmm -v\x00"
    assert F5BIGIPDetector().detect(io.BytesIO(bytes(f5_tok)), len(f5_tok)) > 0.0

    junos_tok = bytearray(4096)
    junos_tok[0x100:0x120] = b"/sbin/flowd\x00rpd: active\x00"
    assert JuniperJunosDetector().detect(io.BytesIO(bytes(junos_tok)), len(junos_tok)) > 0.0


def test_walk_sentinel_chains_raw_dram_no_duplicates() -> None:
    """Trap 4 (P4A-07): Raw non-ELF DRAM chained sentinel structs emit exactly 2 unique records."""
    magic = 0x534D4153
    struct_size = 32
    buf = bytearray(0x8000)

    # Struct A at 0x2000 with next_va = 0x5000 (which equals Struct B's physical offset)
    struct.pack_into("<IIQ", buf, 0x2000, magic, 101, 0x5000)
    # Struct B at 0x5000 with next_va = 0
    struct.pack_into("<IIQ", buf, 0x5000, magic, 202, 0)

    fh = io.BytesIO(bytes(buf))
    backend = FlatImageBackend()
    backend.initialize(fh)
    try:
        mapper = ELFVAMapper(fh, len(buf))
        tracker = HopTracker()

        def _parse(data: bytes, va: int) -> tuple[dict, int]:
            _m, rec_id, next_va = struct.unpack_from("<IIQ", data, 0)
            return ({"id": rec_id, "va": va}, next_va)

        out = walk_sentinel_chains(
            fh,
            len(buf),
            magic,
            struct_size,
            tracker,
            "TestExtractor",
            mapper,
            backend,
            _parse,
        )
        assert len(out) == 2
        assert [rec["id"] for rec in out] == [101, 202]
    finally:
        backend.close()


def test_mock_generic_linux_upgraded_to_elf64(dump_path: Callable[[str], Path]) -> None:
    """Verify P4A-02: mock_generic_linux.bin is a valid 128 KB ELF64 ET_CORE EM_X86_64 image."""
    p = dump_path("mock_generic_linux.bin")
    data = p.read_bytes()
    assert len(data) == 128 * 1024
    assert data[:4] == b"\x7fELF"
    assert data[4] == 2
    assert struct.unpack_from("<HH", data, 16) == (4, 62)

    with open(p, "rb") as fh:
        det = PlatformDetectorRegistry().detect(fh, len(data))
        assert det is not None
        assert det.platform_name() == "linux"
