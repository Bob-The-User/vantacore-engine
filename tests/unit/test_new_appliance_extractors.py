"""Unit tests for Phase 3B appliance extractors (PAN-OS, Ivanti, Cisco FTD)."""

import io
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.cisco.ftd.ftd_sessions import FTDSessionsExtractor
from vantacore_engine.extractors.cisco.ftd.snort_rules import FTDSnortRulesExtractor
from vantacore_engine.extractors.ivanti.pulse_sessions import IvantiPulseSessionExtractor
from vantacore_engine.extractors.linux.modules import LinuxModulesExtractor
from vantacore_engine.extractors.linux.network import LinuxNetworkExtractor
from vantacore_engine.extractors.linux.process import LinuxProcessExtractor
from vantacore_engine.extractors.paloalto.policies import PANPolicyExtractor
from vantacore_engine.extractors.paloalto.sessions import PANSessionExtractor
from vantacore_engine.extractors.paloalto.threat_logs import PANThreatLogExtractor
from tests.fixtures.generate_fixtures import _make_elf64_with_pt_load


def test_panos_extractors_struct_walk_on_fixture(
    dump_path: Callable[[str], Path], tmp_path: Path
) -> None:
    """Verify PAN-OS sessions, policies, and threat_logs parse fixture structs."""
    fixture = dump_path("mock_paloalto_panos.bin")
    backend = FlatImageBackend()

    sess_ext = PANSessionExtractor()
    pol_ext = PANPolicyExtractor()
    thr_ext = PANThreatLogExtractor()

    with open(fixture, "rb") as fh:
        s_res = sess_ext.run(backend, fh, tmp_path)
        p_res = pol_ext.run(backend, fh, tmp_path)
        t_res = thr_ext.run(backend, fh, tmp_path)

    assert len(s_res["panos_sessions"]) == 2
    assert s_res["panos_sessions"][0]["extraction_method"] == "struct_walk"
    assert s_res["panos_sessions"][0]["firmware_version"] == "10.2.3"
    assert sess_ext._hop_tracker.hops_consumed > 0

    assert len(p_res["panos_policies"]) == 1
    assert p_res["panos_policies"][0]["action"] == "allow"
    assert pol_ext._hop_tracker.hops_consumed > 0

    assert len(t_res["panos_threat_logs"]) == 1
    assert t_res["panos_threat_logs"][0]["severity"] == "high"
    assert thr_ext._hop_tracker.hops_consumed > 0


def test_ftd_extractors_struct_walk_on_fixture(
    dump_path: Callable[[str], Path], tmp_path: Path
) -> None:
    """Verify FTD Snort rules and FTD sessions parse fixture structs."""
    fixture = dump_path("mock_cisco_ftd.bin")
    backend = FlatImageBackend()

    snort_ext = FTDSnortRulesExtractor()
    flow_ext = FTDSessionsExtractor()

    with open(fixture, "rb") as fh:
        r_res = snort_ext.run(backend, fh, tmp_path)
        f_res = flow_ext.run(backend, fh, tmp_path)

    assert len(r_res["ftd_snort_rules"]) == 2
    assert r_res["ftd_snort_rules"][0]["sid"] == 1000001
    assert r_res["ftd_snort_rules"][0]["extraction_method"] == "struct_walk"
    assert snort_ext._hop_tracker.hops_consumed > 0

    assert len(f_res["ftd_sessions"]) == 2
    assert f_res["ftd_sessions"][0]["verdict"] == "ALLOW"
    assert f_res["ftd_sessions"][1]["verdict"] == "BLOCK"
    assert flow_ext._hop_tracker.hops_consumed > 0


def test_ivanti_secret_redaction_and_plaintext_without_log_leak(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify Ivanti redacts AES-256 session_key and LDAP password by default with zero leaks."""
    caplog.set_level(logging.WARNING)
    fixture = dump_path("mock_ivanti_pulsesecure.bin")
    backend = FlatImageBackend()

    ext_redacted = IvantiPulseSessionExtractor(include_secrets=False)
    ext_visible = IvantiPulseSessionExtractor(include_secrets=True)

    with open(fixture, "rb") as fh:
        res_red = ext_redacted.run(backend, fh, tmp_path)
        res_vis = ext_visible.run(backend, fh, tmp_path)

    assert len(res_red["ivanti_sessions"]) == 1
    assert res_red["ivanti_sessions"][0]["username"] == "alice"
    assert res_red["ivanti_sessions"][0]["redacted"] is True
    assert res_red["ivanti_sessions"][0]["session_key"] is None
    assert len(res_red["ivanti_secrets"]) == 2
    assert all(s["redacted"] is True and s["value"] is None for s in res_red["ivanti_secrets"])

    expected_key_hex = bytes(range(1, 33)).hex()
    assert res_vis["ivanti_sessions"][0]["session_key"] == expected_key_hex
    secret_vals = {s["secret_type"]: s["value"] for s in res_vis["ivanti_secrets"]}
    assert secret_vals["session_key"] == expected_key_hex
    assert secret_vals["ldap-bind-password"] == "BindPass!2026"

    assert "Ivanti secret" in caplog.text
    assert expected_key_hex not in caplog.text
    assert "BindPass!2026" not in caplog.text


def test_all_six_extractors_level3_text_fallback_and_cycles(tmp_path: Path) -> None:
    """Verify Level 3 text fallback paths and cyclic pointer termination for all 6 extractors."""
    backend = FlatImageBackend()

    # 1. PAN-OS text fallback
    pan_buf = (
        b"PanOS 10.2.3\x00"
        b"PANFLOW 901 TCP 10.0.0.1:1234 8.8.8.8:443 app=ssl rule=web\x00"
        b"pan-policy allow-ssh trust untrust ssh allow\x00"
        b"THREAT,50001,critical,10.0.0.5,198.51.100.2,web-browsing,drop,http://bad.test/x\x00"
    )
    pan_fh = io.BytesIO(pan_buf)
    assert PANSessionExtractor().run(backend, pan_fh, tmp_path)["panos_sessions"][0]["extraction_method"] == "text_pattern"
    assert PANPolicyExtractor().run(backend, pan_fh, tmp_path)["panos_policies"][0]["extraction_method"] == "text_pattern"
    assert PANThreatLogExtractor().run(backend, pan_fh, tmp_path)["panos_threat_logs"][0]["extraction_method"] == "text_pattern"

    # 2. Ivanti DSID + radius-secret text fallback
    iv_buf = (
        b"Pulse Secure 9.1R11\x00"
        b"DSID=sid_999 user=bob ip=198.51.100.10 realm=Corp role=Admins\x00"
        b"radius-secret RadSecret42\x00"
    )
    iv_res = IvantiPulseSessionExtractor(include_secrets=True).run(backend, io.BytesIO(iv_buf), tmp_path)
    assert iv_res["ivanti_sessions"][0]["extraction_method"] == "text_pattern"
    assert iv_res["ivanti_secrets"][0]["value"] == "RadSecret42"

    # 3. FTD Snort & FTD-FLOW text fallback
    ftd_buf = (
        b"Cisco Firepower Threat Defense 7.2.0\x00"
        b'drop tcp any any -> any 443 (msg:"Test Rule"; sid:999001;)\x00'
        b"FTD-FLOW 8001 TCP 10.1.1.1:50000 10.2.2.2:443 ALLOW https\x00"
    )
    ftd_fh = io.BytesIO(ftd_buf)
    assert FTDSnortRulesExtractor().run(backend, ftd_fh, tmp_path)["ftd_snort_rules"][0]["sid"] == 999001
    assert FTDSessionsExtractor().run(backend, ftd_fh, tmp_path)["ftd_sessions"][0]["verdict"] == "ALLOW"

    # 4. Cyclic pointer guard on PAN-OS session struct
    cyc = _make_elf64_with_pt_load(65536, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<I", cyc, 0x1200, 0x50414E53)
    struct.pack_into("<I", cyc, 0x1204, 1)
    struct.pack_into("<B", cyc, 0x1208, 6)
    cyc[0x120C:0x1210] = bytes([10, 0, 0, 1])
    struct.pack_into(">H", cyc, 0x1210, 1234)
    cyc[0x1212:0x1216] = bytes([10, 0, 0, 2])
    struct.pack_into(">H", cyc, 0x1216, 443)
    struct.pack_into("<Q", cyc, 0x1258, 0x600200)  # self-loop
    res_cyc = PANSessionExtractor().run(backend, io.BytesIO(bytes(cyc)), tmp_path)
    assert len(res_cyc["panos_sessions"]) == 1


def test_linux_extractors_compatible_platforms_and_hop_reset(tmp_path: Path) -> None:
    """Verify CF-03/ST-08: compatible_platforms includes new appliances and HopTracker resets."""
    for cls in (LinuxProcessExtractor, LinuxNetworkExtractor, LinuxModulesExtractor):
        for plat in ("cisco_ftd", "cisco_nxos", "paloalto_panos", "ivanti_pulsesecure"):
            assert plat in cls.compatible_platforms

    ext = LinuxNetworkExtractor()
    fh = io.BytesIO(b"\x00" * 4096)
    ext.run(FlatImageBackend(), fh, tmp_path)
    first_hops = ext._hop_tracker.hops_consumed
    assert first_hops == 1
    ext.run(FlatImageBackend(), fh, tmp_path)
    assert ext._hop_tracker.hops_consumed == 1


def test_chained_next_va_walks_for_policies_threats_and_ivanti(tmp_path: Path) -> None:
    """Verify iterative next_va chain walking across PAN-OS policies/threats and Ivanti."""
    backend = FlatImageBackend()

    # PAN-OS policies 2-hop chain
    pol_buf = _make_elf64_with_pt_load(65536, 0x600000, 0x1000, 0x4000)
    struct.pack_into("<I", pol_buf, 0x1200, 0x50414E50)
    struct.pack_into("<B", pol_buf, 0x1204, 1)
    pol_buf[0x1208:0x120E] = b"rule-1"
    struct.pack_into("<Q", pol_buf, 0x1258, 0x601000)
    struct.pack_into("<I", pol_buf, 0x2000, 0x50414E50)
    struct.pack_into("<B", pol_buf, 0x2004, 2)
    pol_buf[0x2008:0x200E] = b"rule-2"
    pol_res = PANPolicyExtractor().run(backend, io.BytesIO(bytes(pol_buf)), tmp_path)
    assert [p["rule_name"] for p in pol_res["panos_policies"]] == ["rule-1", "rule-2"]

    # PAN-OS threat logs 2-hop chain
    thr_buf = _make_elf64_with_pt_load(65536, 0x600000, 0x1000, 0x4000)
    struct.pack_into("<I", thr_buf, 0x1200, 0x50414E54)
    struct.pack_into("<I", thr_buf, 0x1204, 1001)
    struct.pack_into("<B", thr_buf, 0x1208, 3)
    struct.pack_into("<B", thr_buf, 0x1209, 1)
    thr_buf[0x120C:0x1210] = bytes([10, 0, 0, 1])
    thr_buf[0x1212:0x1216] = bytes([10, 0, 0, 2])
    struct.pack_into("<Q", thr_buf, 0x1250, 0x601000)
    struct.pack_into("<I", thr_buf, 0x2000, 0x50414E54)
    struct.pack_into("<I", thr_buf, 0x2004, 1002)
    struct.pack_into("<B", thr_buf, 0x2008, 5)
    struct.pack_into("<B", thr_buf, 0x2009, 3)
    thr_buf[0x200C:0x2010] = bytes([10, 0, 0, 3])
    thr_buf[0x2012:0x2016] = bytes([10, 0, 0, 4])
    thr_res = PANThreatLogExtractor().run(backend, io.BytesIO(bytes(thr_buf)), tmp_path)
    assert [t["threat_id"] for t in thr_res["panos_threat_logs"]] == [1001, 1002]

    # Ivanti 2-hop chain
    iv_buf = _make_elf64_with_pt_load(65536, 0x700000, 0x1000, 0x4000)
    struct.pack_into("<I", iv_buf, 0x1200, 0x50554C53)
    iv_buf[0x1208:0x120C] = bytes([192, 0, 2, 1])
    iv_buf[0x120C:0x1211] = b"user1"
    iv_buf[0x1220:0x1226] = b"sid_01"
    struct.pack_into("<Q", iv_buf, 0x1280, 0x701000)
    struct.pack_into("<I", iv_buf, 0x2000, 0x50554C53)
    iv_buf[0x2008:0x200C] = bytes([192, 0, 2, 2])
    iv_buf[0x200C:0x2011] = b"user2"
    iv_buf[0x2020:0x2026] = b"sid_02"
    iv_res = IvantiPulseSessionExtractor().run(backend, io.BytesIO(bytes(iv_buf)), tmp_path)
    assert [s["username"] for s in iv_res["ivanti_sessions"]] == ["user1", "user2"]

    # FTD flows & Snort rules with invalid/chained cases
    ftd_buf = _make_elf64_with_pt_load(65536, 0x500000, 0x1000, 0x4000)
    struct.pack_into("<I", ftd_buf, 0x1200, 0x46544446)
    struct.pack_into("<I", ftd_buf, 0x1204, 1)
    struct.pack_into("<B", ftd_buf, 0x1208, 6)
    struct.pack_into("<B", ftd_buf, 0x1209, 3)  # TRUST
    ftd_buf[0x120C:0x1210] = bytes([10, 1, 1, 1])
    ftd_buf[0x1212:0x1216] = bytes([10, 2, 2, 2])
    struct.pack_into("<Q", ftd_buf, 0x1238, 0x501000)
    struct.pack_into("<I", ftd_buf, 0x2000, 0x46544446)
    struct.pack_into("<I", ftd_buf, 0x2004, 2)
    struct.pack_into("<B", ftd_buf, 0x2008, 17)
    struct.pack_into("<B", ftd_buf, 0x2009, 4)  # INSPECT
    ftd_buf[0x200C:0x2010] = bytes([10, 1, 1, 3])
    ftd_buf[0x2012:0x2016] = bytes([10, 2, 2, 4])
    ftd_res = FTDSessionsExtractor().run(backend, io.BytesIO(bytes(ftd_buf)), tmp_path)
    assert [f["verdict"] for f in ftd_res["ftd_sessions"]] == ["TRUST", "INSPECT"]

    # PAN-OS session boundary-straddling struct test
    straddle = bytearray(70000)
    off = 65520
    struct.pack_into("<I", straddle, off, 0x50414E53)
    struct.pack_into("<I", straddle, off + 4, 333)
    struct.pack_into("<B", straddle, off + 8, 6)
    straddle[off + 0x0C : off + 0x10] = bytes([10, 0, 0, 5])
    straddle[off + 0x12 : off + 0x16] = bytes([10, 0, 0, 6])
    straddle_res = PANSessionExtractor().run(backend, io.BytesIO(bytes(straddle)), tmp_path)
    assert straddle_res["panos_sessions"][0]["session_id"] == 333

    # Invalid/malformed structs fall back cleanly without crashing
    bad_pan = bytearray(4096)
    struct.pack_into("<I", bad_pan, 0x100, 0x50414E53)
    struct.pack_into("<I", bad_pan, 0x200, 0x50414E50)
    struct.pack_into("<I", bad_pan, 0x300, 0x50414E54)
    struct.pack_into("<I", bad_pan, 0x400, 0x46544446)
    bad_fh = io.BytesIO(bytes(bad_pan))
    assert PANSessionExtractor().run(backend, bad_fh, tmp_path)["panos_sessions"] == []
    assert PANPolicyExtractor().run(backend, bad_fh, tmp_path)["panos_policies"] == []
    assert PANThreatLogExtractor().run(backend, bad_fh, tmp_path)["panos_threat_logs"] == []
    assert FTDSessionsExtractor().run(backend, bad_fh, tmp_path)["ftd_sessions"] == []


def test_p3b_01_pan_threat_logs_malformed_csv_and_chain_edge_cases(tmp_path: Path) -> None:
    """Verify P3B-01: PANThreatLogExtractor CSV edge cases & chained struct errors (>=85% cov)."""
    backend = FlatImageBackend()

    # 1. Malformed CSV lines + duplicate + chunk-straddling THREAT line at 65530
    csv_buf = bytearray(70000)
    lines = (
        b"THREAT,1,high,10.0.0.1\x00"                                               # < 8 fields
        b"THREAT,notint,high,10.0.0.1,10.0.0.2,app,drop,http://a\x00"               # non-int id
        b"THREAT,2,high,0.0.0.0,10.0.0.2,app,drop,http://b\x00"                     # invalid IP
        b"THREAT,3,high,10.0.0.1,10.0.0.2,app,drop,http://ok\x00"                   # valid
        b"THREAT,3,high,10.0.0.1,10.0.0.2,app,drop,http://ok\x00"                   # duplicate
    )
    csv_buf[0x100 : 0x100 + len(lines)] = lines
    straddle = b"THREAT,4,low,10.0.0.3,10.0.0.4,dns,alert,http://straddle.test\x00"
    csv_buf[65530 : 65530 + len(straddle)] = straddle
    res_csv = PANThreatLogExtractor().run(backend, io.BytesIO(bytes(csv_buf)), tmp_path)
    ids = [r["threat_id"] for r in res_csv["panos_threat_logs"]]
    assert ids == [3, 4]

    # 2. Chained next_va -> invalid magic, invalid severity, and OOB
    elf = _make_elf64_with_pt_load(65536, 0x600000, 0x1000, 0x5000)
    # Valid root struct at 0x1200 pointing to invalid-severity struct at 0x601000
    struct.pack_into("<I", elf, 0x1200, 0x50414E54)
    struct.pack_into("<I", elf, 0x1204, 10)
    struct.pack_into("<B", elf, 0x1208, 4)
    struct.pack_into("<B", elf, 0x1209, 2)
    elf[0x120C:0x1210] = bytes([10, 0, 0, 1])
    elf[0x1212:0x1216] = bytes([10, 0, 0, 2])
    struct.pack_into("<Q", elf, 0x1250, 0x601000)

    # Struct at 0x2000 (VA 0x601000) with invalid severity 99
    struct.pack_into("<I", elf, 0x2000, 0x50414E54)
    struct.pack_into("<B", elf, 0x2008, 99)

    # Struct at 0x2200 pointing to invalid magic at 0x602000
    struct.pack_into("<I", elf, 0x2200, 0x50414E54)
    struct.pack_into("<I", elf, 0x2204, 20)
    struct.pack_into("<B", elf, 0x2208, 2)
    struct.pack_into("<B", elf, 0x2209, 1)
    elf[0x220C:0x2210] = bytes([10, 0, 0, 3])
    elf[0x2212:0x2216] = bytes([10, 0, 0, 4])
    struct.pack_into("<Q", elf, 0x2250, 0x602000)

    # Struct at 0x3200 with invalid IPs
    struct.pack_into("<I", elf, 0x3200, 0x50414E54)
    struct.pack_into("<B", elf, 0x3208, 2)
    struct.pack_into("<B", elf, 0x3209, 1)

    res_chain = PANThreatLogExtractor().run(backend, io.BytesIO(bytes(elf)), tmp_path)
    assert [t["threat_id"] for t in res_chain["panos_threat_logs"]] == [10, 20]


def test_p3b_05_elf_va_mapper_pn_xnum_cap_and_truncation_break(tmp_path: Path) -> None:
    """Verify P3B-05: ELFVAMapper caps 5000 PT_NOTE segments at 4096 and post-truncation break."""
    from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper

    # Build minimal ELF64 with 5000 PT_NOTE program headers
    ph_count = 5000
    phoff = 64
    buf = bytearray(phoff + ph_count * 56)
    buf[0:16] = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", buf, 16, 4, 62, 1, 0, phoff, 0, 0, 64, 56, ph_count, 64, 0, 0)
    for i in range(ph_count):
        # All PT_NOTE (p_type=4)
        struct.pack_into("<IIQQQQQQ", buf, phoff + i * 56, 4, 0, 0, 0, 0, 0, 0, 4)

    mapper = ELFVAMapper(io.BytesIO(bytes(buf)), len(buf))
    assert mapper.is_elf is True
    assert mapper._segments == []


def test_p3b_06_format_string_secret_prefilter(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify P3B-06: ASA VPN & Ivanti ignore '%s' format strings when include_secrets=False."""
    from vantacore_engine.extractors.cisco.asa.vpn_sessions import ASAVPNSessionsExtractor

    caplog.set_level("WARNING")
    asa_buf = b"Cisco ASA 9.14.1.6\x00pre-shared-key %s\x00"
    asa_res = ASAVPNSessionsExtractor(include_secrets=False).run(
        FlatImageBackend(), io.BytesIO(asa_buf), tmp_path
    )
    assert asa_res["vpn_psks"] == []

    iv_buf = b"Pulse Secure 9.1R11\x00ldap-bind-password %s\x00"
    iv_res = IvantiPulseSessionExtractor(include_secrets=False).run(
        FlatImageBackend(), io.BytesIO(iv_buf), tmp_path
    )
    assert iv_res["ivanti_secrets"] == []
    assert "extracted at" not in caplog.text


def test_st08_linux_kernel_va_bounds_arm64_and_pml5() -> None:
    """Verify ST-08: Linux extractors adapt kernel VA bounds for ARM64 and PML5."""
    from vantacore_engine.extractors.linux.modules import (
        _is_valid_kernel_va as mod_is_valid_va,
        _resolve_kernel_va_min as mod_resolve_min,
    )
    from vantacore_engine.extractors.linux.process import (
        _is_valid_kernel_va as proc_is_valid_va,
        _resolve_kernel_va_min as proc_resolve_min,
    )

    assert "arm64_linux" in LinuxProcessExtractor.compatible_platforms
    assert "arm64_linux" in LinuxModulesExtractor.compatible_platforms

    class _DummyBackend:
        def __init__(self, kbase: int) -> None:
            self._kbase = kbase

        def get_kernel_base(self) -> int:
            return self._kbase

    arm_min = proc_resolve_min(_DummyBackend(0xFFFF000000000000))  # type: ignore[arg-type]
    assert arm_min == 0xFFFF000000000000
    assert proc_is_valid_va(0xFFFF000000001000, arm_min) is True

    pml5_min = mod_resolve_min(_DummyBackend(0xFF00000000000000))  # type: ignore[arg-type]
    assert pml5_min == 0xFF00000000000000
    assert mod_is_valid_va(0xFF11000000001000, pml5_min) is True
