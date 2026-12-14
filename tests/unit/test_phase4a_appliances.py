"""Unit tests for Phase 4A appliance detectors and extractors."""

import io
import logging
from pathlib import Path
import struct
import time
from typing import Callable

import pytest

from vantacore_engine.core.backends.appliances.citrix_netscaler import CitrixNetScalerDetector
from vantacore_engine.core.backends.appliances.f5_bigip import F5BIGIPDetector
from vantacore_engine.core.backends.appliances.fortinet_fortios import FortinetFortiOSDetector
from vantacore_engine.core.backends.appliances.juniper_junos import JuniperJunosDetector
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.appliances.sonicwall_sma import SonicWallSMADetector
from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.citrix.netscaler_sessions import CitrixNetScalerSessionExtractor
from vantacore_engine.extractors.f5.tmm_sessions import F5TMMSessionExtractor
from vantacore_engine.extractors.fortinet.fortios_policies import FortiOSPolicyExtractor
from vantacore_engine.extractors.fortinet.fortios_sessions import FortiOSSessionExtractor
from vantacore_engine.extractors.juniper.junos_sessions import JunosSessionExtractor
from vantacore_engine.extractors.linux.modules import LinuxModulesExtractor
from vantacore_engine.extractors.linux.network import LinuxNetworkExtractor
from vantacore_engine.extractors.linux.process import LinuxProcessExtractor
from vantacore_engine.extractors.sonicwall.sma_config import SonicWallSMAConfigExtractor
from vantacore_engine.extractors.sonicwall.sma_sessions import SonicWallSMASessionExtractor
from tests.fixtures.generate_fixtures import _make_elf64_with_pt_load


def test_trap8_all_30_fixtures_platform_routing(dump_path: Callable[[str], Path]) -> None:
    """Trap 8: Verify platform routing across all 6 new fixtures and zero regression on existing ones."""
    registry = PlatformDetectorRegistry()
    expected = {
        "mock_sonicwall_sma.bin": "sonicwall_sma",
        "mock_fortinet_fortios.bin": "fortinet_fortios",
        "mock_f5_bigip.bin": "f5_bigip",
        "mock_juniper_junos.bin": "juniper_junos",
        "mock_citrix_netscaler.bin": "citrix_netscaler",
        "mock_generic_linux.bin": "linux",
        "mock_ivanti_pulsesecure.bin": "ivanti_pulsesecure",
        "mock_paloalto_panos.bin": "paloalto_panos",
        "mock_cisco_asa_lina.bin": "cisco_asa",
        "mock_cisco_ios.bin": "cisco_ios",
        "mock_cisco_iosxe.bin": "cisco_iosxe",
        "mock_cisco_ftd.bin": "cisco_ftd",
        "mock_cisco_nxos.bin": "cisco_nxos",
        "mock_windows_x64.bin": "windows",
        "mock_windows_crashdump.bin": "windows",
    }
    for fname, plat in expected.items():
        p = dump_path(fname)
        with open(p, "rb") as fh:
            det = registry.detect(fh, p.stat().st_size)
        assert det is not None, f"Expected {plat} for {fname}, got None"
        assert det.platform_name() == plat

    raw_p = dump_path("mock_raw_dram.bin")
    with open(raw_p, "rb") as fh:
        assert registry.detect(fh, raw_p.stat().st_size) is None

    # Ivanti non-collision with JuniperJunosDetector
    iv_p = dump_path("mock_ivanti_pulsesecure.bin")
    with open(iv_p, "rb") as fh:
        assert JuniperJunosDetector().detect(fh, iv_p.stat().st_size) == 0.0
    ive_buf = b"Juniper Networks, Inc. IVE OS 9.1R11\x00" + b"\x00" * 1024
    assert JuniperJunosDetector().detect(io.BytesIO(ive_buf), len(ive_buf)) == 0.0


def test_detectors_reject_secondary_only_tokens_and_check_metadata() -> None:
    """Verify secondary tokens alone yield 0.0 and SonicWall SMA 100 vs 1000 metadata."""
    sec_only = _make_elf64_with_pt_load(8192, 0x600000, 0x1000, 0x1000)
    tokens = b"NetExtender\x00persist.db\x00ipsengine\x00tmm\x00rpd\x00aaad\x00"
    sec_only[0x200 : 0x200 + len(tokens)] = tokens
    fh = io.BytesIO(bytes(sec_only))
    for det in (
        SonicWallSMADetector(),
        FortinetFortiOSDetector(),
        F5BIGIPDetector(),
        JuniperJunosDetector(),
        CitrixNetScalerDetector(),
    ):
        assert det.detect(fh, len(sec_only)) == 0.0

    # SonicWall SMA1000 series metadata
    sma1000_det = SonicWallSMADetector()
    sma1000_buf = b"SonicWall SMA 1000\x00Aventail WorkPlace\x00wpcgi\x00"
    assert sma1000_det.detect(io.BytesIO(sma1000_buf), len(sma1000_buf)) >= 0.70
    assert sma1000_det.get_platform_metadata() == {"series": "sma1000"}

    # FreeBSD appliances must exclude linux/* extractors
    assert "linux" not in JuniperJunosDetector().get_compatible_extractor_paths()
    assert "linux" not in CitrixNetScalerDetector().get_compatible_extractor_paths()
    for cls in (LinuxProcessExtractor, LinuxNetworkExtractor, LinuxModulesExtractor):
        for plat in ("sonicwall_sma", "fortinet_fortios", "f5_bigip"):
            assert plat in cls.compatible_platforms
        assert "juniper_junos" not in cls.compatible_platforms
        assert "citrix_netscaler" not in cls.compatible_platforms
    assert "arm64_linux" in LinuxNetworkExtractor.compatible_platforms


def test_trap9_and_trap12_fixture_struct_walk_and_bearer_redaction(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Traps 9 & 12: Struct walk, bearer token + session key redaction, zero log leaks, and SMA anomalies."""
    caplog.set_level(logging.DEBUG)
    backend = FlatImageBackend()

    cases = [
        (
            "mock_sonicwall_sma.bin",
            SonicWallSMASessionExtractor,
            "sonicwall_sma_sessions",
            "sonicwall_sma_secrets",
            "swap_token",
            "SWAP_TOK_0001",
            "SmaBindSecret2026!",
        ),
        (
            "mock_fortinet_fortios.bin",
            FortiOSSessionExtractor,
            "fortios_sessions",
            "fortios_secrets",
            "session_token",
            "SVPN_COOKIE_7401",
            "FgtPskSecret99",
        ),
        (
            "mock_f5_bigip.bin",
            F5TMMSessionExtractor,
            "f5_sessions",
            "f5_secrets",
            "mrh_session",
            "MRH_SESS_1711",
            "F5RadSecret77",
        ),
        (
            "mock_citrix_netscaler.bin",
            CitrixNetScalerSessionExtractor,
            "citrix_sessions",
            "citrix_secrets",
            "nsc_aaac_token",
            "NSC_AAAC_TOK_141",
            "CitrixBindPw55",
        ),
    ]

    for fname, ext_cls, sess_key, sec_key, tok_field, tok_val, extra_sec in cases:
        with open(dump_path(fname), "rb") as fh:
            red = ext_cls(include_secrets=False).run(backend, fh, tmp_path)
            vis = ext_cls(include_secrets=True).run(backend, fh, tmp_path)

        assert len(red[sess_key]) == 1
        assert red[sess_key][0]["extraction_method"] == "struct_walk"
        assert red[sess_key][0][tok_field] is None
        assert red[sess_key][0]["session_key"] is None
        assert red[sess_key][0]["redacted"] is True
        assert len(red[sec_key]) == 3
        assert all(s["redacted"] is True and s["value"] is None for s in red[sec_key])

        assert vis[sess_key][0][tok_field] == tok_val
        assert vis[sess_key][0]["redacted"] is False
        assert vis[sess_key][0]["session_key"] is not None
        assert any(s["value"] == extra_sec for s in vis[sec_key])

        assert tok_val not in caplog.text
        assert extra_sec not in caplog.text

    # Juniper Junos struct walk (sessions, routes, secrets)
    with open(dump_path("mock_juniper_junos.bin"), "rb") as fh:
        j_red = JunosSessionExtractor(include_secrets=False).run(backend, fh, tmp_path)
        j_vis = JunosSessionExtractor(include_secrets=True).run(backend, fh, tmp_path)
    assert len(j_red["junos_sessions"]) == 1
    assert len(j_red["junos_routes"]) == 1
    assert j_red["junos_routes"][0]["prefix"] == "10.20.0.0/16"
    assert j_red["junos_sessions"][0]["session_key"] is None
    assert j_red["junos_sessions"][0]["redacted"] is True
    assert j_vis["junos_sessions"][0]["session_key"] is not None
    assert any(s["value"] == "JunosIkePsk88" for s in j_vis["junos_secrets"])
    assert "JunosIkePsk88" not in caplog.text

    # FortiOS policies & admins
    with open(dump_path("mock_fortinet_fortios.bin"), "rb") as fh:
        fp = FortiOSPolicyExtractor().run(backend, fh, tmp_path)
    assert fp["fortios_policies"][0]["name"] == "allow-sslvpn"
    assert fp["fortios_admins"][0]["admin_user"] == "secadmin"

    # SonicWall SMA config + Trap 12 tampering anomalies
    with open(dump_path("mock_sonicwall_sma.bin"), "rb") as fh:
        sc = SonicWallSMAConfigExtractor().run(backend, fh, tmp_path)
    assert sc["sonicwall_sma_config"][0]["name"] == "corp-rdp"
    indicators = {a["indicator"] for a in sc["sonicwall_sma_anomalies"]}
    assert "/etc/ld.so.preload" in indicators
    assert "/cgi-bin/handleSql" in indicators
    assert "OVERSTEP" in indicators
    assert all(a["severity"] == "HIGH" for a in sc["sonicwall_sma_anomalies"])


def test_trap10_cyclic_pointers_and_format_string_contaminated_secrets(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Trap 10: Cyclic next_va loops terminate in <50ms and %s secrets emit 0 WARNINGs and 0 secret records."""
    backend = FlatImageBackend()

    # Build cyclic structs + contaminated secrets
    def _check_cycle_and_poison(buf: bytearray, ext, sess_key: str, sec_key: str) -> None:
        caplog.clear()
        caplog.set_level(logging.WARNING)
        t0 = time.monotonic()
        res = ext.run(backend, io.BytesIO(bytes(buf)), tmp_path)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert elapsed_ms < 50.0
        assert len(res[sess_key]) == 1
        assert res[sec_key] == []
        assert "extracted at" not in caplog.text

    # 1. SonicWall SMA
    sma = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<I", sma, 0x1200, 0x534D4153)
    sma[0x120C:0x1210] = bytes([10, 1, 1, 1])
    sma[0x1214:0x1219] = b"alice"
    sma[0x1240:0x1242] = b"%s"  # contaminated token
    struct.pack_into("<Q", sma, 0x1290, 0x600200)  # self-loop
    sma[0x1400:0x1410] = b"ldap_bind_pw=%s\x00"
    _check_cycle_and_poison(sma, SonicWallSMASessionExtractor(), "sonicwall_sma_sessions", "sonicwall_sma_secrets")

    # 2. FortiOS
    fgt = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<IIBB", fgt, 0x1200, 0x46475353, 1, 1, 6)
    fgt[0x120C:0x1210] = bytes([10, 1, 1, 1])
    fgt[0x1210:0x1214] = bytes([10, 1, 1, 2])
    fgt[0x1218:0x121C] = b"bob\x00"
    struct.pack_into("<Q", fgt, 0x1280, 0x600200)
    fgt[0x1400:0x140E] = b"SVPNCOOKIE=%s\x00"
    _check_cycle_and_poison(fgt, FortiOSSessionExtractor(), "fortios_sessions", "fortios_secrets")

    # 3. F5 BIG-IP
    f5 = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<IIBB", f5, 0x1200, 0x4635544D, 1, 2, 6)
    f5[0x120C:0x1210] = bytes([10, 1, 1, 1])
    f5[0x1210:0x1214] = bytes([10, 1, 1, 2])
    f5[0x1218:0x121D] = b"carol"
    struct.pack_into("<Q", f5, 0x1288, 0x600200)
    f5[0x1400:0x1411] = b"radius-secret %s\x00"
    _check_cycle_and_poison(f5, F5TMMSessionExtractor(), "f5_sessions", "f5_secrets")

    # 4. Juniper Junos
    jn = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<IIBB", jn, 0x1200, 0x4A4E5353, 1, 1, 6)
    jn[0x120C:0x1210] = bytes([10, 1, 1, 1])
    jn[0x1210:0x1214] = bytes([10, 1, 1, 2])
    struct.pack_into("<Q", jn, 0x1280, 0x600200)
    jn[0x1400:0x1412] = b"pre-shared-key %s\x00"
    _check_cycle_and_poison(jn, JunosSessionExtractor(), "junos_sessions", "junos_secrets")

    # 5. Citrix NetScaler
    ns = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<I", ns, 0x1200, 0x4E534153)
    ns[0x120C:0x1210] = bytes([10, 1, 1, 1])
    ns[0x1214:0x1218] = b"dave"
    ns[0x1240:0x1242] = b"%s"
    struct.pack_into("<Q", ns, 0x1290, 0x600200)
    ns[0x1400:0x140A] = b"radKey %s\x00"
    _check_cycle_and_poison(ns, CitrixNetScalerSessionExtractor(), "citrix_sessions", "citrix_secrets")

    # 6 & 7: Config & Policy cycles
    smac = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<IB", smac, 0x1200, 0x534D4143, 2)
    smac[0x1208:0x120D] = b"portal"
    struct.pack_into("<Q", smac, 0x1278, 0x600200)
    assert len(SonicWallSMAConfigExtractor().run(backend, io.BytesIO(bytes(smac)), tmp_path)["sonicwall_sma_config"]) == 1

    fgpl = _make_elf64_with_pt_load(16384, 0x600000, 0x1000, 0x2000)
    struct.pack_into("<IIBB", fgpl, 0x1200, 0x4647504C, 1, 1, 1)
    fgpl[0x120C:0x1212] = b"allow1"
    struct.pack_into("<Q", fgpl, 0x1278, 0x600200)
    assert len(FortiOSPolicyExtractor().run(backend, io.BytesIO(bytes(fgpl)), tmp_path)["fortios_policies"]) == 1


def test_trap11_level3_text_fallbacks_for_all_7_extractors(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Trap 11: Text-only synthetic buffers (0 struct sentinels) activate Level 3 text_pattern fallback."""
    caplog.set_level(logging.WARNING)
    backend = FlatImageBackend()

    # 1 & 2: SonicWall SMA sessions & config
    sma_txt = (
        b"SonicWall SMA 10.2.1\x00"
        b"swap=TOK_TXT_1 user=alice ip=198.51.100.11 domain=Corp client=NetExtender\x00"
        b"sma-bookmark rdp1 rdp://10.0.0.5 Eng\x00"
        b"sma-domain CorpAD ldap://10.0.0.2 Users\x00"
        b"sma-admin admin1 super\x00"
        b"otp_seed=OTPSECRET99\x00"
    )
    sma_s = SonicWallSMASessionExtractor(include_secrets=False).run(backend, io.BytesIO(sma_txt), tmp_path)
    assert sma_s["sonicwall_sma_sessions"][0]["extraction_method"] == "text_pattern"
    assert sma_s["sonicwall_sma_sessions"][0]["swap_token"] is None
    assert sma_s["sonicwall_sma_sessions"][0]["redacted"] is True
    sma_c = SonicWallSMAConfigExtractor().run(backend, io.BytesIO(sma_txt), tmp_path)
    assert len(sma_c["sonicwall_sma_config"]) == 3
    assert sma_c["sonicwall_sma_config"][0]["extraction_method"] == "text_pattern"

    # 3 & 4: FortiOS sessions & policies
    fgt_txt = (
        b"FortiOS v7.4.3\x00"
        b"sslvpn_session user=bob ip=203.0.113.20 vdom=root SVPNCOOKIE=FGT_TXT_TOK\x00"
        b"forti-policy p1 port1 port2 HTTPS accept\x00"
        b"forti-admin adm1 super_admin\x00"
    )
    fgt_s = FortiOSSessionExtractor(include_secrets=True).run(backend, io.BytesIO(fgt_txt), tmp_path)
    assert fgt_s["fortios_sessions"][0]["extraction_method"] == "text_pattern"
    assert fgt_s["fortios_sessions"][0]["session_token"] == "FGT_TXT_TOK"
    fgt_p = FortiOSPolicyExtractor().run(backend, io.BytesIO(fgt_txt), tmp_path)
    assert fgt_p["fortios_policies"][0]["extraction_method"] == "text_pattern"
    assert fgt_p["fortios_admins"][0]["admin_user"] == "adm1"

    # 5: F5 BIG-IP
    f5_txt = b"BIG-IP 17.1.1\x00MRHSession=MRH_TXT_1 user=carol ip=198.51.100.33 vs=/Common/vs1\x00"
    f5_s = F5TMMSessionExtractor(include_secrets=False).run(backend, io.BytesIO(f5_txt), tmp_path)
    assert f5_s["f5_sessions"][0]["extraction_method"] == "text_pattern"
    assert f5_s["f5_sessions"][0]["mrh_session"] is None

    # 6: Juniper Junos
    jn_txt = (
        b"JUNOS 23.2R1\x00"
        b"junos-session tcp 10.1.1.1:1234 8.8.8.8:443 allow-dns\x00"
        b"junos-route bgp 10.30.0.0/16 192.168.2.1 ge-0/0/1.0\x00"
        b"tacplus-secret TacSecret1\x00"
    )
    jn_s = JunosSessionExtractor(include_secrets=True).run(backend, io.BytesIO(jn_txt), tmp_path)
    assert jn_s["junos_sessions"][0]["extraction_method"] == "text_pattern"
    assert jn_s["junos_routes"][0]["extraction_method"] == "text_pattern"
    assert jn_s["junos_secrets"][0]["value"] == "TacSecret1"

    # 7: Citrix NetScaler
    ns_txt = b"NetScaler NS14.1\x00NSC_AAAC=NSC_TXT_1 user=dave ip=198.51.100.44 vserver=vs_gw\x00"
    ns_s = CitrixNetScalerSessionExtractor(include_secrets=True).run(backend, io.BytesIO(ns_txt), tmp_path)
    assert ns_s["citrix_sessions"][0]["extraction_method"] == "text_pattern"
    assert ns_s["citrix_sessions"][0]["nsc_aaac_token"] == "NSC_TXT_1"

    assert "falling back to text_pattern scan" in caplog.text


def test_appliance_utils_chaining_boundaries_and_ipv4_validation(tmp_path: Path) -> None:
    """Verify _appliance_utils IPv4 guards, chunk-straddling text, and 2-hop next_va chaining."""
    from vantacore_engine.extractors._appliance_utils import extract_ascii_token, is_valid_ipv4

    for bad_ip in ("0.0.0.0", "255.255.255.255", "10.0.0", "10.0.0.abc", "10.0.0.999", "0.1.2.3", "255.1.2.3"):
        assert is_valid_ipv4(bad_ip) is False
    assert is_valid_ipv4("10.1.2.3") is True
    assert extract_ascii_token(b"\x00abc", 0) is None

    # 2-hop next_va chain + chunk-straddling secret at 65530
    backend = FlatImageBackend()
    buf = _make_elf64_with_pt_load(70000, 0x600000, 0x1000, 0x4000)
    # Node 1 at phys 0x1200 (VA 0x600200) -> next_va 0x601000 (phys 0x2000)
    struct.pack_into("<IIBB", buf, 0x1200, 0x46475353, 1, 1, 6)
    buf[0x120C:0x1210] = bytes([10, 0, 0, 1])
    buf[0x1210:0x1214] = bytes([10, 0, 0, 2])
    buf[0x1218:0x121D] = b"user1"
    struct.pack_into("<Q", buf, 0x1280, 0x601000)

    # Node 2 at phys 0x2000 (VA 0x601000) -> next_va 0x602000 (invalid magic at 0x3000)
    struct.pack_into("<IIBB", buf, 0x2000, 0x46475353, 2, 1, 6)
    buf[0x200C:0x2010] = bytes([10, 0, 0, 3])
    buf[0x2010:0x2014] = bytes([10, 0, 0, 4])
    buf[0x2018:0x201D] = b"user2"
    struct.pack_into("<Q", buf, 0x2080, 0x602000)

    # Chunk-straddling secret at 65530 and text line at 65520
    sec = b"psksecret StraddlePsk42\x00"
    buf[65530 : 65530 + len(sec)] = sec

    res = FortiOSSessionExtractor(include_secrets=True).run(backend, io.BytesIO(bytes(buf)), tmp_path)
    assert [s["username"] for s in res["fortios_sessions"]] == ["user1", "user2"]
    assert any(s["value"] == "StraddlePsk42" for s in res["fortios_secrets"])

    # Chunk-straddling text fallback line at 65525
    txt_buf = bytearray(70000)
    line = b"MRHSession=MRH_STRADDLE user=eve ip=198.51.100.77 vs=/Common/vs\x00"
    txt_buf[65525 : 65525 + len(line)] = line
    f5_res = F5TMMSessionExtractor(include_secrets=True).run(backend, io.BytesIO(bytes(txt_buf)), tmp_path)
    assert f5_res["f5_sessions"][0]["username"] == "eve"
