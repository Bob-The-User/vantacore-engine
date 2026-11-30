"""Unit tests for Cisco ASA version-tagged struct-walk extractors and ELFVAMapper."""

import io
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.cisco.asa.acl_rules import ASAACLRulesExtractor
from vantacore_engine.extractors.cisco.asa.conn_table import ASAConnTableExtractor
from vantacore_engine.extractors.cisco.asa.layouts import (
    ELFVAMapper,
    detect_asa_firmware_version,
    select_layout,
)
from vantacore_engine.extractors.cisco.asa.lina_process import LinaProcessExtractor
from vantacore_engine.extractors.cisco.asa.vpn_sessions import ASAVPNSessionsExtractor
from tests.fixtures.generate_fixtures import _make_elf64_with_pt_load


def test_asa_all_extractors_struct_walk_on_fixture(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify all 4 ASA extractors parse mock_cisco_asa_lina_structs.bin via struct_walk."""
    caplog.set_level(logging.WARNING)
    fixture = dump_path("mock_cisco_asa_lina_structs.bin")
    backend = FlatImageBackend()

    with open(fixture, "rb") as fh:
        conn_res = ASAConnTableExtractor().run(backend, fh, tmp_path)
        acl_res = ASAACLRulesExtractor().run(backend, fh, tmp_path)
        vpn_redacted = ASAVPNSessionsExtractor(include_secrets=False).run(backend, fh, tmp_path)
        vpn_visible = ASAVPNSessionsExtractor(include_secrets=True).run(backend, fh, tmp_path)
        proc_res = LinaProcessExtractor().run(backend, fh, tmp_path)

    assert len(conn_res["connections"]) == 2
    for c in conn_res["connections"]:
        assert c["extraction_method"] == "struct_walk"
        assert c["firmware_version"] == "9.14.1.6"
        assert c["struct_layout_version"] == "9.12-9.16"
    assert conn_res["connections"][0]["ingress_interface"] == "outside"
    assert conn_res["connections"][0]["egress_interface"] == "inside"

    assert len(acl_res["acl_rules"]) == 2
    assert acl_res["acl_rules"][0]["extraction_method"] == "struct_walk"
    assert acl_res["acl_rules"][0]["remark"] == "Allow HTTPS inbound"

    assert len(vpn_redacted["vpn_sessions"]) == 1
    assert vpn_redacted["vpn_sessions"][0]["extraction_method"] == "struct_walk"
    assert vpn_redacted["vpn_sessions"][0]["cert_dn"] == "CN=asa-vpn.example.com"
    assert vpn_redacted["vpn_psks"][0]["redacted"] is True
    assert vpn_redacted["vpn_psks"][0]["value"] is None
    assert vpn_visible["vpn_psks"][0]["redacted"] is False
    assert vpn_visible["vpn_psks"][0]["value"] == "TopSecretASAPSK99"
    assert "VPN pre-shared key extracted from memory" in caplog.text
    assert "TopSecretASAPSK99" not in caplog.text

    sources = {t["source"] for t in proc_res["lina_threads"]}
    assert "struct_walk" in sources
    assert "elf_note" in sources


def test_asa_cyclic_next_va_terminates_with_one_record(tmp_path: Path) -> None:
    """Verify cyclic next_va pointing back to head terminates immediately with 1 record."""
    buf = _make_elf64_with_pt_load(65536, 0x400000, 0x1000, 0x2000)
    banner = b"Cisco Adaptive Security Appliance Software Version 9.14.1.6\x00"
    buf[0x200 : 0x200 + len(banner)] = banner

    # Head conn_t at phys 0x1200 (VA 0x400200), next_va = 0x400200 (self-loop!)
    struct.pack_into("<I", buf, 0x1200, 0x434F4E4E)
    struct.pack_into("<I", buf, 0x1204, 777)
    struct.pack_into("<B", buf, 0x1208, 6)
    buf[0x1210:0x1214] = bytes([10, 0, 0, 1])
    struct.pack_into(">H", buf, 0x1214, 12345)
    buf[0x1216:0x121A] = bytes([10, 0, 0, 2])
    struct.pack_into(">H", buf, 0x121A, 443)
    struct.pack_into("<Q", buf, 0x1240, 0x400200)

    ext = ASAConnTableExtractor()
    res = ext.run(FlatImageBackend(), io.BytesIO(bytes(buf)), tmp_path)
    assert len(res["connections"]) == 1
    assert res["connections"][0]["conn_id"] == 777


def test_asa_struct_straddling_65536_boundary_and_partial(tmp_path: Path) -> None:
    """Verify ST-06 chunk-boundary struct straddling and Level 2 struct_partial."""
    buf = bytearray(70000)
    banner = b"Cisco Adaptive Security Appliance Software Version 9.14.1.6\x00"
    buf[0x100 : 0x100 + len(banner)] = banner

    # Place conn_t straddling byte 65536 (at 65536 - 16 = 65520) with bad ifc_in_ptr
    off = 65520
    struct.pack_into("<I", buf, off, 0x434F4E4E)
    struct.pack_into("<I", buf, off + 4, 888)
    struct.pack_into("<B", buf, off + 8, 6)
    buf[off + 0x10 : off + 0x14] = bytes([192, 168, 1, 10])
    struct.pack_into(">H", buf, off + 0x14, 5000)
    buf[off + 0x16 : off + 0x1A] = bytes([192, 168, 1, 20])
    struct.pack_into(">H", buf, off + 0x1A, 80)
    struct.pack_into("<Q", buf, off + 0x48, 0xDEADBEEF0000)  # unresolvable ifc_in_ptr

    res = ASAConnTableExtractor().run(FlatImageBackend(), io.BytesIO(bytes(buf)), tmp_path)
    assert len(res["connections"]) == 1
    assert res["connections"][0]["conn_id"] == 888
    assert res["connections"][0]["extraction_method"] == "struct_partial"
    assert res["connections"][0]["ingress_interface"] is None


def test_elf_va_mapper_bss_and_adversarial_phdr() -> None:
    """Verify ELFVAMapper .bss zero-fill, length cap, and OOB PHDR rejection."""
    buf = bytearray(16384)
    elf_header = (
        b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, 64, 0, 0, 64, 56, 2, 64, 0, 0)
    )
    buf[0:64] = elf_header
    # PHDR 0: Valid PT_LOAD with filesz=0x1000, memsz=0x2000 (.bss in [0x401000, 0x402000))
    buf[64:120] = struct.pack("<IIQQQQQQ", 1, 6, 0x1000, 0x400000, 0x400000, 0x1000, 0x2000, 0x1000)
    # PHDR 1: Adversarial OOB PT_LOAD (p_offset + p_filesz > file_size)
    buf[120:176] = struct.pack("<IIQQQQQQ", 1, 6, 0x2000, 0x800000, 0x800000, 0x100000, 0x100000, 0x1000)
    buf[0x1FF8:0x2000] = b"PRE_BSS!"

    mapper = ELFVAMapper(io.BytesIO(bytes(buf)), len(buf))
    assert mapper.is_elf is True
    assert len(mapper._segments) == 1
    assert mapper.read_va(0x800000, 8) is None
    assert mapper.read_va(0x400FF8, 16) == b"PRE_BSS!" + b"\x00" * 8
    assert mapper.read_va(0x400000, 65537) is None


def test_asa_version_layouts_917_8x_and_unknown(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify 9.17+, 8.x, and unknown ASA layout selection and struct parsing."""
    caplog.set_level(logging.WARNING)
    assert select_layout("8.4(2)").version == "8.x"
    assert select_layout("9.14.1.6").version == "9.12-9.16"
    assert select_layout("9.17.1").version == "9.17+"
    assert select_layout("unknown").version == "9.12-9.16"
    assert "defaulting to 9.12-9.16" in caplog.text

    # Test 9.17+ conn_t (104 B) parsing end-to-end
    buf = bytearray(8192)
    banner = b"Cisco Adaptive Security Appliance Software Version 9.17.1\x00"
    buf[0x100 : 0x100 + len(banner)] = banner
    layout = select_layout("9.17.1")
    off = 0x1000
    struct.pack_into("<I", buf, off, 0x434F4E4E)
    struct.pack_into("<I", buf, off + layout.conn_id_off, 917)
    struct.pack_into("<B", buf, off + layout.conn_proto_off, 6)
    buf[off + layout.conn_src_ip_off : off + layout.conn_src_ip_off + 4] = bytes([10, 1, 1, 1])
    struct.pack_into(">H", buf, off + layout.conn_src_port_off, 10001)
    buf[off + layout.conn_dst_ip_off : off + layout.conn_dst_ip_off + 4] = bytes([10, 2, 2, 2])
    struct.pack_into(">H", buf, off + layout.conn_dst_port_off, 443)
    struct.pack_into("<Q", buf, off + layout.conn_bytes_in_off, 99999)

    fh = io.BytesIO(bytes(buf))
    assert detect_asa_firmware_version(fh) == "9.17.1"
    res = ASAConnTableExtractor().run(FlatImageBackend(), fh, tmp_path)
    assert len(res["connections"]) == 1
    assert res["connections"][0]["struct_layout_version"] == "9.17+"
    assert res["connections"][0]["bytes_in"] == 99999


def test_asa_partial_and_text_fallbacks_for_acl_vpn_lina(tmp_path: Path) -> None:
    """Verify Level 2 struct_partial and Level 3 text fallbacks on ACL, VPN, and lina."""
    backend = FlatImageBackend()

    # 1. ace_t with unresolvable remark_ptr -> struct_partial
    acl_buf = bytearray(4096)
    struct.pack_into("<I", acl_buf, 0x100, 0x41434554)
    struct.pack_into("<B", acl_buf, 0x104, 1)  # permit
    struct.pack_into("<B", acl_buf, 0x105, 6)  # tcp
    acl_buf[0x108:0x110] = b"DMZ_ACL\x00"
    acl_buf[0x120:0x124] = bytes([10, 0, 0, 0])
    acl_buf[0x124:0x128] = bytes([255, 255, 255, 0])
    acl_buf[0x128:0x12C] = bytes([192, 168, 1, 1])
    acl_buf[0x12C:0x130] = bytes([255, 255, 255, 255])
    struct.pack_into("<Q", acl_buf, 0x138, 0xBEEF0000)  # unresolvable remark_ptr
    acl_res = ASAACLRulesExtractor().run(backend, io.BytesIO(bytes(acl_buf)), tmp_path)
    assert acl_res["acl_rules"][0]["extraction_method"] == "struct_partial"
    assert acl_res["acl_rules"][0]["remark"] is None

    # 2. vpn_session_t with unresolvable cert_dn_ptr -> struct_partial + text fallback
    vpn_buf = bytearray(4096)
    struct.pack_into("<I", vpn_buf, 0x100, 0x56504E53)
    struct.pack_into("<B", vpn_buf, 0x104, 1)  # IKEv1
    struct.pack_into("<B", vpn_buf, 0x105, 2)  # CERT
    struct.pack_into("<B", vpn_buf, 0x106, 2)
    struct.pack_into("<B", vpn_buf, 0x107, 2)
    vpn_buf[0x108:0x10C] = bytes([203, 0, 113, 10])
    vpn_buf[0x10C:0x110] = bytes([198, 51, 100, 10])
    struct.pack_into("<Q", vpn_buf, 0x120, 0xDEAD0000)  # unresolvable cert_dn_ptr
    vpn_res = ASAVPNSessionsExtractor().run(backend, io.BytesIO(bytes(vpn_buf)), tmp_path)
    assert vpn_res["vpn_sessions"][0]["extraction_method"] == "struct_partial"
    assert vpn_res["vpn_sessions"][0]["cert_dn"] is None

    vpn_text = b"IKEv2 peer address: 198.51.100.77\x00"
    vpn_txt_res = ASAVPNSessionsExtractor().run(backend, io.BytesIO(vpn_text), tmp_path)
    assert vpn_txt_res["vpn_sessions"][0]["extraction_method"] == "text_pattern"
    assert vpn_txt_res["vpn_sessions"][0]["peer_ip"] == "198.51.100.77"

    # 3. LinaProcessExtractor with raw bytes PT_NOTE fallback + text fallback
    from vantacore_engine.extractors.cisco.asa.lina_process import _parse_prpsinfo_note

    raw_desc = bytearray(136)
    struct.pack_into("<i", raw_desc, 24, 55)
    struct.pack_into("<i", raw_desc, 28, 1)
    raw_desc[40:45] = b"lina\x00"
    parsed_note = _parse_prpsinfo_note(bytes(raw_desc))
    assert parsed_note is not None and parsed_note["pid"] == 55
    assert _parse_prpsinfo_note(b"\x00" * 10) is None
    assert _parse_prpsinfo_note(12345) is None

    # 4. read_memory fallback to backend when ELFVAMapper returns None + 8.x layout
    from unittest.mock import MagicMock
    from vantacore_engine.extractors.cisco.asa.layouts import read_memory

    mock_backend = MagicMock()
    mock_backend.read_virtual.return_value = b"BACKEND!"
    empty_mapper = ELFVAMapper(io.BytesIO(b"\x00" * 64), 64)
    assert read_memory(empty_mapper, mock_backend, 0x1000, 8) == b"BACKEND!"

    # 5. ACL text fallback & ConnTable 8.x layout
    acl_text_res = ASAACLRulesExtractor().run(
        backend,
        io.BytesIO(b"access-list TEST_ACL permit tcp host 1.1.1.1 host 2.2.2.2\x00"),
        tmp_path,
    )
    assert acl_text_res["acl_rules"][0]["extraction_method"] == "text_pattern"

    buf_8x = bytearray(4096)
    banner_8x = b"Cisco Adaptive Security Appliance Software Version 8.4(2)\x00"
    buf_8x[0x100 : 0x100 + len(banner_8x)] = banner_8x
    struct.pack_into("<I", buf_8x, 0x800, 0x434F4E4E)
    struct.pack_into("<I", buf_8x, 0x804, 804)
    struct.pack_into("<B", buf_8x, 0x808, 6)
    buf_8x[0x810:0x814] = bytes([10, 0, 0, 1])
    struct.pack_into(">H", buf_8x, 0x814, 1024)
    buf_8x[0x816:0x81A] = bytes([10, 0, 0, 2])
    struct.pack_into(">H", buf_8x, 0x81A, 22)
    conn_8x = ASAConnTableExtractor().run(backend, io.BytesIO(bytes(buf_8x)), tmp_path)
    assert conn_8x["connections"][0]["struct_layout_version"] == "8.x"

    # 6. Chained 2-hop vpn_session_t via ELFVAMapper + PSK resolution
    vpn_chain = _make_elf64_with_pt_load(65536, 0x400000, 0x1000, 0x4000)
    vpn_chain[0x1100:0x110C] = b"ChainPSK99\x00\x00"
    struct.pack_into("<I", vpn_chain, 0x1200, 0x56504E53)
    struct.pack_into("<B", vpn_chain, 0x1204, 2)
    struct.pack_into("<B", vpn_chain, 0x1205, 1)
    vpn_chain[0x1208:0x120C] = bytes([203, 0, 113, 1])
    vpn_chain[0x120C:0x1210] = bytes([198, 51, 100, 1])
    struct.pack_into("<Q", vpn_chain, 0x1228, 0x401000)
    struct.pack_into("<I", vpn_chain, 0x2000, 0x56504E53)
    struct.pack_into("<B", vpn_chain, 0x2004, 3)
    struct.pack_into("<B", vpn_chain, 0x2005, 1)
    vpn_chain[0x2008:0x200C] = bytes([203, 0, 113, 2])
    vpn_chain[0x200C:0x2010] = bytes([198, 51, 100, 2])
    struct.pack_into("<Q", vpn_chain, 0x2018, 0x400100)
    vpn_chain_res = ASAVPNSessionsExtractor(include_secrets=True).run(
        backend, io.BytesIO(bytes(vpn_chain)), tmp_path
    )
    assert len(vpn_chain_res["vpn_sessions"]) == 2
    assert vpn_chain_res["vpn_psks"][0]["value"] == "ChainPSK99"
