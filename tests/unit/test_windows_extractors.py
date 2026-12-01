"""Unit tests for Windows extractors (process, vad, modules, network, registry) and adversarial traps."""

import io
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.core.backends.windows import WindowsTranslationBackend
from vantacore_engine.extractors.windows.layouts import (
    read_unicode_string,
    select_windows_layout,
)
from vantacore_engine.extractors.windows.modules import WindowsModulesExtractor
from vantacore_engine.extractors.windows.network import WindowsNetworkExtractor
from vantacore_engine.extractors.windows.process import WindowsProcessExtractor
from vantacore_engine.extractors.windows.registry import WindowsRegistryExtractor
from vantacore_engine.extractors.windows.vad import WindowsVADExtractor


def test_windows_layout_profiles_and_unicode_cap() -> None:
    """Verify version-tagged Windows layouts and 512-byte _UNICODE_STRING cap."""
    assert select_windows_layout(19045).version_tag == "Win10_1903_22H2"
    assert select_windows_layout(22621).version_tag == "Win11_22H2_24H2"
    assert select_windows_layout(17763).version_tag == "WinServer2019_2022"

    # Build a flat buffer with >512-byte _UNICODE_STRING length
    buf = bytearray(4096)
    long_str = ("A" * 400).encode("utf-16-le")  # 800 bytes
    buf[0x200 : 0x200 + len(long_str)] = long_str
    struct.pack_into("<HH", buf, 0x100, 800, 802)
    struct.pack_into("<Q", buf, 0x108, 0x1200)  # user VA >= 0x1000

    # Map VA 0x1100..0x1500 via simple wrapper
    class _DirectBackend(FlatImageBackend):
        def read_virtual(self, namespace_id: str, virtual_address: int, length: int) -> bytes:
            return super().read_virtual(namespace_id, virtual_address - 0x1000, length)

    b = _DirectBackend()
    b.initialize(io.BytesIO(bytes(buf)))
    decoded = read_unicode_string(b, "0x1000", 0x1100)
    assert decoded is not None
    assert len(decoded) == 256  # 512 bytes UTF-16LE = 256 chars


def test_windows_extractors_e2e_on_fixture(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify all 5 Windows extractors on mock_windows_x64.bin with zero secret leaks."""
    caplog.set_level(logging.DEBUG)
    win_path = dump_path("mock_windows_x64.bin")
    backend = WindowsTranslationBackend()

    with open(win_path, "rb") as fh:
        backend.initialize(fh)
        try:
            proc_res = WindowsProcessExtractor().run(backend, fh, tmp_path)
            pids = {p["pid"]: p for p in proc_res["windows_processes"]}
            assert 1024 in pids and pids[1024]["name"] == "notepad.exe"
            assert 2048 in pids and pids[2048]["name"] == "malware.exe"
            assert len(proc_res["dkom_anomalies"]) == 1
            assert proc_res["dkom_anomalies"][0]["technique"] == "eprocess_unlinking"
            assert proc_res["dkom_anomalies"][0]["pid"] == 2048

            vad_res = WindowsVADExtractor().run(backend, fh, tmp_path)
            assert len(vad_res["windows_vads"]) == 2
            assert len(vad_res["vad_anomalies"]) == 1
            assert vad_res["vad_anomalies"][0]["protection"] == "PAGE_EXECUTE_READWRITE"
            assert vad_res["vad_anomalies"][0]["severity"] == "HIGH"

            mod_res = WindowsModulesExtractor().run(backend, fh, tmp_path)
            assert len(mod_res["windows_modules"]) == 1
            assert mod_res["windows_modules"][0]["base_dll_name"] == "kernel32.dll"
            assert len(mod_res["module_anomalies"]) == 1
            assert mod_res["module_anomalies"][0]["technique"] == "peb_unlinking"
            assert mod_res["module_anomalies"][0]["dll_base"] == hex(0x110000)

            net_res = WindowsNetworkExtractor().run(backend, fh, tmp_path)
            assert len(net_res["windows_connections"]) == 3
            tags = {c["pool_tag"] for c in net_res["windows_connections"]}
            assert tags == {"TcpE", "TcpL", "UdpA"}

            reg_red = WindowsRegistryExtractor(include_secrets=False).run(backend, fh, tmp_path)
            assert len(reg_red["windows_registry_hives"]) == 1
            vk_red = [k for k in reg_red["windows_registry_keys"] if k["record_type"] == "vk"][0]
            assert vk_red["value_name"] == "DefaultPassword"
            assert vk_red["redacted"] is True
            assert vk_red["value"] is None
            assert "WinSecret!2026" not in caplog.text

            reg_vis = WindowsRegistryExtractor(include_secrets=True).run(backend, fh, tmp_path)
            vk_vis = [k for k in reg_vis["windows_registry_keys"] if k["record_type"] == "vk"][0]
            assert vk_vis["redacted"] is False
            assert vk_vis["value"] == "WinSecret!2026"
            assert "WinSecret!2026" not in caplog.text
        finally:
            backend.close()


def test_windows_adversarial_cyclic_traps_and_hbin_zero_int32_min(tmp_path: Path) -> None:
    """Verify instant termination on cyclic EPROCESS, cyclic _MMVAD, cyclic PEB, and hbin traps."""
    buf = bytearray(256 * 1024)
    # KDBG + System PML4 at 0x10000
    buf[0x1010:0x1014] = b"KDBG"
    struct.pack_into("<I", buf, 0x1014, 0x340)
    struct.pack_into("<Q", buf, 0x1018, 0xFFFFF80000000000)
    struct.pack_into("<Q", buf, 0x1050, 0xFFFFF80000005000)
    struct.pack_into("<Q", buf, 0x1058, 0x10000)

    struct.pack_into("<Q", buf, 0x10000 + 496 * 8, 0x11000 | 1)
    struct.pack_into("<Q", buf, 0x11000, 0x12000 | 1)
    struct.pack_into("<Q", buf, 0x12000, 0x13000 | 1)
    for pti in (5, 6, 9):
        struct.pack_into("<Q", buf, 0x13000 + pti * 8, (pti * 0x1000 + 0x10000) | 1)

    # Self-looping EPROCESS FLINK
    struct.pack_into("<Q", buf, 0x15000, 0xFFFFF80000006448)
    ep = 0x16000
    struct.pack_into("<Q", buf, ep + 0x28, 0x20000)
    struct.pack_into("<Q", buf, ep + 0x440, 400)
    struct.pack_into("<Q", buf, ep + 0x448, 0xFFFFF80000006448)  # self-loop!
    struct.pack_into("<Q", buf, ep + 0x550, 0x100000)
    buf[ep + 0x5A8 : ep + 0x5A8 + 8] = b"cyc.exe\x00"
    struct.pack_into("<Q", buf, ep + 0x7D8, 0xFFFFF80000009000)

    # Self-looping _MMVAD (LeftChild = root, RightChild = root)
    struct.pack_into("<QQ", buf, 0x19000, 0xFFFFF80000009000, 0xFFFFF80000009000)
    struct.pack_into("<II", buf, 0x19018, 0x10, 0x1F)
    struct.pack_into("<I", buf, 0x19030, (6 << 3) | (1 << 15))

    # User DTB at 0x20000 with cyclic PEB_LDR_DATA
    struct.pack_into("<Q", buf, 0x20000, 0x21000 | 1)
    struct.pack_into("<Q", buf, 0x21000, 0x22000 | 1)
    struct.pack_into("<Q", buf, 0x22000, 0x23000 | 1)
    for idx, phys in ((0x100, 0x24000), (0x101, 0x25000), (0x102, 0x26000)):
        struct.pack_into("<Q", buf, 0x23000 + idx * 8, phys | 1)
    struct.pack_into("<Q", buf, 0x24018, 0x101000)
    struct.pack_into("<Q", buf, 0x25010, 0x102000)
    struct.pack_into("<Q", buf, 0x25020, 0x102010)
    struct.pack_into("<Q", buf, 0x26000, 0x102000)  # self-loop!
    struct.pack_into("<Q", buf, 0x26010, 0x102010)  # self-loop!
    struct.pack_into("<Q", buf, 0x26030, 0x108000)

    # hbin traps: cell_size == 0 at 0x28020, and cell_size == -0x80000000 at 0x29020
    buf[0x28000:0x28004] = b"hbin"
    struct.pack_into("<II", buf, 0x28004, 0, 0x1000)
    struct.pack_into("<i", buf, 0x28020, 0)

    buf[0x29000:0x29004] = b"hbin"
    struct.pack_into("<II", buf, 0x29004, 0, 0x1000)
    struct.pack_into("<i", buf, 0x29020, -0x80000000)

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    backend.initialize(fh)
    try:
        p_res = WindowsProcessExtractor().run(backend, fh, tmp_path)
        assert len(p_res["windows_processes"]) == 1
        v_res = WindowsVADExtractor().run(backend, fh, tmp_path)
        assert len(v_res["windows_vads"]) == 1
        m_res = WindowsModulesExtractor().run(backend, fh, tmp_path)
        assert len(m_res["windows_modules"]) == 1
        r_res = WindowsRegistryExtractor().run(backend, fh, tmp_path)
        assert r_res["windows_registry_keys"] == []
    finally:
        backend.close()


@pytest.mark.parametrize(
    "af,lp,rp,lip,rip,tag,expected_count",
    [
        (2, 8080, 443, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), b"TcpE", 1),
        (23, 8443, 443, b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x01", b"\x20\x01\x0d\xb8" + b"\x00" * 11 + b"\x02", b"TcpE", 1),
        (99, 8080, 443, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), b"TcpE", 0),   # invalid af
        (2, 0, 443, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), b"TcpE", 0),      # port 0
        (2, 8080, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), b"TcpE", 0),     # remote port 0 on TcpE
        (2, 8080, 443, bytes([0, 0, 0, 0]), bytes([10, 0, 0, 2]), b"TcpE", 0),    # 0.0.0.0 local
        (2, 8080, 443, bytes([10, 0, 0, 1]), bytes([255, 255, 255, 255]), b"TcpE", 0),  # broadcast remote
    ],
)
def test_windows_network_validation_and_ipv6(
    tmp_path: Path,
    af: int,
    lp: int,
    rp: int,
    lip: bytes,
    rip: bytes,
    tag: bytes,
    expected_count: int,
) -> None:
    """Verify WindowsNetworkExtractor IPv6 parsing and invalid AF/port/IP filtering."""
    buf = bytearray(8192)
    buf[0x1002] = 0x06
    buf[0x1003] = 0x02
    buf[0x1004:0x1008] = tag
    pay = 0x1010
    struct.pack_into("<HB", buf, pay, af, 4)
    struct.pack_into(">HH", buf, pay + 4, lp, rp)
    struct.pack_into("<I", buf, pay + 8, 1200)
    buf[pay + 16 : pay + 16 + len(lip)] = lip
    buf[pay + 32 : pay + 32 + len(rip)] = rip

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    backend.initialize(fh)
    try:
        res = WindowsNetworkExtractor().run(backend, fh, tmp_path)
        assert len(res["windows_connections"]) == expected_count
    finally:
        backend.close()


def test_windows_vad_pool_fallback_and_standalone_and_modules_vad_crossref(
    tmp_path: Path,
) -> None:
    """Verify VadS pool-tag fallback, standalone VAD run, and VadImageMap-only PEB unlinking."""
    buf = bytearray(128 * 1024)
    # Proc with Object Header +0x30 offset inside pool block (vad_root_va == 0 -> triggers VadS fallback)
    buf[0x2002] = 0x90
    buf[0x2003] = 0x02
    buf[0x2004:0x2008] = b"Proc"
    ep = 0x2040  # payload 0x2010 + 0x30 Object Header
    struct.pack_into("<Q", buf, ep + 0x28, 0x10000)
    struct.pack_into("<Q", buf, ep + 0x440, 888)
    buf[ep + 0x5A8 : ep + 0x5A8 + 10] = b"agent.exe\x00"

    # VadS pool block with private PAGE_EXECUTE_READ (prot=2, private=1)
    buf[0x4002] = 0x06
    buf[0x4003] = 0x02
    buf[0x4004:0x4008] = b"VadS"
    struct.pack_into("<II", buf, 0x4010 + 0x18, 0x200, 0x20F)
    struct.pack_into("<I", buf, 0x4010 + 0x30, (2 << 3) | (1 << 15))

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    backend.initialize(fh)
    try:
        # Standalone VAD run (no cached processes yet -> falls back to Proc + VadS pool scan)
        vad_res = WindowsVADExtractor().run(backend, fh, tmp_path)
        assert len(vad_res["windows_vads"]) == 1
        assert vad_res["windows_vads"][0]["source"] == "pool_carve"
        assert len(vad_res["vad_anomalies"]) == 1

        # Modules cross-ref: VadImageMap absent from InLoadOrderModuleList
        backend.cache_processes(
            [{"pid": 888, "name": "agent.exe", "dtb": "0x10000", "peb_va": 0x100000}]
        )
        backend.cache_vads(
            [{"pid": 888, "vad_type": 2, "start_va": hex(0x7FF90000), "backing_file": "ghost.dll"}]
        )
        # Empty PEB/LDR at 0x100000 -> 0x101000 mapped in 0x10000
        struct.pack_into("<Q", buf, 0x10000, 0x11000 | 1)
        struct.pack_into("<Q", buf, 0x11000, 0x12000 | 1)
        struct.pack_into("<Q", buf, 0x12000, 0x13000 | 1)
        struct.pack_into("<Q", buf, 0x13000 + 0x100 * 8, 0x14000 | 1)
        struct.pack_into("<Q", buf, 0x13000 + 0x101 * 8, 0x15000 | 1)
        struct.pack_into("<Q", buf, 0x14018, 0x101000)
        b2 = WindowsTranslationBackend()
        b2.initialize(io.BytesIO(bytes(buf)))
        b2.cache_processes(backend.get_cached_processes())
        b2.cache_vads(backend.get_cached_vads())
        mod_res = WindowsModulesExtractor().run(b2, fh, tmp_path)
        assert len(mod_res["module_anomalies"]) == 1
        assert mod_res["module_anomalies"][0]["dll_name"] == "ghost.dll"
        b2.close()
    finally:
        backend.close()


def test_windows_registry_inline_vk_and_layouts_edge_cases(tmp_path: Path) -> None:
    """Verify inline vk data_len, unallocated cell skip, and layouts edge cases."""
    from vantacore_engine.extractors.windows.layouts import clean_ascii_name

    assert clean_ascii_name(b"\x00\x00") is None
    assert clean_ascii_name(b"\xff\xfe") is None
    assert clean_ascii_name(b"\x01\x02") is None

    buf = bytearray(16384)
    buf[0x1000:0x1004] = b"hbin"
    struct.pack_into("<II", buf, 0x1004, 0, 0x1000)
    # Cell 1: unallocated positive cell size +0x20
    struct.pack_into("<i", buf, 0x1020, 0x20)
    # Cell 2: inline vk (data_len = 0x80000004, data_off = 0x41424344 -> "DCBA")
    struct.pack_into("<i", buf, 0x1040, -0x30)
    buf[0x1044:0x1046] = b"vk"
    struct.pack_into("<HIII", buf, 0x1044 + 0x02, 4, 0x80000004, 0x44434241, 1)
    buf[0x1044 + 0x14 : 0x1044 + 0x18] = b"Test"

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    backend.initialize(fh)
    try:
        res = WindowsRegistryExtractor().run(backend, fh, tmp_path)
        assert len(res["windows_registry_keys"]) == 1
        assert res["windows_registry_keys"][0]["value"] == "ABCD"
    finally:
        backend.close()


@pytest.mark.parametrize(
    "prot_code,private_bit,expected_prot,expected_inj",
    [
        (1, 0, "PAGE_READONLY", False),
        (2, 1, "PAGE_EXECUTE", True),
        (3, 0, "PAGE_EXECUTE_READ", False),
        (4, 1, "PAGE_READWRITE", False),
        (6, 0, "PAGE_EXECUTE_READWRITE", True),
        (7, 1, "PAGE_EXECUTE_WRITECOPY", True),
        (0, 0, "PAGE_NOACCESS", False),
    ],
)
def test_windows_vad_protection_decoding_and_injection_flag(
    prot_code: int, private_bit: int, expected_prot: str, expected_inj: bool
) -> None:
    """Verify _MMVAD_SHORT protection decoding and RWX/unbacked execution anomaly rules."""
    from vantacore_engine.extractors.windows.vad import _decode_vad_entry

    vad_buf = bytearray(0x40)
    struct.pack_into("<II", vad_buf, 0x18, 0x100, 0x10F)
    struct.pack_into("<I", vad_buf, 0x30, (prot_code << 3) | (private_bit << 15))
    decoded = _decode_vad_entry(bytes(vad_buf), 100, "test.exe", None, "vad_tree")
    assert decoded is not None
    rec, _l, _r = decoded
    assert rec["protection"] == expected_prot
    assert rec["suspicious_injection"] is expected_inj


@pytest.mark.parametrize("bad_va", [0, 0x100, 0x0000800000000000])
def test_windows_read_unicode_string_rejects_invalid_vas(bad_va: int) -> None:
    """Verify read_unicode_string safely returns None on out-of-range VAs."""
    b = FlatImageBackend()
    b.initialize(io.BytesIO(b"\x00" * 4096))
    assert read_unicode_string(b, "0x1000", bad_va) is None


def test_windows_process_modules_registry_edge_branches(tmp_path: Path) -> None:
    """Cover invalid EPROCESS fields, bad PEB/LDR pointers, and hbin/regf fallback branches."""
    from vantacore_engine.extractors.windows.layouts import select_windows_layout
    from vantacore_engine.extractors.windows.process import _parse_eprocess_buf
    from vantacore_engine.extractors.windows.registry import _decode_vk_data

    layout = select_windows_layout(19045)
    assert _parse_eprocess_buf(b"\x00" * 16, layout, 0, "carve") is None

    bad_pid = bytearray(0x800)
    struct.pack_into("<Q", bad_pid, layout.eprocess_pid, 0xFFFFFFFF)
    assert _parse_eprocess_buf(bytes(bad_pid), layout, 0, "carve") is None

    no_dtb = bytearray(0x800)
    struct.pack_into("<Q", no_dtb, layout.eprocess_pid, 400)
    no_dtb[layout.eprocess_name : layout.eprocess_name + 5] = b"test\x00"
    assert _parse_eprocess_buf(bytes(no_dtb), layout, 0, "carve") is None

    bad_ppid = bytearray(no_dtb)
    struct.pack_into("<Q", bad_ppid, layout.kprocess_dtb, 0x10000)
    struct.pack_into("<Q", bad_ppid, layout.eprocess_ppid, 0xFFFFFFFF)
    parsed = _parse_eprocess_buf(bytes(bad_ppid), layout, 0x1000, "carve")
    assert parsed is not None and parsed["ppid"] == 0

    assert _decode_vk_data(b"", 1) == ""

    # Registry: non-aligned regf, bad hbin_size, and regf-relative vk payload lookup
    reg_buf = bytearray(32768)
    reg_buf[0x0100:0x0104] = b"regf"          # non-4KB aligned -> skipped
    reg_buf[0x1000:0x1004] = b"regf"          # valid hive base at 0x1000
    struct.pack_into("<I", reg_buf, 0x1024, 0x20)
    reg_buf[0x2000:0x2004] = b"hbin"          # invalid hbin_size=0x100 -> skipped
    struct.pack_into("<II", reg_buf, 0x2004, 0, 0x100)
    reg_buf[0x3000:0x3004] = b"hbin"          # valid hbin at 0x3000 (relative to hive 0x1000 -> hbin_offset=0x1000)
    struct.pack_into("<II", reg_buf, 0x3004, 0x1000, 0x1000)
    struct.pack_into("<i", reg_buf, 0x3020, -0x30)
    reg_buf[0x3024:0x3026] = b"vk"
    # data_off = 0x2800 (outside hbin_buf, resolved via last_hive_base + 0x1000 + 0x2800 + 4 = 0x4804)
    struct.pack_into("<HIII", reg_buf, 0x3024 + 0x02, 7, 10, 0x2800, 1)
    reg_buf[0x3024 + 0x14 : 0x3024 + 0x1B] = b"HiveVal"
    reg_buf[0x4804 : 0x4804 + 10] = b"HIVE_DATA!"

    win_b = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(reg_buf))
    win_b.initialize(fh)
    try:
        reg_res = WindowsRegistryExtractor().run(win_b, fh, tmp_path)
        assert len(reg_res["windows_registry_hives"]) == 1
        assert reg_res["windows_registry_keys"][0]["value"] == "HIVE_DATA!"

        # Modules error branches: invalid peb_va, unmapped peb_va, unmapped ldr_va, bad vad start_va
        win_b.cache_processes([
            {"pid": 1, "name": "skip", "dtb": "0x0", "peb_va": 0x100000},
            {"pid": 2, "name": "fault_peb", "dtb": "0x1000", "peb_va": 0x100000},
        ])
        win_b.cache_vads([{"pid": 2, "vad_type": 2, "start_va": "not_hex"}])
        mod_res = WindowsModulesExtractor().run(win_b, fh, tmp_path)
        assert mod_res["windows_modules"] == []

        # Modules: ldr_va=0 (L78), unmapped InLoad/InMemory entries, and entry_va < 0x1000
        mod_buf = bytearray(128 * 1024)
        struct.pack_into("<Q", mod_buf, 0x10000, 0x11000 | 1)
        struct.pack_into("<Q", mod_buf, 0x11000, 0x12000 | 1)
        struct.pack_into("<Q", mod_buf, 0x12000, 0x13000 | 1)
        for pti, phys in ((0x100, 0x14000), (0x101, 0x15000), (0x102, 0x16000), (0x103, 0x17000)):
            struct.pack_into("<Q", mod_buf, 0x13000 + pti * 8, phys | 1)
        # PEB2 at 0x17000 has ldr_va = 0
        struct.pack_into("<Q", mod_buf, 0x14018, 0x101000)
        struct.pack_into("<Q", mod_buf, 0x15010, 0x102000)
        struct.pack_into("<Q", mod_buf, 0x15020, 0x1008)  # entry_va = 0xFF8 < 0x1000
        struct.pack_into("<Q", mod_buf, 0x16000, 0x109000)  # unmapped next_flink
        struct.pack_into("<Q", mod_buf, 0x16030, 0x7FF00000)
        mb = WindowsTranslationBackend()
        mfh = io.BytesIO(bytes(mod_buf))
        mb.initialize(mfh)
        mb.cache_processes([
            {"pid": 10, "name": "zero_ldr", "dtb": "0x10000", "peb_va": 0x103000},
            {"pid": 11, "name": "chain_fault", "dtb": "0x10000", "peb_va": 0x100000},
        ])
        m_res = WindowsModulesExtractor().run(mb, mfh, tmp_path)
        assert len(m_res["windows_modules"]) == 1
        mb.close()
    finally:
        win_b.close()
