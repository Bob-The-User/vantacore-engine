"""Unit tests for Phase 4A engine carryovers (P3C-01 through P3C-07)."""

import argparse
import io
import json
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

import vantacore_engine.cli as cli
from vantacore_engine.core.backends.appliances.linux_os import LinuxOSDetector
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.appliances.sonicwall_sma import SonicWallSMADetector
from vantacore_engine.core.backends.arm64 import ARM64TranslationBackend
from vantacore_engine.core.backends.windows import WindowsTranslationBackend
from vantacore_engine.core.swap import LinuxSwapReader
from vantacore_engine.core.translation_base import PageFaultError
from vantacore_engine.core.yara_scanner import (
    SafeYaraScanner,
    YaraLimitError,
    YaraResourceLimits,
)
from vantacore_engine.extractors.windows.layouts import select_windows_layout
from vantacore_engine.extractors.windows.process import WindowsProcessExtractor


def test_p3c01_discover_extractors_yara_opt_in_and_detect_metadata(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Trap 1 (P3C-01): _discover_extractors includes generic/yara only when yara_rules is set, and detect emits platform_metadata."""
    base_extractors = cli._discover_extractors(yara_rules=None)
    base_names = [ext.name for ext in base_extractors]
    assert len(base_names) == len(set(base_names))
    assert "generic/yara" not in base_names

    yar_file = tmp_path / "sample.yar"
    yar_file.write_text('rule Dummy { strings: $a = "hello" condition: $a }', encoding="utf-8")
    with_yara = cli._discover_extractors(yara_rules=str(yar_file))
    with_yara_names = [ext.name for ext in with_yara]
    assert len(with_yara_names) == len(set(with_yara_names))
    assert "generic/yara" in with_yara_names
    assert len(with_yara) - len(base_extractors) == 1

    # Verify platform_metadata in _cmd_detect JSON output
    for fname, expected_meta in (
        ("mock_cisco_asa_lina.bin", {"dump_type": "lina_elf64_coredump"}),
        ("mock_sonicwall_sma.bin", {"series": "sma100"}),
    ):
        args = argparse.Namespace(dump=str(dump_path(fname)), json_output=True)
        with pytest.raises(SystemExit) as exc:
            cli._cmd_detect(args)
        assert exc.value.code == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["platform_metadata"] == expected_meta


def test_p3c02_windows_server_2019_kva_shadow_detection() -> None:
    """Trap 2 (P3C-02): WindowsTranslationBackend._detect_kva_shadow resolves Server 2019 build 17763 offsets."""
    buf = bytearray(128 * 1024)
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, 17763)
    struct.pack_into("<Q", buf, 0x10, 0)  # Deliberately 0 so _detect_kva_shadow discovers System DTB
    struct.pack_into("<IIQ", buf, 0x88, 1, 0, 20)
    struct.pack_into("<QQ", buf, 0x98, 0x0, 20)

    # Place Proc pool block at GPA 0x4000 (file 0x4000 since base_page=0 at file 0x2000 -> GPA 0x2000 = file 0x4000)
    # Wait: run 0 maps GPA 0x0..0x14000 to file 0x2000..0x16000
    proc_file_off = 0x2000 + 0x4000
    buf[proc_file_off + 2] = 0x70  # block_size = 0x700
    buf[proc_file_off + 3] = 0x02
    buf[proc_file_off + 4 : proc_file_off + 8] = b"Proc"
    ep = proc_file_off + 0x10
    struct.pack_into("<Q", buf, ep + 0x28, 0x8000)   # DirectoryTableBase
    struct.pack_into("<Q", buf, ep + 0x280, 0x9000)  # UserDirectoryTableBase
    struct.pack_into("<Q", buf, ep + 0x2E0, 4)       # Server 2019 System PID=4 at 0x2E0

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    try:
        backend.initialize(fh)
        assert backend._os_build == 17763
        assert backend._system_dtb == 0x8000
        assert backend._kva_shadow_enabled is True
    finally:
        backend.close()


def test_p3c05_windows_truncated_pagedu64_clamps_warns_and_breaks(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Trap 3 (P3C-05): Truncated PAGEDU64 clamps run 0 to available pages, logs WARNING, and breaks without mapping run 1."""
    caplog.set_level(logging.WARNING)
    buf = bytearray(0x2000 + 4 * 4096)  # header + exactly 4 pages
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, 19045)
    struct.pack_into("<Q", buf, 0x10, 0x10000)
    struct.pack_into("<IIQ", buf, 0x88, 2, 0, 101)
    struct.pack_into("<QQ", buf, 0x98, 0x10, 100)  # Run 0 requests 100 pages (only 4 available)
    struct.pack_into("<QQ", buf, 0xA8, 0x80, 1)    # Run 1 requests 1 page at GPA 0x80000
    buf[0x2000 : 0x2000 + 4] = b"OK4P"

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    try:
        backend.initialize(fh)
        assert len(backend._runs) == 1
        assert backend._runs[0] == (0x10000, 0x14000, 0x2000)
        assert backend.read_phys(0x10000, 4) == b"OK4P"
        assert backend.read_phys(0x80000, 4) is None
        assert "Truncated PAGEDU64 dump" in caplog.text
    finally:
        backend.close()


def test_p3c03_arm64_swap_pte_candidates_and_resolution(
    dump_path: Callable[[str], Path],
) -> None:
    """Trap 4 (P3C-03): decode_arm64_swap_pte_candidates decodes Linux 5.x/6.x and 4.x swap PTEs and resolves page 3."""
    assert LinuxSwapReader.decode_arm64_swap_pte_candidates(0) == []
    assert LinuxSwapReader.decode_arm64_swap_pte_candidates(1) == []

    # Linux 5.x/6.x AArch64 swap PTE for swp_type=0, swp_offset=3: (3 << 8) | (0 << 3)
    pte_5x = (3 << 8) | (0 << 3)
    cands_5x = LinuxSwapReader.decode_arm64_swap_pte_candidates(pte_5x)
    assert cands_5x[0] == (0, 3)

    # Linux 4.x legacy AArch64 swap PTE with odd type setting bit 1? Wait: type=1 -> (1 << 2) | (3 << 12)
    pte_4x = (3 << 12) | (0 << 2)
    cands_4x = LinuxSwapReader.decode_arm64_swap_pte_candidates(pte_4x)
    assert (0, 3) in cands_4x

    # Compat layout with odd swp_type=1 setting bit 1: (3 << 6) | (1 << 1)
    pte_compat_odd = (3 << 6) | (1 << 1)
    cands_odd = LinuxSwapReader.decode_arm64_swap_pte_candidates(pte_compat_odd)
    assert (1, 3) in cands_odd

    swap_path = str(dump_path("mock_linux_swap.bin"))
    for pte_val in (pte_5x, pte_4x):
        buf = bytearray(64 * 1024)
        tcr_el1 = (0b10 << 30) | (16 << 16)  # 4KB, VA_BITS=48
        buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
        struct.pack_into("<QQQ", buf, 0x214, tcr_el1, 0x1000, 0x2000)
        struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x3)
        struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x3)
        struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x3)
        struct.pack_into("<Q", buf, 0x5000 + 1 * 8, pte_val)

        backend = ARM64TranslationBackend()
        fh = io.BytesIO(bytes(buf))
        try:
            backend.initialize(fh, swap_path=swap_path)
            data = backend.read_virtual("GLOBAL_KERNEL", 0xFFFF000000001000, 20)
            assert data == b"SWAP_DISK_PAGE_3_OK!"
        finally:
            backend.close()


def test_p3c04_arm64_4kb_52bit_non_lpa2_warns_without_mutating_va_bits(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Trap 5 (P3C-04): ARM64 4KB granule + T1SZ=12 (va_bits=52) preserves config and warns cleanly."""
    caplog.set_level(logging.WARNING)
    buf = bytearray(64 * 1024)
    tcr_el1 = (0b10 << 30) | (12 << 16)  # TG1=4KB, T1SZ=12 => va_bits=52
    buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", buf, 0x214, tcr_el1, 0x1000, 0x2000)
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x3)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x3)
    struct.pack_into("<Q", buf, 0x5000, 0x6000 | 0x3)

    backend = ARM64TranslationBackend()
    fh = io.BytesIO(bytes(buf))
    try:
        backend.initialize(fh)
        cfg = backend.get_translation_config()
        assert cfg["va_bits"] == 52
        assert cfg["granule_size"] == 4096
        assert backend.get_kernel_base() == 0xFFF0000000000000
        with pytest.raises(PageFaultError):
            backend.read_virtual("GLOBAL_KERNEL", 0xFFF0000000001000, 16)
        assert cfg == backend.get_translation_config()
        warnings = [r for r in caplog.records if "5-level paging" in r.message]
        assert len(warnings) == 1
        # Calling again should not spam duplicate warnings
        with pytest.raises(PageFaultError):
            backend.read_virtual("GLOBAL_KERNEL", 0xFFF0000000001000, 16)
        warnings_after = [r for r in caplog.records if "5-level paging" in r.message]
        assert len(warnings_after) == 1
    finally:
        backend.close()


def test_p3c06_windows_exited_handle_retained_vs_dkom_unlinked(tmp_path: Path) -> None:
    """Trap 6 (P3C-06): Exited pool-carved _EPROCESS (ExitTime != 0) is not flagged as HIGH DKOM anomaly."""
    assert select_windows_layout(17763).eprocess_exit_time == 0x600
    assert select_windows_layout(19045).eprocess_exit_time == 0x780
    assert select_windows_layout(22621).eprocess_exit_time == 0x780

    buf = bytearray(128 * 1024)
    buf[0x1010:0x1014] = b"KDBG"
    struct.pack_into("<I", buf, 0x1014, 0x340)
    struct.pack_into("<Q", buf, 0x1018, 0xFFFFF80000000000)
    struct.pack_into("<Q", buf, 0x1058, 0x10000)

    # Exited unlinked process at 0x12000 (PID 3000, ExitTime != 0)
    buf[0x12002] = 0x80
    buf[0x12003] = 0x02
    buf[0x12004:0x12008] = b"Proc"
    ep_exit = 0x12010
    struct.pack_into("<Q", buf, ep_exit + 0x28, 0x10000)
    struct.pack_into("<Q", buf, ep_exit + 0x440, 3000)
    struct.pack_into("<Q", buf, ep_exit + 0x540, 4)
    buf[ep_exit + 0x5A8 : ep_exit + 0x5A8 + 11] = b"exited.exe\x00"
    struct.pack_into("<Q", buf, ep_exit + 0x780, 0x01DB123456789ABC)

    # Active unlinked malware.exe at 0x13000 (PID 4000, ExitTime == 0)
    buf[0x13002] = 0x80
    buf[0x13003] = 0x02
    buf[0x13004:0x13008] = b"Proc"
    ep_mal = 0x13010
    struct.pack_into("<Q", buf, ep_mal + 0x28, 0x10000)
    struct.pack_into("<Q", buf, ep_mal + 0x440, 4000)
    struct.pack_into("<Q", buf, ep_mal + 0x540, 4)
    buf[ep_mal + 0x5A8 : ep_mal + 0x5A8 + 12] = b"malware.exe\x00"
    struct.pack_into("<Q", buf, ep_mal + 0x780, 0)

    backend = WindowsTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    try:
        backend.initialize(fh)
        res = WindowsProcessExtractor().run(backend, fh, tmp_path)
    finally:
        backend.close()

    by_name = {p["name"]: p for p in res["windows_processes"]}
    assert by_name["exited.exe"]["exited"] is True
    assert by_name["exited.exe"]["exit_time"] == 0x01DB123456789ABC
    assert by_name["exited.exe"]["status"] == "exited_handle_retained"

    assert by_name["malware.exe"]["exited"] is False
    assert by_name["malware.exe"]["status"] == "dkom_unlinked"
    assert len(res["dkom_anomalies"]) == 1
    assert res["dkom_anomalies"][0]["name"] == "malware.exe"
    assert res["dkom_anomalies"][0]["severity"] == "HIGH"


def test_p3c07a_yara_scanner_pre_read_file_and_total_byte_caps(tmp_path: Path) -> None:
    """Trap 7 (P3C-07a): SafeYaraScanner rejects > max_rule_files and > max_total_source_bytes before reading."""
    dir_count = tmp_path / "many_rules"
    dir_count.mkdir()
    for i in range(4):
        (dir_count / f"r_{i}.yar").write_text("", encoding="utf-8")
    with pytest.raises(YaraLimitError, match="max_rule_files"):
        SafeYaraScanner(dir_count, YaraResourceLimits(max_rule_files=3))

    dir_bytes = tmp_path / "big_rules"
    dir_bytes.mkdir()
    for i in range(3):
        (dir_bytes / f"b_{i}.yar").write_text("x" * 400, encoding="utf-8")
    with pytest.raises(YaraLimitError, match="max_total_source_bytes"):
        SafeYaraScanner(dir_bytes, YaraResourceLimits(max_total_source_bytes=1024))


def test_p3c07b_linux_os_detector_bounds_and_priority(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify LinuxOSDetector scores 0.62 on Linux, 0.0 on raw DRAM / Windows, and yields to Linux appliances."""
    det = LinuxOSDetector()
    assert det.platform_name() == "linux"
    assert det.get_compatible_extractor_paths() == ["generic", "linux"]

    for non_linux in ("mock_raw_dram.bin", "mock_windows_x64.bin", "mock_windows_crashdump.bin"):
        p = dump_path(non_linux)
        with open(p, "rb") as fh:
            assert det.detect(fh, p.stat().st_size) == 0.0

    linux_p = dump_path("mock_generic_linux.bin")
    with open(linux_p, "rb") as fh:
        assert det.detect(fh, linux_p.stat().st_size) == 0.62

    # Collision check: Linux banner + SonicWall SMA -> SonicWallSMADetector wins
    combined = b"Linux version 6.6.0\x00SonicWall SMA 100\x00" + b"\x00" * 4096
    fh = io.BytesIO(combined)
    assert det.detect(fh, len(combined)) == 0.62
    assert SonicWallSMADetector().detect(fh, len(combined)) >= 0.70
    winner = PlatformDetectorRegistry().detect(fh, len(combined))
    assert winner is not None
    assert winner.platform_name() == "sonicwall_sma"
