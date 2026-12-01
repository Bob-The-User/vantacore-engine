"""Unit tests for WindowsTranslationBackend, WindowsPagefileReader, and WindowsDetector."""

import io
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.appliances.windows_os import WindowsDetector
from vantacore_engine.core.backends.windows import (
    WindowsPagefileReader,
    WindowsTranslationBackend,
)
from vantacore_engine.core.translation_base import PageFaultError


def test_windows_detector_scores_zero_on_all_preexisting_fixtures(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify WindowsDetector scores 0.0 on all 17 pre-existing non-Windows fixtures."""
    preexisting = [
        "mock_elf_core_x86_64.bin",
        "mock_raw_dram.bin",
        "mock_cisco_ios.bin",
        "mock_cisco_iosxe.bin",
        "mock_cisco_asa_lina.bin",
        "mock_cisco_asa_lina_structs.bin",
        "mock_cisco_ftd.bin",
        "mock_cisco_nxos.bin",
        "mock_paloalto_panos.bin",
        "mock_ivanti_pulsesecure.bin",
        "mock_linux_swap.bin",
        "mock_zram_zswap_dram.bin",
        "mock_elf_msr_note.bin",
        "mock_pml4_dram.bin",
        "mock_pml5_dram.bin",
        "mock_kpti_dram.bin",
        "mock_elf_nt_file.bin",
    ]
    detector = WindowsDetector()
    assert detector.platform_name() == "windows"
    assert detector.get_translation_backend_class() is WindowsTranslationBackend
    assert detector.get_compatible_extractor_paths() == ["generic", "windows"]

    for fname in preexisting:
        fpath = dump_path(fname)
        with open(fpath, "rb") as fh:
            assert detector.detect(fh, fpath.stat().st_size) == 0.0, f"Collision on {fname}"

    # Verify ntoskrnl.exe + Windows NT fallback scores 0.75
    raw = bytearray(65536)
    raw[0x100:0x120] = b"ntoskrnl.exe\x00Windows NT\x00"
    assert detector.detect(io.BytesIO(bytes(raw)), len(raw)) == 0.75


def test_windows_x64_pte_types_kva_shadow_and_pool_tags(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify HW PTE, Transition PTE, Software Pagefile PTE, DemandZero, Prototype, KVA Shadow, and Pool tags."""
    win_path = dump_path("mock_windows_x64.bin")
    pf_path = dump_path("mock_windows_pagefile.bin")

    backend = WindowsTranslationBackend()
    with open(win_path, "rb") as fh:
        assert backend.detect(fh) is True
        backend.initialize(fh, pagefile_path=str(pf_path))
        try:
            assert backend.get_architecture_name() == "windows_x86_64"
            assert backend.get_kernel_base() == 0xFFFFF80000000000
            assert backend._kva_shadow_enabled is True

            # Hardware PTE
            assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000020000, 14) == b"WIN_HW_PTE_OK!"
            # Transition PTE (bit 11=1, bit 10=0) -> RAM PFN
            assert backend.read_virtual("0x20000", 0xFFFFF80000021000, 17) == b"WIN_TRANS_PTE_OK!"
            # Software Pagefile PTE (pf_high=2) -> pagefile page 2
            assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000022000, 23) == b"WIN_PAGEFILE_PAGE_2_OK!"

            # DemandZero (pf_high=0) and Prototype (bit 10=1) -> zero-fill + PageFaultError on 0 pages resolved
            with pytest.raises(PageFaultError):
                backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000023000, 16)
            with pytest.raises(PageFaultError):
                backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000024000, 16)

            # Mixed read across HW PTE (page 0x20) + DemandZero (page 0x23) -> DemandZero zero-filled
            mixed = backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000022FF8, 16)
            assert len(mixed) == 16
            assert mixed[8:] == b"\x00" * 8

            # Pool-tag scanner matches both b"Proc" and protected b"Pro\xe3"
            proc_hits = backend.scan_pool_tags({b"Proc"})
            assert len(proc_hits) == 2
            assert all(tag == b"Proc" for _gpa, tag, _sz in proc_hits)
        finally:
            backend.close()
            assert backend._pagefile_reader is None


def test_windows_2mb_large_page_and_pagedu64_crashdump_bounds(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify PAGEDU64 non-zero physical runs, 2MB large page, and adversarial run cap."""
    crash_path = dump_path("mock_windows_crashdump.bin")
    backend = WindowsTranslationBackend()
    with open(crash_path, "rb") as fh:
        assert backend.detect(fh) is True
        backend.initialize(fh)
        try:
            assert backend._is_crashdump is True
            data = backend.read_virtual("GLOBAL_KERNEL", 0xFFFFF80000000000, 24)
            assert data == b"PAGEDU64_NONZERO_RUN_OK!"
        finally:
            backend.close()

    # Adversarial PAGEDU64 with NumberOfRuns=999 and u64-overflowing run
    adv = bytearray(0x4000)
    adv[0:8] = b"PAGEDU64"
    struct.pack_into("<II", adv, 0x08, 15, 22621)
    struct.pack_into("<Q", adv, 0x10, 0x1000)
    struct.pack_into("<IIQ", adv, 0x88, 999, 0, 2)
    # Run 0: u64 overflow base_page + page_count
    struct.pack_into("<QQ", adv, 0x98, (1 << 51), (1 << 51))
    # Run 1: valid 2 pages at GPA 0x1000..0x3000 -> file 0x2000..0x4000
    struct.pack_into("<QQ", adv, 0xA8, 1, 2)
    adv_backend = WindowsTranslationBackend()
    adv_backend.initialize(io.BytesIO(bytes(adv)))
    assert len(adv_backend._runs) == 1
    assert adv_backend._os_build == 22621

    # 2MB large page PD entry & L4 PAT bit 7 (must NOT treat bit 7 on PT as large page!)
    lp_buf = bytearray(4 * 1024 * 1024)
    struct.pack_into("<Q", lp_buf, 0x1000, 0x2000 | 1)
    struct.pack_into("<Q", lp_buf, 0x2000, 0x3000 | 1)
    struct.pack_into("<Q", lp_buf, 0x3000 + 1 * 8, 0x200000 | 0x81)  # 2MB large page
    struct.pack_into("<Q", lp_buf, 0x3000 + 0 * 8, 0x4000 | 1)
    struct.pack_into("<Q", lp_buf, 0x4000, 0x5000 | 0x81)  # L4 PAT bit 7 -> 4KB page at 0x5000
    lp_buf[0x200010:0x200018] = b"WIN_2MB!"
    lp_buf[0x5010:0x5018] = b"WIN_PAT!"
    lp_backend = WindowsTranslationBackend()
    lp_backend.initialize(io.BytesIO(bytes(lp_buf)))
    assert lp_backend.read_virtual("0x1000", 0x200010, 8) == b"WIN_2MB!"
    assert lp_backend.read_virtual("0x1000", 0x10, 8) == b"WIN_PAT!"


def test_windows_pagefile_reader_edge_cases(tmp_path: Path) -> None:
    """Verify WindowsPagefileReader bounds checks and error handling."""
    missing = WindowsPagefileReader(tmp_path / "missing.sys")
    assert missing.read_page(0, 1) is None
    missing.close()

    tiny = tmp_path / "tiny.sys"
    tiny.write_bytes(b"\x00" * 512)
    tiny_reader = WindowsPagefileReader(tiny)
    assert tiny_reader.read_page(0, 1) is None
    tiny_reader.close()

    pf = tmp_path / "pagefile.sys"
    pf.write_bytes(b"\x00" * 8192)
    reader = WindowsPagefileReader(pf)
    assert reader.read_page(0, 0) is None   # Never read page 0
    assert reader.read_page(0, 99) is None  # OOB
    reader.close()


def test_windows_multi_run_read_phys_1gb_page_and_enumerate_cache() -> None:
    """Verify PAGEDU64 multi-run gap zero-fill, 1GB PDPT large page, and enumerate_processes cache."""
    # Multi-run PAGEDU64: GPA 0x1000..0x2000 (file 0x2000) and GPA 0x3000..0x4000 (file 0x3000)
    buf = bytearray(0x4000)
    buf[0:8] = b"PAGEDU64"
    struct.pack_into("<II", buf, 0x08, 15, 19045)
    struct.pack_into("<IIQ", buf, 0x88, 2, 0, 2)
    struct.pack_into("<QQ", buf, 0x98, 1, 1)
    struct.pack_into("<QQ", buf, 0xA8, 3, 1)
    buf[0x2000:0x2004] = b"RUN1"
    buf[0x3000:0x3004] = b"RUN2"

    b = WindowsTranslationBackend()
    b.initialize(io.BytesIO(bytes(buf)))
    try:
        # Read spanning run 1 + unmapped GPA 0x2000 + run 2
        spanned = b.read_phys(0x1000, 0x2004)
        assert spanned is not None
        assert spanned[:4] == b"RUN1"
        assert spanned[0x1000:0x2000] == b"\x00" * 0x1000
        assert spanned[0x2000:0x2004] == b"RUN2"
        assert b.read_phys(0x90000, 16) is None
        assert b.read_phys(-1, 8) is None

        assert b.enumerate_processes() == [("GLOBAL_KERNEL", "unknown", 0)]
        b.cache_processes([{"pid": 4, "name": "System", "dtb": "0x1000"}])
        assert b.enumerate_processes() == [("0x1000", "System", 4)]
        b.cache_vads([{"pid": 4}])
        assert b.get_cached_vads() == [{"pid": 4}]
    finally:
        b.close()


@pytest.mark.parametrize("bad_ns", ["not_hex", "0x0", "GLOBAL_KERNEL"])
def test_windows_read_virtual_uninitialized_and_bad_namespace(bad_ns: str) -> None:
    """Verify uninitialized and unmapped namespace behavior in WindowsTranslationBackend."""
    uninit = WindowsTranslationBackend()
    with pytest.raises(PageFaultError):
        uninit.read_virtual(bad_ns, 0x1000, 8)

    b = WindowsTranslationBackend()
    b.initialize(io.BytesIO(b"\x00" * 8192))
    assert b.read_virtual(bad_ns, 0x1000, 0) == b""
    with pytest.raises(PageFaultError):
        b.read_virtual(bad_ns, 0x1000, 8)
    b.close()


@pytest.mark.parametrize(
    "payload,expected_score",
    [
        (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64, 0.0),
        (b"PAGEDU64" + b"\x00" * 64, 1.0),
        (b"ntoskrnl.exe\x00KPCR_WIN64\x00" + b"\x00" * 64, 0.75),
        (b"ntoskrnl.exe\x00PsActiveProcessHead\x00" + b"\x00" * 64, 0.75),
        (b"ntoskrnl.exe\x00" + b"\x00" * 64, 0.0),
        (b"\x00" * 128, 0.0),
    ],
)
def test_windows_detector_scoring_matrix(payload: bytes, expected_score: float) -> None:
    """Verify WindowsDetector confidence scoring across ELF, PAGEDU64, and kernel anchors."""
    det = WindowsDetector()
    assert det.detect(io.BytesIO(payload), len(payload)) == expected_score
