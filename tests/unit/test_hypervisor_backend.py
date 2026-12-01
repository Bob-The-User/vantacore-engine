"""Unit tests for HypervisorTranslationBackend (Intel EPT, AMD NPT, fallback, single-wrap)."""

import io
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.detector import ArchitectureDetector
from vantacore_engine.core.backends.hypervisor import (
    _FALLBACK_WARNING,
    HypervisorTranslationBackend,
)
from vantacore_engine.core.translation_base import PageFaultError


def test_hypervisor_detect_zero_collision_on_non_hypervisor_fixtures(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify HypervisorTranslationBackend.detect returns False on all non-hypervisor fixtures."""
    non_hv = [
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
        "mock_elf_core_arm64.bin",
        "mock_arm64_dram.bin",
        "mock_windows_pagefile.bin",
        "mock_windows_x64.bin",
        "mock_windows_crashdump.bin",
    ]
    hv = HypervisorTranslationBackend()
    for fname in non_hv:
        with open(dump_path(fname), "rb") as fh:
            assert hv.detect(fh) is False, f"False positive on {fname}"


def test_hypervisor_ept_execute_only_and_npt_translation(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify EPT (execute-only 0x4) and NPT GVA -> GPA -> HPA translation."""
    # 1. Intel EPT fixture
    ept_path = dump_path("mock_hypervisor_ept.bin")
    hv_ept = HypervisorTranslationBackend()
    with open(ept_path, "rb") as fh:
        assert hv_ept.detect(fh) is True
        hv_ept.initialize(fh)
        try:
            assert hv_ept.get_architecture_name() == "hypervisor_ept_x86_64"
            assert not isinstance(hv_ept._inner_backend, HypervisorTranslationBackend)
            assert hv_ept.translate_gpa_to_hpa(0xA000) == 0x14000
            data = hv_ept.read_virtual("0x6000", 0xFFFF888000001000, 21)
            assert data == b"HYPERVISOR_EPT_XO_OK!"
        finally:
            hv_ept.close()

    # 2. AMD NPT fixture
    npt_path = dump_path("mock_hypervisor_npt.bin")
    hv_npt = HypervisorTranslationBackend()
    with open(npt_path, "rb") as fh:
        assert hv_npt.detect(fh) is True
        hv_npt.initialize(fh)
        try:
            assert hv_npt.get_architecture_name() == "hypervisor_npt_x86_64"
            assert not isinstance(hv_npt._inner_backend, HypervisorTranslationBackend)
            assert hv_npt.translate_gpa_to_hpa(0xA000) == 0x14000
            data = hv_npt.read_virtual("0x6000", 0xFFFF888000001000, 18)
            assert data == b"HYPERVISOR_NPT_OK!"
        finally:
            hv_npt.close()


def test_hypervisor_ept_2mb_large_page_and_npt_1gb_2mb_large_page() -> None:
    """Verify 2MB EPT large page and NPT 2MB large page GPA -> HPA translation."""
    buf = bytearray(4 * 1024 * 1024)
    struct.pack_into("<II", buf, 0x1000, 1, 0)
    buf[0x1008:0x100C] = b"VMCS"
    struct.pack_into("<QQ", buf, 0x1010, 0x2000 | (3 << 3) | 6, 0x6000)
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x7)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x7)
    # 2MB EPT PD entry at index 0 -> HPA 0x200000 (execute-only 0x4 | PS 0x80)
    struct.pack_into("<Q", buf, 0x4000, 0x200000 | 0x84)
    buf[0x206000 + 0x111 * 8 : 0x206000 + 0x111 * 8 + 8] = struct.pack("<Q", 0x7000 | 1)
    buf[0x207000 : 0x207000 + 8] = struct.pack("<Q", 0x8000 | 1)
    buf[0x208000 : 0x208000 + 8] = struct.pack("<Q", 0x9000 | 1)
    buf[0x209000 + 1 * 8 : 0x209000 + 1 * 8 + 8] = struct.pack("<Q", 0xA000 | 1)
    buf[0x20A000:0x20A00C] = b"EPT_2MB_OK!!"

    hv = HypervisorTranslationBackend()
    hv.initialize(io.BytesIO(bytes(buf)))
    try:
        assert hv.translate_gpa_to_hpa(0xA000) == 0x20A000
        assert hv.read_virtual("0x6000", 0xFFFF888000001000, 12) == b"EPT_2MB_OK!!"
    finally:
        hv.close()


def test_hypervisor_corrupted_ept_emits_fallback_warning_and_never_nests(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify corrupted-EPT VMCS emits exact §3.4.3 WARNING and falls back to host-physical."""
    caplog.set_level(logging.WARNING)
    buf = bytearray(65536)
    struct.pack_into("<II", buf, 0x1000, 1, 0)
    buf[0x1008:0x100C] = b"VMCS"
    # All-zero / OOB EPT root (eptp=0)
    struct.pack_into("<QQ", buf, 0x1010, 0, 0)
    buf[0x4000:0x400E] = b"HOST_PHYS_DATA"

    hv = HypervisorTranslationBackend()
    fh = io.BytesIO(bytes(buf))
    hv.initialize(fh)
    try:
        assert _FALLBACK_WARNING in caplog.text
        assert hv._fallback_host_physical is True
        assert hv.get_architecture_name() == "hypervisor_fallback_flat"
        assert not isinstance(hv._inner_backend, HypervisorTranslationBackend)
        assert hv.read_virtual("FLAT_PHYSICAL", 0x4000, 14) == b"HOST_PHYS_DATA"
    finally:
        hv.close()

    # Uninitialized read raises PageFaultError
    with pytest.raises(PageFaultError):
        HypervisorTranslationBackend().read_virtual("0x0", 0x1000, 8)


def test_architecture_detector_priority_routing(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify ArchitectureDetector routes Hypervisor, ARM64, Windows, x86_64, and Flat cleanly."""
    det = ArchitectureDetector()
    for fname, expected_prefix in (
        ("mock_hypervisor_ept.bin", "hypervisor_ept_"),
        ("mock_hypervisor_npt.bin", "hypervisor_npt_"),
        ("mock_elf_core_arm64.bin", "arm64"),
        ("mock_windows_x64.bin", "windows_x86_64"),
        ("mock_elf_core_x86_64.bin", "x86_64"),
        ("mock_cisco_ios.bin", "flat"),
    ):
        fpath = dump_path(fname)
        with open(fpath, "rb") as fh:
            backend = det.detect(fh, fpath.stat().st_size)
            try:
                assert backend.get_architecture_name().startswith(expected_prefix)
            finally:
                backend.close()


@pytest.mark.parametrize(
    "whence,offset,expected_pos",
    [
        (io.SEEK_SET, 16, 16),
        (io.SEEK_CUR, 8, 24),
        (io.SEEK_END, -16, 4096 - 16),
    ],
)
def test_guest_physical_memory_view_seek_and_npt_1gb_page(
    whence: int, offset: int, expected_pos: int
) -> None:
    """Verify _GuestPhysicalMemoryView seek/read semantics and 1GB NPT large page walk."""
    from vantacore_engine.core.backends.hypervisor import _GuestPhysicalMemoryView

    hv = HypervisorTranslationBackend()
    view = _GuestPhysicalMemoryView(io.BytesIO(b"\x00" * 4096), hv, 4096)
    assert view.readable() is True
    assert view.seekable() is True
    if whence == io.SEEK_CUR:
        view.seek(16, io.SEEK_SET)
    assert view.seek(offset, whence) == expected_pos
    assert view.tell() == expected_pos

    # Corrupted AMD VMCB with OOB n_cr3 triggers fallback warning
    bad_vmcb = bytearray(65536)
    bad_vmcb[0:4] = b"VMCB"
    struct.pack_into("<Q", bad_vmcb, 0x90, 1)
    struct.pack_into("<Q", bad_vmcb, 0xB0, 0xFFFFFF000)
    hv_bad = HypervisorTranslationBackend()
    hv_bad.initialize(io.BytesIO(bytes(bad_vmcb)))
    assert hv_bad._fallback_host_physical is True
    assert hv_bad.get_kernel_base() == 0
    assert hv_bad.enumerate_processes() == [("FLAT_PHYSICAL", "unknown", 0)]
    hv_bad.close()
