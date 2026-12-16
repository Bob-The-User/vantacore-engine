"""Unit tests for X86_64TranslationBackend memory translation backend."""

import io
from pathlib import Path
import struct
from typing import Callable
import pytest

from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import PageFaultError


def test_x86_64_detect(dump_path: Callable[[str], Path]) -> None:
    """Verify x86_64 detect for ELF core dumps and invalid headers."""
    backend = X86_64TranslationBackend()

    # Valid ELF64 x86_64 core dump
    with open(dump_path("mock_elf_core_x86_64.bin"), "rb") as elf_fh:
        assert backend.detect(elf_fh) is True

    # ELFCLASS32 (byte 4 = 0x01)
    elf32_buf = io.BytesIO(b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 10 + struct.pack("<H", 62))
    assert backend.detect(elf32_buf) is False

    # ARM64 ELF (e_machine = 183)
    arm64_buf = io.BytesIO(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 10 + struct.pack("<H", 183))
    assert backend.detect(arm64_buf) is False


def test_x86_64_defaults_and_metadata() -> None:
    """Verify default attributes and metadata getters."""
    backend = X86_64TranslationBackend()
    assert backend.get_architecture_name() == "x86_64"
    assert backend.get_kernel_base() == 0xFFFF800000000000
    assert backend.enumerate_processes() == [("GLOBAL_KERNEL", "unknown", 0)]


def test_x86_64_read_phys_u64_out_of_bounds() -> None:
    """Verify _read_phys_u64 returns 0 for out-of-bounds offsets."""
    backend = X86_64TranslationBackend()
    dump_buf = io.BytesIO(b"\x00" * 100)
    backend.initialize(dump_buf)

    assert backend._read_phys_u64(95) == 0
    assert backend._read_phys_u64(-10) == 0
    assert backend._read_phys_u64(1000) == 0


def test_x86_64_walk_pml4_pcid_stripping() -> None:
    """Verify CR3 PCID lower 12 bits are masked in PML4 walk."""
    backend = X86_64TranslationBackend()
    # Create 4KB buffer with valid PML4 present entry at offset 0
    buf = bytearray(0x4000)
    # Entry at index 0 of PML4 points to PDPT at 0x1000
    struct.pack_into("<Q", buf, 0, 0x1000 | 1)
    dump_io = io.BytesIO(buf)
    backend.initialize(dump_io)

    # CR3 = 0x00000000 with PCID flags 0x001
    phys = backend._walk_pml4(0x0000001, 0x0)
    # Level 2 PDPT entry at 0x1000 is 0 (not present), so returns None
    assert phys is None


def test_x86_64_all_zero_dump_raises_page_fault() -> None:
    """Verify all-zero dump read_virtual raises PageFaultError."""
    backend = X86_64TranslationBackend()
    dump_io = io.BytesIO(b"\x00" * 0x10000)
    backend.initialize(dump_io)

    with pytest.raises(PageFaultError):
        backend.read_virtual("GLOBAL_KERNEL", 0xFFFF888000001000, 8)


def test_x86_64_uninitialized_read_virtual_raises_page_fault() -> None:
    """Verify read_virtual on uninitialized backend raises PageFaultError."""
    backend = X86_64TranslationBackend()
    with pytest.raises(PageFaultError):
        backend.read_virtual("GLOBAL_KERNEL", 0xFFFF888000001000, 8)


def test_scan_page_offset_base_with_kpti_kernel_cr3() -> None:
    """Verify CF-01: _scan_page_offset_base validates candidate via KPTI kernel CR3."""
    size = 4 * 1024 * 1024
    buf = bytearray(size)

    # User CR3 at 0x2000 (IDT descriptor for KASLR detection)
    struct.pack_into("<H", buf, 0x2000, 0x0FFF)
    struct.pack_into("<Q", buf, 0x2002, 0xFFFF800000000000)

    # KPTI Kernel CR3 at 0x3000 with entry 511 present
    struct.pack_into("<Q", buf, 0x3000 + 511 * 8, 0x4000 | 1)

    # MZ/PE kernel image header at 0x200000 -> _phys_base = 0x200000
    struct.pack_into("<4s", buf, 0x200000, b"MZ\x00\x00")
    struct.pack_into("<I", buf, 0x200000 + 0x3C, 0x80)
    struct.pack_into("<4s", buf, 0x200000 + 0x80, b"PE\x00\x00")

    # Map VA 0xFFFF880100200000 (i=1: 0xFFFF880000000000 + 0x40000000 + 0x200000) -> 0x200000
    probe_va = 0xFFFF880100200000
    pml4i = (probe_va >> 39) & 0x1FF
    pdpti = (probe_va >> 30) & 0x1FF
    pdi = (probe_va >> 21) & 0x1FF

    struct.pack_into("<Q", buf, 0x3000 + pml4i * 8, 0x5000 | 1)
    struct.pack_into("<Q", buf, 0x5000 + pdpti * 8, 0x6000 | 1)
    struct.pack_into("<Q", buf, 0x6000 + pdi * 8, 0x200000 | 0x81)  # 2MB huge page

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(buf))
    assert backend._kpti_enabled is True
    assert backend._phys_base == 0x200000
    assert backend._page_offset_base == 0xFFFF880100000000


def test_huge_page_still_resolves() -> None:
    """Verify 2MB huge-page PD entry resolves virtual address in x86_64 backend suite."""
    backend = X86_64TranslationBackend()
    buf = bytearray(4 * 1024 * 1024)
    struct.pack_into("<Q", buf, 0x1000, 0x2000 | 1)
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 1)
    struct.pack_into("<Q", buf, 0x3000, 0x200000 | 0x81)

    backend.initialize(io.BytesIO(buf))
    assert backend._walk_pml4(0x1000, 0x40) == 0x200040


def test_vmcoreinfo_randomize_memory_extraction_and_caps() -> None:
    """Verify ST-07: VMCOREINFO parsing extracts randomized bases and caps >64KB notes."""
    buf = bytearray(128 * 1024)
    note_desc = (
        b"NUMBER(phys_base)=0x400000\n"
        b"NUMBER(page_offset_base)=0xffff910000000000\n"
        b"NUMBER(vmalloc_base)=0xffffd20000000000\n"
        b"NUMBER(vmemmap_base)=0xffffec0000000000\n"
    )
    note_hdr = struct.pack("<III", 11, len(note_desc), 0)
    note_blob = note_hdr + b"VMCOREINFO\x00\x00" + note_desc
    buf[0x200 : 0x200 + len(note_blob)] = note_blob

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    layout = backend.get_memory_layout()
    assert layout["phys_base"] == 0x400000
    assert layout["page_offset_base"] == 0xFFFF910000000000
    assert layout["vmalloc_base"] == 0xFFFFD20000000000
    assert layout["vmemmap_base"] == 0xFFFFEC0000000000
    assert layout["pml5_enabled"] is False

    # Oversized descsz (> 65536) must be ignored safely
    bad_buf = bytearray(128 * 1024)
    bad_hdr = struct.pack("<III", 11, 70000, 0)
    bad_buf[0x200 : 0x200 + 24] = bad_hdr + b"VMCOREINFO\x00\x00"
    bad_buf[0x218 : 0x218 + 38] = b"NUMBER(vmalloc_base)=0xffffd20000000000"
    backend_bad = X86_64TranslationBackend()
    backend_bad.initialize(io.BytesIO(bytes(bad_buf)))
    assert backend_bad.get_memory_layout()["vmalloc_base"] == 0xFFFFC90000000000


def test_vmalloc_and_vmemmap_pgd_probe_and_pml5_defaults() -> None:
    """Verify PGD fallback probing for vmalloc/vmemmap and PML5 default layout."""
    buf = bytearray(128 * 1024)
    struct.pack_into("<H", buf, 0x2000, 0x0FFF)
    struct.pack_into("<Q", buf, 0x2002, 0xFFFF800000000000)
    struct.pack_into("<Q", buf, 0x6000 + 410 * 8, 0x4000 | 1)
    struct.pack_into("<Q", buf, 0x6000 + 470 * 8, 0x5000 | 1)

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    layout = backend.get_memory_layout()
    assert layout["vmalloc_base"] == (0xFFFF000000000000 | (410 << 39))
    assert layout["vmemmap_base"] == (0xFFFF000000000000 | (470 << 39))

    backend_pml5 = X86_64TranslationBackend()
    backend_pml5.initialize(io.BytesIO(b"\x00" * 65536), force_pml5=True)
    pml5_layout = backend_pml5.get_memory_layout()
    assert pml5_layout["pml5_enabled"] is True
    assert pml5_layout["page_offset_base"] == 0xFF11000000000000
    assert pml5_layout["vmalloc_base"] == 0xFFA0000000000000
    assert pml5_layout["vmemmap_base"] == 0xFFD4000000000000


def test_non_kpti_idt_not_pml4_and_decoy_page_fallback() -> None:
    """Verify P4B-02 rejects BIOS/noise/IDT/2MB-PD decoys and finds real kernel PML4."""
    buf = bytearray(128 * 1024)

    # 0x0: non-zero BIOS garbage with kernel-half present bit (must be excluded by phys_addr > 0)
    struct.pack_into("<Q", buf, 0x0 + 256 * 8, 0x10000 | 1)

    # 0x1000: ASCII / 0xFFFF... virtual-pointer noise page (reserved bits [62:52] set)
    struct.pack_into("<Q", buf, 0x1000, 0xFFFF888000001001)
    struct.pack_into("<Q", buf, 0x1000 + 256 * 8, 0x10000 | 1)

    # 0x2000: IDT descriptor (not a PML4)
    struct.pack_into("<H", buf, 0x2000, 0x0FFF)
    struct.pack_into("<Q", buf, 0x2002, 0xFFFF800000000000)

    # 0x3000: 2MB huge-page PD (PS bit 7 set -> illegal in PML4)
    struct.pack_into("<Q", buf, 0x3000 + 256 * 8, 0x4000 | 0x81)

    # 0x10000: valid kernel PML4 mapping 0xFFFF800000005000 -> 0x14000
    target_va = 0xFFFF800000005000
    pml4i = (target_va >> 39) & 0x1FF
    pdpti = (target_va >> 30) & 0x1FF
    pdi = (target_va >> 21) & 0x1FF
    pti = (target_va >> 12) & 0x1FF

    struct.pack_into("<Q", buf, 0x10000 + pml4i * 8, 0x11000 | 1)
    struct.pack_into("<Q", buf, 0x11000 + pdpti * 8, 0x12000 | 1)
    struct.pack_into("<Q", buf, 0x12000 + pdi * 8, 0x13000 | 1)
    struct.pack_into("<Q", buf, 0x13000 + pti * 8, 0x14000 | 1)
    buf[0x14000 : 0x14000 + 15] = b"REAL_PML4_OK!!!"

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))

    assert backend._kpti_enabled is False
    assert backend._detected_cr3_phys == 0x10000
    assert backend.read_virtual("GLOBAL_KERNEL", target_va, 15) == b"REAL_PML4_OK!!!"


def test_idt_that_is_also_valid_kernel_pml4_accepted_directly() -> None:
    """Verify IDT page that is itself a valid kernel PML4 is accepted without rescan."""
    buf = bytearray(64 * 1024)
    # IDT with even limit and even low byte of base so entries 0 and 1 have present=0
    struct.pack_into("<H", buf, 0x2000, 0x0FFE)
    struct.pack_into("<Q", buf, 0x2002, 0xFFFE800000000000)
    # Valid kernel-half entry at index 256
    struct.pack_into("<Q", buf, 0x2000 + 256 * 8, 0x4000 | 1)

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    assert backend._kpti_enabled is False
    assert backend._detected_cr3_phys == 0x2000
