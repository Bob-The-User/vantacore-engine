"""Unit tests for ARM64TranslationBackend across 4KB/16KB/64KB granules and TBI/KPTI."""

import io
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.arm64 import ARM64TranslationBackend
from vantacore_engine.core.translation_base import PageFaultError


def test_arm64_detect_elf_dtb_image_vectors_and_rejections(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify ARM64 detection on ELF64 AArch64, DTB, Image, vectors, and rejections."""
    backend = ARM64TranslationBackend()

    with open(dump_path("mock_elf_core_arm64.bin"), "rb") as fh:
        assert backend.detect(fh) is True
    with open(dump_path("mock_arm64_dram.bin"), "rb") as fh:
        assert backend.detect(fh) is True

    # Reject x86_64 ELF and mock_raw_dram.bin
    with open(dump_path("mock_elf_core_x86_64.bin"), "rb") as fh:
        assert backend.detect(fh) is False
    with open(dump_path("mock_raw_dram.bin"), "rb") as fh:
        assert backend.detect(fh) is False

    # Detect ARM64 Linux Image magic "ARM\x64" at 0x38 on 2MB boundary
    img_buf = bytearray(128 * 1024)
    img_buf[0x38:0x3C] = b"ARM\x64"
    assert backend.detect(io.BytesIO(bytes(img_buf))) is True

    # Detect 2KB-aligned exception vector table with >= 8 unconditional A64 B insns
    vec_buf = bytearray(128 * 1024)
    b_insn = 0b000101 << 26
    for slot in range(10):
        struct.pack_into("<I", vec_buf, 0x800 + slot * 0x80, b_insn | slot)
    assert backend.detect(io.BytesIO(bytes(vec_buf))) is True

    # Too small raw file returns False
    assert backend.detect(io.BytesIO(b"\x00" * 1024)) is False


def test_arm64_fixtures_tbi_asid_and_kernel_base(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify mock_elf_core_arm64.bin and mock_arm64_dram.bin translation & TBI/ASID."""
    backend_elf = ARM64TranslationBackend()
    with open(dump_path("mock_elf_core_arm64.bin"), "rb") as fh:
        backend_elf.initialize(fh)
        assert backend_elf.get_architecture_name() == "arm64"
        assert backend_elf.get_kernel_base() == 0xFFFF000000000000
        assert backend_elf.read_virtual("GLOBAL_KERNEL", 0xFFFF000000001000, 18) == b"ARM64_ELF_CORE_OK!"
        cfg = backend_elf.get_translation_config()
        assert cfg["granule_size"] == 4096
        assert cfg["va_bits"] == 48
        backend_elf.close()

    backend_dram = ARM64TranslationBackend()
    with open(dump_path("mock_arm64_dram.bin"), "rb") as fh:
        backend_dram.initialize(fh)
        # User VA with TBI tag 0xB4 and ASID-tagged TTBR0
        user_data = backend_dram.read_virtual("0xABCD000000004000", 0xB400000000001000, 18)
        assert user_data == b"ARM64_USER_TBI_OK!"
        # Bit-55=1 routes automatically to TTBR1
        kern_data = backend_dram.read_virtual("0xABCD000000004000", 0xFFFF000000001000, 21)
        assert kern_data == b"ARM64_KERNEL_DRAM_OK!"
        backend_dram.close()


def test_arm64_16kb_granule_48bit_and_tbi_stepping() -> None:
    """Verify 16KB granule (VA_BITS=48) translation and page-boundary stepping."""
    granule = 16384
    buf = bytearray(256 * 1024)
    # TG1 = 0b01 (16KB), T1SZ = 16 (VA_BITS = 48)
    tcr_el1 = (0b01 << 30) | (16 << 16)
    ttbr0 = 0x4000
    ttbr1 = 0x8000
    buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", buf, 0x214, tcr_el1, ttbr0, ttbr1)

    # 16KB VA_BITS=48: L0(bit47) -> L1([46:36]) -> L2([35:25]) -> L3([24:14])
    # User VA 0xB400000000004000 (page index 1 at L3 -> [14..24] = 1)
    struct.pack_into("<Q", buf, 0x4000, 0xC000 | 0x3)
    struct.pack_into("<Q", buf, 0xC000, 0x10000 | 0x3)
    struct.pack_into("<Q", buf, 0x10000, 0x14000 | 0x3)
    struct.pack_into("<Q", buf, 0x14000 + 1 * 8, 0x18000 | 0x3)
    struct.pack_into("<Q", buf, 0x14000 + 2 * 8, 0x1C000 | 0x3)
    buf[0x18000 + 16380 : 0x18000 + 16384] = b"16K_"
    buf[0x1C000 : 0x1C004] = b"STEP"

    backend = ARM64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    cfg = backend.get_translation_config()
    assert cfg["granule_size"] == granule
    assert cfg["va_bits"] == 48
    out = backend.read_virtual("0xABCD000000004000", 0xB400000000007FFC, 8)
    assert out == b"16K_STEP"


@pytest.mark.parametrize("va_bits,t1sz", [(42, 22), (52, 12)])
def test_arm64_64kb_granule_42_and_52_bit_va(va_bits: int, t1sz: int) -> None:
    """Verify 64KB granule across VA_BITS=42 (2-level) and VA_BITS=52 (3-level)."""
    buf = bytearray(1024 * 1024)
    # TG1 = 0b11 (64KB)
    tcr_el1 = (0b11 << 30) | (t1sz << 16)
    ttbr0 = 0x10000
    ttbr1 = 0x20000
    buf[0x200 : 0x200 + 20] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", buf, 0x214, tcr_el1, ttbr0, ttbr1)

    if va_bits == 42:
        # Start at L2 -> L3
        struct.pack_into("<Q", buf, 0x10000, 0x30000 | 0x3)
        struct.pack_into("<Q", buf, 0x30000 + 1 * 8, 0x40000 | 0x3)
        buf[0x40010:0x40018] = b"64K_42OK"
    else:
        # Start at L1 -> L2 -> L3
        struct.pack_into("<Q", buf, 0x10000, 0x30000 | 0x3)
        struct.pack_into("<Q", buf, 0x30000, 0x40000 | 0x3)
        struct.pack_into("<Q", buf, 0x40000 + 1 * 8, 0x50000 | 0x3)
        buf[0x50010:0x50018] = b"64K_52OK"

    backend = ARM64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    assert backend.get_translation_config()["granule_size"] == 65536
    assert backend.get_translation_config()["va_bits"] == va_bits
    expected = b"64K_42OK" if va_bits == 42 else b"64K_52OK"
    assert backend.read_virtual("0x10000", 0x10010, 8) == expected


def test_arm64_kpti_block_descriptors_and_invalid_l3_l0_traps() -> None:
    """Verify ARM64 KPTI tramp/swapper detection, L1/L2 blocks, and L3/L0 0b01 rejection."""
    buf = bytearray(4 * 1024 * 1024)
    # 4KB granule, TTBR0=0x1000, TTBR1=0 -> KPTI detects TTBR1 at 0x2000
    tcr_el1 = (0b10 << 30) | (16 << 16)
    struct.pack_into("<20sQQQ", buf, 0x200, b"VANTACORE_ARM64_TCR\x00", tcr_el1, 0x1000, 0)

    # User TTBR0 at 0x1000: L0[1] invalid block 0b01 trap
    struct.pack_into("<Q", buf, 0x1000 + 1 * 8, 0x10000 | 0x1)
    # User TTBR0 L0[0] -> 0x3000 -> L1[0] -> 0x4000 -> L2[0] -> 0x5000 -> L3[1] invalid 0b01!
    struct.pack_into("<Q", buf, 0x1000, 0x3000 | 0x3)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x3)
    struct.pack_into("<Q", buf, 0x5000 + 1 * 8, 0x10000 | 0x1)  # L3 0b01 reserved!

    # Kernel TTBR1 (KPTI) at 0x2000: L0[0] -> 0x6000, L1[0] -> 0x7000, L2[1] = 2MB block -> 0x200000
    struct.pack_into("<Q", buf, 0x2000, 0x6000 | 0x3)
    struct.pack_into("<Q", buf, 0x6000, 0x7000 | 0x3)
    struct.pack_into("<Q", buf, 0x7000 + 1 * 8, 0x200000 | 0x1)
    buf[0x200040:0x20004C] = b"ARM64_BLK_OK"

    backend = ARM64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)))
    cfg = backend.get_translation_config()
    assert cfg["kpti_enabled"] is True
    assert cfg["ttbr1_phys"] == 0x2000
    assert backend.enumerate_processes() == [("GLOBAL_KERNEL", "unknown", 0)]

    # Valid L2 2MB block resolution via KPTI TTBR1
    assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFF000000200040, 12) == b"ARM64_BLK_OK"

    # L3 0b01 trap MUST raise PageFaultError (never resolves)
    with pytest.raises(PageFaultError):
        backend.read_virtual("0x1000", 0x1000, 8)

    # L0 0b01 block trap MUST raise PageFaultError
    with pytest.raises(PageFaultError):
        backend.read_virtual("0x1000", 1 << 39, 8)

    # Non-canonical sign bits between [55:48] MUST raise PageFaultError
    with pytest.raises(PageFaultError):
        backend.read_virtual("0x1000", 0x0010000000001000, 8)


def test_arm64_heuristic_scan_kaslr_and_swap(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify ARM64 heuristic TTBR scan, VMCOREINFO KERNELOFFSET, and swap resolution."""
    buf = bytearray(128 * 1024)
    note_desc = b"KERNELOFFSET=0x200000\n"
    buf[0x100:0x118] = struct.pack("<III", 11, len(note_desc), 0) + b"VMCOREINFO\x00\x00"
    buf[0x118 : 0x118 + len(note_desc)] = note_desc

    # Heuristic table at 0x2000 -> 0x3000 -> 0x4000 -> 0x5000 -> swap PTE page 3
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 0x3)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", buf, 0x4000, 0x5000 | 0x3)
    struct.pack_into("<Q", buf, 0x5000 + 3 * 8, (3 << 6) | (0 << 1))

    backend = ARM64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)), swap_path=str(dump_path("mock_linux_swap.bin")))
    try:
        assert backend.get_kernel_base() == 0xFFFF000000200000
        assert backend.get_translation_config()["kaslr_slide"] == 0x200000
        assert backend.read_virtual("0x2000", 0x3000, 20) == b"SWAP_DISK_PAGE_3_OK!"
    finally:
        backend.close()


@pytest.mark.parametrize(
    "t1sz,expected_va_bits,expected_kbase",
    [
        (25, 39, 0xFFFFFF8000000000),
        (22, 42, 0xFFFFFC0000000000),
        (16, 48, 0xFFFF000000000000),
        (12, 52, 0xFFF0000000000000),
    ],
)
def test_arm64_va_bits_kernel_base_mapping(
    t1sz: int, expected_va_bits: int, expected_kbase: int
) -> None:
    """Verify ARM64 canonical kernel_base across VA_BITS 39, 42, 48, and 52."""
    buf = bytearray(65536)
    tcr_el1 = (0b10 << 30) | (t1sz << 16)
    struct.pack_into("<20sQQQ", buf, 0x100, b"VANTACORE_ARM64_TCR\x00", tcr_el1, 0x1000, 0x2000)
    b = ARM64TranslationBackend()
    b.initialize(io.BytesIO(bytes(buf)))
    try:
        assert b.get_translation_config()["va_bits"] == expected_va_bits
        assert b.get_kernel_base() == expected_kbase
    finally:
        b.close()


@pytest.mark.parametrize("tbi_tag", [0x00, 0x55, 0xB4, 0xFF])
def test_arm64_tbi_user_tags_resolve_identically(
    dump_path: Callable[[str], Path], tbi_tag: int
) -> None:
    """Verify user-space TBI tag bytes [63:56] strip cleanly when bit 55 is 0."""
    b = ARM64TranslationBackend()
    with open(dump_path("mock_arm64_dram.bin"), "rb") as fh:
        b.initialize(fh)
        try:
            vaddr = (tbi_tag << 56) | 0x1000
            assert b.read_virtual("0xABCD000000004000", vaddr, 18) == b"ARM64_USER_TBI_OK!"
        finally:
            b.close()


@pytest.mark.parametrize("tg1,level,should_reject", [(0b01, 1, True), (0b11, 1, True), (0b10, 0, True)])
def test_arm64_illegal_block_levels_rejected(tg1: int, level: int, should_reject: bool) -> None:
    """Verify ARM64 rejects L0 blocks on all granules and L1 blocks on 16KB/64KB granules."""
    buf = bytearray(256 * 1024)
    tcr_el1 = (tg1 << 30) | (16 << 16)
    struct.pack_into("<20sQQQ", buf, 0x200, b"VANTACORE_ARM64_TCR\x00", tcr_el1, 0x10000, 0x20000)
    if level == 0 or tg1 == 0b11:
        # 4KB/16KB start at L0; 64KB VA_BITS=48 starts at L1
        struct.pack_into("<Q", buf, 0x10000, 0x30000 | 0x1)
    else:
        struct.pack_into("<Q", buf, 0x10000, 0x30000 | 0x3)
        struct.pack_into("<Q", buf, 0x30000, 0x40000 | 0x1)
    b = ARM64TranslationBackend()
    b.initialize(io.BytesIO(bytes(buf)))
    if should_reject:
        with pytest.raises(PageFaultError):
            b.read_virtual("0x10000", 0x1000, 8)
    b.close()
