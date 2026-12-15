"""Unit tests for PhysicalMemoryMap, LiME/ELF64 backends, and VMCOREINFO offsets."""

import io
import logging
from pathlib import Path
import struct
from typing import Callable

import pytest

from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.arm64 import ARM64TranslationBackend
from vantacore_engine.core.backends.detector import ArchitectureDetector
from vantacore_engine.core.backends.phys_map import PhysicalMemoryMap
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.extractors.linux.process import LinuxProcessExtractor


def _build_elf64_pt_load(
    segments: list[tuple[int, int, int, bytes]],
    e_machine: int = 62,
    total_size: int = 0x10000,
) -> bytearray:
    """Build a synthetic ELF64 LE image with custom PT_LOAD segments."""
    buf = bytearray(total_size)
    e_ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    buf[0:64] = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        4,
        e_machine,
        1,
        0,
        64,
        0,
        0,
        64,
        56,
        len(segments),
        64,
        0,
        0,
    )
    for idx, (p_paddr, p_vaddr, p_offset, payload) in enumerate(segments):
        ph_off = 64 + idx * 56
        buf[ph_off : ph_off + 56] = struct.pack(
            "<IIQQQQQQ",
            1,  # PT_LOAD
            7,
            p_offset,
            p_vaddr,
            p_paddr,
            len(payload),
            len(payload),
            0x1000,
        )
        buf[p_offset : p_offset + len(payload)] = payload
    return buf


def test_lime_fixture_virtual_read_across_hole_and_vmcoreinfo(
    dump_path: Callable[[str], Path],
) -> None:
    """Trap 5: mock_linux_lime.bin resolves VA across 992 KB hole and parses VMCOREINFO."""
    lime_path = dump_path("mock_linux_lime.bin")
    size = lime_path.stat().st_size

    with open(lime_path, "rb") as fh:
        det = PlatformDetectorRegistry().detect(fh, size)
        assert det is not None
        assert det.platform_name() == "linux"

        fh.seek(0)
        backend = ArchitectureDetector().detect(fh, size)
        assert isinstance(backend, X86_64TranslationBackend)
        try:
            assert backend._phys_map is not None
            assert backend._phys_map.format_name == "lime"
            assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFF888000100000, 18) == b"LIME_PML4_HOLE_OK!"
            assert backend.get_vmcoreinfo() == {
                "OFFSET(task_struct.pid)": 0x560,
                "OFFSET(task_struct.comm)": 0x680,
                "OFFSET(task_struct.tasks)": 0x4B0,
                "OFFSET(task_struct.real_parent)": 0x4C0,
            }
            # Multi-run gap read spanning Range 0 tail into unmapped hole
            gap_read = backend.read_phys(0x7FF0, 32)
            assert gap_read is not None and len(gap_read) == 32
            assert backend.read_phys(0x50000, 16) is None
        finally:
            backend.close()


def test_elf64_pt_load_shifted_physical_offset_and_asa_fallback(
    dump_path: Callable[[str], Path],
) -> None:
    """Trap 6: ELF64 PT_LOAD (p_vaddr=0, p_paddr=0, p_offset=0x1000) translates shifted tables."""
    phys_ram = bytearray(0x6000)
    # PML4 at phys 0x1000 (file 0x2000) -> PDPT 0x2000 -> PD 0x3000 -> PT 0x4000 -> phys 0x5000
    struct.pack_into("<Q", phys_ram, 0x1000 + 0x111 * 8, 0x2000 | 0x3)
    struct.pack_into("<Q", phys_ram, 0x2000, 0x3000 | 0x3)
    struct.pack_into("<Q", phys_ram, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", phys_ram, 0x4000 + 1 * 8, 0x5000 | 0x3)
    msg = b"ELF64_SHIFTED_PHYS_OK!"
    phys_ram[0x5000 : 0x5000 + len(msg)] = msg

    buf = _build_elf64_pt_load([(0, 0, 0x1000, bytes(phys_ram))], total_size=0x8000)
    fh = io.BytesIO(bytes(buf))
    pmap = PhysicalMemoryMap(fh, len(buf))
    assert pmap.format_name == "elf64"
    assert pmap.runs == [(0, 0x6000, 0x1000)]

    backend = X86_64TranslationBackend()
    fh.seek(0)
    backend.initialize(fh)
    try:
        assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFF888000001000, len(msg)) == msg
    finally:
        backend.close()

    # ASA / userspace ELF core with p_paddr=0 or p_paddr==p_vaddr > 0 must fall back to "raw"
    asa_core = _build_elf64_pt_load([(0, 0x400000, 0x1000, b"LINA" * 64)], total_size=0x3000)
    asa_pmap = PhysicalMemoryMap(io.BytesIO(bytes(asa_core)), len(asa_core))
    assert asa_pmap.format_name == "raw"

    asa_fixture = dump_path("mock_cisco_asa_lina_structs.bin")
    with open(asa_fixture, "rb") as asa_fh:
        assert PhysicalMemoryMap(asa_fh, asa_fixture.stat().st_size).format_name == "raw"


def test_lime_malformed_and_truncated_ranges_graceful(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Trap 7: Malformed e_addr < s_addr or truncated trailing range never crashes and warns."""
    # Case 1: e_addr < s_addr -> is_lime_header is False, falls back cleanly to raw
    bad_hdr = struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x2000, 0x1000, b"\x00" * 8) + b"\x00" * 64
    assert PhysicalMemoryMap.is_lime_header(bad_hdr) is False
    pmap_bad = PhysicalMemoryMap(io.BytesIO(bad_hdr), len(bad_hdr))
    assert pmap_bad.format_name == "raw"

    # Case 2: Valid Range 0 (256B) + truncated Range 1 (claims 4096B, only 100B left)
    hdr0 = struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x0, 0xFF, b"\x00" * 8)
    data0 = b"A" * 256
    hdr1 = struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x10000, 0x10FFF, b"\x00" * 8)
    data1 = b"B" * 100
    blob = hdr0 + data0 + hdr1 + data1

    with caplog.at_level(logging.WARNING):
        pmap = PhysicalMemoryMap(io.BytesIO(blob), len(blob))

    assert pmap.format_name == "lime"
    assert pmap.runs == [(0, 256, 32), (0x10000, 0x10064, 32 + 256 + 32)]
    assert pmap.read_phys(0, 4) == b"AAAA"
    assert pmap.read_phys(0x10000, 4) == b"BBBB"
    assert any("Truncated LiME range" in rec.message for rec in caplog.records)


def test_linux_process_consumes_dynamic_vmcoreinfo_offsets() -> None:
    """Verify LinuxProcessExtractor uses VMCOREINFO OFFSET(task_struct.*) and SYMBOL(init_task)."""
    # Place task_struct fields at custom offsets (> 0x700 to test dynamic read size)
    tasks_off = 0x510
    parent_off = 0x520
    pid_off = 0x610
    tgid_off = 0x614
    comm_off = 0x780
    init_va = 0xFFFF888000020000
    child_va = 0xFFFF888000030000

    init_buf = bytearray(0x800)
    struct.pack_into("<i", init_buf, pid_off, 1)
    struct.pack_into("<i", init_buf, tgid_off, 1)
    struct.pack_into("<Q", init_buf, tasks_off, child_va + tasks_off)
    struct.pack_into("<Q", init_buf, parent_off, 0)
    init_buf[comm_off : comm_off + 7] = b"systemd"

    child_buf = bytearray(0x800)
    struct.pack_into("<i", child_buf, pid_off, 42)
    struct.pack_into("<i", child_buf, tgid_off, 42)
    struct.pack_into("<Q", child_buf, tasks_off, 0)
    struct.pack_into("<Q", child_buf, parent_off, init_va)
    child_buf[comm_off : comm_off + 6] = b"custom"

    class _CustomVmcoreBackend:
        def get_kernel_base(self) -> int:
            return 0xFFFF800000000000

        def get_vmcoreinfo(self) -> dict[str, int]:
            return {
                "OFFSET(task_struct.tasks)": tasks_off,
                "OFFSET(task_struct.pid)": pid_off,
                "OFFSET(task_struct.comm)": comm_off,
                "OFFSET(task_struct.real_parent)": parent_off,
                "SYMBOL(init_task)": init_va,
            }

        def read_virtual(self, _ns: str, va: int, size: int) -> bytes:
            if init_va <= va < init_va + len(init_buf):
                off = va - init_va
                return bytes(init_buf[off : off + size])
            if child_va <= va < child_va + len(child_buf):
                off = va - child_va
                return bytes(child_buf[off : off + size])
            return b"\x00" * size

    ext = LinuxProcessExtractor()
    res = ext.run(_CustomVmcoreBackend(), io.BytesIO(b"\x00" * 4096), Path("/tmp"))  # type: ignore[arg-type]
    by_pid = {p["pid"]: p for p in res["processes"]}
    assert 1 in by_pid and by_pid[1]["comm"] == "systemd"
    assert 42 in by_pid and by_pid[42]["ppid"] == 1 and by_pid[42]["comm"] == "custom"


def test_arm64_lime_and_vmcoreinfo_integration() -> None:
    """Verify ARM64TranslationBackend reads LiME ranges and parses full VMCOREINFO block."""
    r0 = bytearray(32 * 1024)
    r1 = bytearray(32 * 1024)
    struct.pack_into(">IIIIII", r0, 0x0, 0xD00DFEED, 256, 40, 200, 16, 17)
    tcr_el1 = (0b10 << 30) | (16 << 16)
    r0[0x200:0x214] = b"VANTACORE_ARM64_TCR\x00"
    struct.pack_into("<QQQ", r0, 0x214, tcr_el1, 0x1000, 0x2000)
    vmc = (
        b"VMCOREINFO\x00"
        b"KERNELOFFSET=0000000000000000\n"
        b"OFFSET(task_struct.pid)=0x558\n"
        b"SYMBOL(init_task)=0xffff000000010000\n\x00"
    )
    r0[0x400 : 0x400 + len(vmc)] = vmc
    # TTBR1 at 0x2000 -> 0x3000 -> 0x4000 -> 0x5000 -> 0x100000
    struct.pack_into("<Q", r0, 0x2000, 0x3000 | 0x3)
    struct.pack_into("<Q", r0, 0x3000, 0x4000 | 0x3)
    struct.pack_into("<Q", r0, 0x4000, 0x5000 | 0x3)
    struct.pack_into("<Q", r0, 0x5000 + 1 * 8, 0x100000 | 0x3)
    r1[0:15] = b"ARM64_LIME_OK!!"

    blob = (
        struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x0, 0x7FFF, b"\x00" * 8)
        + bytes(r0)
        + struct.pack("<IIQQ8s", 0x4C694D45, 1, 0x100000, 0x107FFF, b"\x00" * 8)
        + bytes(r1)
    )
    fh = io.BytesIO(blob)
    backend = ARM64TranslationBackend()
    assert backend.detect(fh) is True
    fh.seek(0)
    backend.initialize(fh)
    try:
        assert backend.read_virtual("GLOBAL_KERNEL", 0xFFFF000000001000, 15) == b"ARM64_LIME_OK!!"
        assert backend.get_vmcoreinfo()["OFFSET(task_struct.pid)"] == 0x558
        assert backend.get_vmcoreinfo()["SYMBOL(init_task)"] == 0xFFFF000000010000
    finally:
        backend.close()


def test_adversarial_vmcoreinfo_boundary_offsets_no_crash() -> None:
    """Verify boundary VMCOREINFO offsets (0x4000 / 0x3FE0) never crash slab carving."""

    class _BoundaryVmcoreBackend:
        def get_kernel_base(self) -> int:
            return 0xFFFF800000000000

        def get_vmcoreinfo(self) -> dict[str, int]:
            return {"OFFSET(task_struct.pid)": 0x4000}

        def read_virtual(self, _ns: str, _va: int, size: int) -> bytes:
            return b"\x00" * size

    res = LinuxProcessExtractor().run(
        _BoundaryVmcoreBackend(), io.BytesIO(b"\x00" * 0x4001), Path("/tmp")  # type: ignore[arg-type]
    )
    assert res == {"processes": [], "dkom_anomalies": []}

    class _ValidMaxVmcoreBackend(_BoundaryVmcoreBackend):
        def get_vmcoreinfo(self) -> dict[str, int]:
            return {"OFFSET(task_struct.pid)": 0x3FE0}

    res2 = LinuxProcessExtractor().run(
        _ValidMaxVmcoreBackend(), io.BytesIO(b"\x00" * 0x4001), Path("/tmp")  # type: ignore[arg-type]
    )
    assert res2 == {"processes": [], "dkom_anomalies": []}
