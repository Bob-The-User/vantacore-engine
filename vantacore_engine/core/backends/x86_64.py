"""x86_64 physical-to-virtual translation backend with 4-level paging support."""

import logging
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.backends.phys_map import PhysicalMemoryMap
from vantacore_engine.core.swap import CompressedSwapResolver, LinuxSwapReader
from vantacore_engine.core.translation_base import (
    PageFaultError,
    TranslationBackend,
)


logger = logging.getLogger(__name__)


class X86_64TranslationBackend(TranslationBackend):
    """Translation backend for x86_64 architecture using PML4 4-level page walking."""

    def __init__(self) -> None:
        """Initialize uninitialized x86_64 translation backend instance."""
        self._dump_handle: Optional[BinaryIO] = None
        self._file_size: int = 0
        self._phys_map: Optional[PhysicalMemoryMap] = None
        self._vmcoreinfo: dict[str, int] = {}
        self._kernel_base: int = 0xFFFF800000000000
        self._page_offset_base: int = 0xFFFF888000000000
        self._vmalloc_base: int = 0xFFFFC90000000000
        self._vmemmap_base: int = 0xFFFFEA0000000000
        self._pml5_enabled: bool = False
        self._phys_base: int = 0
        self._kpti_enabled: bool = False
        self._kernel_cr3: int = 0
        self._detected_cr3_phys: int = 0
        self._idt_hint_phys: Optional[int] = None
        self._kaslr_detected: bool = False
        self._swap_reader: Optional[LinuxSwapReader] = None
        self._compressed_swap: Optional[CompressedSwapResolver] = None

    def detect(self, dump_handle: BinaryIO) -> bool:
        """Detect if the memory dump is an x86_64 image.

        Args:
            dump_handle: Open file-like handle to binary memory dump.

        Returns:
            True if dump has x86_64 ELF headers, LiME header, or fits raw DRAM size threshold.

        """
        dump_handle.seek(0, 2)
        file_size = dump_handle.tell()
        dump_handle.seek(0)

        data = dump_handle.read(32)
        dump_handle.seek(0)

        if len(data) >= 20 and data[0:4] == b"\x7fELF":
            is_64bit = data[4] == 2
            e_machine = struct.unpack_from("<H", data, 18)[0]
            return is_64bit and e_machine == 62

        if PhysicalMemoryMap.is_lime_header(data):
            return True

        return file_size >= 67108864

    def initialize(
        self,
        dump_handle: BinaryIO,
        swap_path: Optional[str] = None,
        force_pml5: bool = False,
    ) -> None:
        """Initialize backend state and execute KASLR/PML5/KPTI scans.

        Args:
            dump_handle: Open file-like handle to binary memory dump.
            swap_path: Optional path to a swap image.
            force_pml5: If True, force PML5 5-level paging.

        """
        self.close()
        self._dump_handle = dump_handle
        dump_handle.seek(0, 2)
        self._file_size = dump_handle.tell()
        dump_handle.seek(0)
        self._kaslr_detected = False
        self._detected_cr3_phys = 0
        self._idt_hint_phys = None
        self._kernel_cr3 = 0
        self._kpti_enabled = False
        self._phys_base = 0
        self._vmcoreinfo = {}
        self._phys_map = PhysicalMemoryMap(dump_handle, self._file_size)

        self._scan_kaslr_base()
        self._scan_phys_base()
        self._detect_pml5(force_pml5)
        self._detect_kpti()
        if not (self._kpti_enabled and self._kernel_cr3 != 0) and (
            self._detected_cr3_phys == 0
            or not self._is_plausible_kernel_pml4(self._detected_cr3_phys)
        ):
            self._detected_cr3_phys = 0
            self._heuristic_kernel_pgd_scan()
        self._extract_randomize_memory_bases()
        self._swap_reader = LinuxSwapReader(swap_path) if swap_path else None
        self._compressed_swap = CompressedSwapResolver(dump_handle, self._file_size)

        logger.info(
            "Initialized X86_64TranslationBackend (format=%s, kernel_base: 0x%x, size: %d)",
            self._phys_map.format_name,
            self._kernel_base,
            self._file_size,
        )

    def read_phys(self, phys_addr: int, length: int) -> Optional[bytes]:
        """Read ``length`` bytes from physical address ``phys_addr`` via physical map.

        Args:
            phys_addr: Physical byte address.
            length: Number of bytes to read.

        Returns:
            Read bytes or ``None`` if unmapped.

        """
        if self._phys_map is None:
            return None
        return self._phys_map.read_phys(phys_addr, length)

    def get_vmcoreinfo(self) -> dict[str, int]:
        """Return parsed ``VMCOREINFO`` kernel symbols and ``task_struct`` offsets.

        Returns:
            Copy of parsed ``VMCOREINFO`` integer metadata mapping.

        """
        return dict(self._vmcoreinfo)

    def _is_plausible_kernel_pml4(self, phys_addr: int) -> bool:
        """Validate whether ``phys_addr`` is a plausible x86_64 kernel PML4/PML5 root.

        Enforces full-page architectural invariants across all 512 entries on
        present entries (rejecting reserved ``PS`` bit 7, reserved/high virtual
        bits ``[62:52]``, and null physical frames) and requires at least one
        present kernel-half entry (indices 256..511) targeting mapped physical RAM.

        Args:
            phys_addr: Candidate 4 KB-aligned physical page address.

        Returns:
            ``True`` if the page satisfies x86_64 top-level page-table invariants.

        """
        if self._phys_map is None or phys_addr <= 0 or (phys_addr & 0xFFF) != 0:
            return False

        page = self._phys_map.read_phys(phys_addr, 0x1000)
        if page is None or len(page) < 0x1000:
            return False

        valid_kernel_entries = 0
        for idx in range(512):
            entry = struct.unpack_from("<Q", page, idx * 8)[0]
            if (entry & 0x1) == 0:
                continue
            if (
                (entry & 0x80) != 0
                or (entry & 0x7FF0000000000000) != 0
                or (entry & 0x000FFFFFFFFFF000) == 0
            ):
                return False
            if idx >= 256 and self._phys_map.has_phys_addr(entry & 0x000FFFFFFFFFF000):
                valid_kernel_entries += 1

        return valid_kernel_entries >= 1

    def _heuristic_kernel_pgd_scan(self) -> None:
        """Scan mapped physical runs (up to 64 MB) for a candidate kernel PML4 root."""
        if self._phys_map is None:
            return
        scan_budget = 64 * 1024 * 1024
        scanned = 0
        chunk_bytes = 1024 * 1024

        for run_start, run_end, _file_off in self._phys_map.runs:
            if scanned >= scan_budget:
                break
            pos = (run_start + 0xFFF) & ~0xFFF
            while pos + 0x1000 <= run_end and scanned < scan_budget:
                to_read = min(chunk_bytes, run_end - pos, scan_budget - scanned)
                to_read = (to_read // 0x1000) * 0x1000
                if to_read <= 0:
                    break
                buf = self._phys_map.read_phys(pos, to_read)
                if not buf:
                    break
                scanned += len(buf)
                for page_off in range(0, len(buf), 0x1000):
                    cand_phys = pos + page_off
                    if cand_phys > 0 and self._is_plausible_kernel_pml4(cand_phys):
                        self._detected_cr3_phys = cand_phys
                        logger.info(
                            "Heuristic kernel PGD scan selected 0x%x",
                            self._detected_cr3_phys,
                        )
                        return
                pos += len(buf)

    def _scan_kaslr_base(self) -> None:
        """Scan lower 2GB of physical memory for IDT descriptor to detect KASLR kernel base."""
        if self._dump_handle is None or self._phys_map is None:
            return

        scan_limit = 2 * 1024 * 1024 * 1024
        scanned = 0
        chunk_bytes = 1024 * 1024
        found = False

        for run_start, run_end, _file_off in self._phys_map.runs:
            if scanned >= scan_limit or found:
                break
            pos = (run_start + 0xFFF) & ~0xFFF
            while pos < run_end and scanned < scan_limit:
                to_read = min(chunk_bytes, run_end - pos, scan_limit - scanned)
                data = self._phys_map.read_phys(pos, to_read)
                if not data:
                    break
                scanned += len(data)
                for off in range(0, len(data) - 9, 0x1000):
                    limit = struct.unpack_from("<H", data, off)[0]
                    if 0x0100 <= limit <= 0x0FFF:
                        base = struct.unpack_from("<Q", data, off + 2)[0]
                        if base >= 0xFFFF800000000000:
                            self._kernel_base = base & ~0xFFF
                            self._idt_hint_phys = pos + off
                            if self._is_plausible_kernel_pml4(pos + off):
                                self._detected_cr3_phys = pos + off
                            self._kaslr_detected = True
                            logger.info("KASLR: kernel base detected at 0x%x", self._kernel_base)
                            found = True
                            break
                if found:
                    break
                pos += len(data)

        if not found:
            logger.warning(
                "KASLR: IDT/GDT scan failed. Falling back to default page_offset_base 0xffff888000000000."
            )

        self._dump_handle.seek(0)

    def _read_phys_u64(self, phys_offset: int) -> int:
        """Read 8-byte unsigned integer from physical offset.

        Args:
            phys_offset: Physical byte offset in memory dump.

        Returns:
            Unsigned 64-bit integer, or 0 if offset is out of bounds or read fails.

        """
        if self._phys_map is None:
            return 0
        return self._phys_map.read_phys_u64(phys_offset)

    def _detect_pml5(self, force_pml5: bool = False) -> None:
        """Detect whether 5-level paging (PML5) is active or force it via flag.

        Args:
            force_pml5: If True, override heuristic detection and force PML5 mode.

        """
        if force_pml5:
            self._pml5_enabled = True
            logger.info("PML5 forced by --force-pml5 flag")
            return

        if self._dump_handle is None or self._phys_map is None:
            self._pml5_enabled = False
            return

        scan_limit = 2 * 1024 * 1024 * 1024
        candidates_found = 0
        pages_checked = 0
        scanned = 0

        for run_start, run_end, _file_off in self._phys_map.runs:
            if scanned >= scan_limit or pages_checked >= 256:
                break
            offset = (run_start + 0xFFF) & ~0xFFF
            while offset + 0x1000 <= run_end and scanned < scan_limit and pages_checked < 256:
                entry = self._read_phys_u64(offset + 511 * 8)
                if entry & 1:
                    target_phys = entry & 0x000FFFFFFFFFF000
                    if self._phys_map.has_phys_addr(target_phys):
                        candidates_found += 1
                pages_checked += 1
                offset += 0x1000
                scanned += 0x1000

        if candidates_found >= 3:
            self._pml5_enabled = True
            logger.info("PML5 5-level paging detected")
        else:
            self._pml5_enabled = False
            logger.warning("PML4 4-level paging assumed (PML5 heuristic inconclusive)")

    def _walk_pml5_with_pte(self, cr3: int, vaddr: int) -> tuple[Optional[int], int]:
        """Perform 5-level PML5 walk returning ``(resolved_phys, raw_leaf_pte)``."""
        if self._phys_map is None or vaddr < 0 or vaddr >= (1 << 64):
            return None, 0

        top_byte = (vaddr >> 56) & 0xFF
        if top_byte not in (0x00, 0xFF):
            return None, 0

        pml5i = (vaddr >> 48) & 0x1FF
        cr3_masked = cr3 & 0xFFFFFFFFFFFFF000
        entry = self._read_phys_u64(cr3_masked + pml5i * 8)
        if not (entry & 1):
            return None, 0

        pml4_phys = entry & 0x000FFFFFFFFFF000
        if not self._phys_map.has_phys_addr(pml4_phys):
            return None, 0

        return self._walk_pml4_with_pte(pml4_phys, vaddr)

    def _walk_pml5(self, cr3: int, vaddr: int) -> Optional[int]:
        """Perform 5-level PML5 page table walk.

        Args:
            cr3: Control Register 3 value (page directory base address).
            vaddr: Virtual address to translate.

        Returns:
            Resolved physical address, or None if translation fails or unmapped.

        """
        phys, _ = self._walk_pml5_with_pte(cr3, vaddr)
        return phys

    def _scan_phys_base(self) -> None:
        """Scan physical base address via ELF NT_FILE note or kernel image header."""
        if self._dump_handle is None:
            return

        # 1. ELF NT_FILE path: Read first 4MB of dump
        scan_limit = min(4 * 1024 * 1024, self._file_size)
        self._dump_handle.seek(0)
        header_buf = self._dump_handle.read(scan_limit)

        pos = 0
        while pos < len(header_buf) - 16:
            idx = header_buf.find(b"CORE", pos)
            if idx == -1:
                break
            if idx % 4 == 0 and idx >= 12:
                note_type = struct.unpack_from("<I", header_buf, idx - 4)[0]
                if note_type == 0x46494C45:  # NT_FILE
                    desc_offset = idx + 8
                    if desc_offset + 16 <= len(header_buf):
                        count = struct.unpack_from("<Q", header_buf, desc_offset)[0]
                        page_size = struct.unpack_from("<Q", header_buf, desc_offset + 8)[0]
                        triplets_offset = desc_offset + 16
                        strings_offset = triplets_offset + count * 24

                        if (
                            0 < count <= 4096
                            and 0 < page_size <= 0x40000000
                            and strings_offset <= len(header_buf)
                        ):
                            for _ in range(count):
                                if (
                                    triplets_offset + 24 > len(header_buf)
                                    or strings_offset >= len(header_buf)
                                ):
                                    break
                                start_va, _, file_offset = struct.unpack_from(
                                    "<QQQ", header_buf, triplets_offset
                                )
                                end_null = header_buf.find(b"\x00", strings_offset)
                                if end_null == -1:
                                    break
                                filename = header_buf[strings_offset:end_null].decode(
                                    "latin-1", errors="ignore"
                                )
                                strings_offset = end_null + 1
                                if (
                                    "kernel" in filename.lower()
                                    or "vmlinux" in filename.lower()
                                ) and start_va >= 0xFFFFFFFF80000000:
                                    candidate_phys = file_offset * page_size
                                    if 0 < candidate_phys <= 4 * 1024 * 1024 * 1024:
                                        self._phys_base = candidate_phys
                                        logger.info(
                                            "phys_base: 0x%x (from NT_FILE)", self._phys_base
                                        )
                                        return
                                triplets_offset += 24
            pos = idx + 4

        # 2. Kernel image header fallback: scan 2MB-aligned physical offsets up to 4GB
        if self._phys_map is not None:
            step = 2 * 1024 * 1024
            scan_cap = 4 * 1024 * 1024 * 1024
            for run_start, run_end, _file_off in self._phys_map.runs:
                offset = ((run_start + step - 1) // step) * step
                while offset < run_end and offset < scan_cap:
                    hdr = self._phys_map.read_phys(offset, 4)
                    if hdr is not None and hdr[:2] == b"MZ" and hdr[2:4] == b"\x00\x00":
                        pe_raw = self._phys_map.read_phys(offset + 0x3C, 4)
                        if pe_raw is not None:
                            pe_offset = struct.unpack("<I", pe_raw)[0]
                            sig = self._phys_map.read_phys(offset + pe_offset, 4)
                            if sig == b"PE\x00\x00":
                                self._phys_base = offset
                                logger.info(
                                    "phys_base: 0x%x (from kernel image header)",
                                    self._phys_base,
                                )
                                return
                    offset += step

        self._phys_base = 0
        logger.warning(
            "phys_base unknown; physical KASLR slide not resolved. "
            "Virtual→physical translation for kernel text addresses may be incorrect."
        )

    def _scan_page_offset_base(self) -> None:
        """Scan candidate page_offset_base addresses via page-table validation."""
        default_base = 0xFF11000000000000 if self._pml5_enabled else 0xFFFF888000000000
        if self._phys_base == 0:
            logger.warning("page_offset_base scan skipped: phys_base unknown")
            self._page_offset_base = default_base
            return

        active_cr3 = (
            self._kernel_cr3
            if self._kpti_enabled and self._kernel_cr3
            else self._detected_cr3_phys
        )

        candidates = (
            [0xFF10000000000000 + i * 0x0001000000000000 for i in range(16)]
            if self._pml5_enabled
            else [0xFFFF880000000000 + i * 0x40000000 for i in range(16)]
        )

        for c in candidates:
            probe_va = c + self._phys_base
            if self._pml5_enabled:
                resolved = self._walk_pml5(active_cr3, probe_va)
            else:
                resolved = self._walk_pml4(active_cr3, probe_va)

            if resolved == self._phys_base:
                self._page_offset_base = c
                logger.info("page_offset_base: 0x%x", self._page_offset_base)
                return

        self._page_offset_base = default_base
        logger.warning(
            "page_offset_base could not be determined; using default 0x%x",
            default_base,
        )

    @staticmethod
    def _parse_vmcoreinfo_int(raw_val: str) -> Optional[int]:
        """Parse a numeric VMCOREINFO value (hex with/without 0x or decimal)."""
        token = raw_val.strip()
        if not token:
            return None
        try:
            return int(token, 0)
        except ValueError:
            try:
                return int(token, 16)
            except ValueError:
                return None

    def _parse_vmcoreinfo_buffer(
        self, buf: bytes, min_kernel_va: int, parsed_fields: set[str]
    ) -> bool:
        """Parse VMCOREINFO ELF note or raw VMCOREINFO text block from ``buf``."""
        pos = 0
        while pos < len(buf) - 16:
            idx = buf.find(b"VMCOREINFO\x00", pos)
            if idx == -1:
                break

            desc_text: Optional[str] = None
            if idx >= 12 and idx % 4 == 0:
                namesz, descsz, _note_type = struct.unpack_from("<III", buf, idx - 12)
                desc_start = idx + 12
                if namesz == 11 and 0 < descsz <= 65536 and desc_start + descsz <= len(buf):
                    desc_text = buf[desc_start : desc_start + descsz].decode(
                        "latin-1", errors="ignore"
                    )

            if desc_text is None:
                raw_start = idx + len(b"VMCOREINFO\x00")
                nul_end = buf.find(b"\x00", raw_start, min(len(buf), raw_start + 65536))
                end = nul_end if nul_end != -1 else min(len(buf), raw_start + 65536)
                cand = buf[raw_start:end].decode("latin-1", errors="ignore")
                if "=" in cand:
                    desc_text = cand

            if desc_text is not None:
                for line in desc_text.splitlines():
                    if "=" not in line:
                        continue
                    key, raw_val = line.split("=", 1)
                    key = key.strip()
                    val = self._parse_vmcoreinfo_int(raw_val)
                    if val is None:
                        continue
                    if key == "NUMBER(phys_base)" and 0 < val <= 4 * 1024**3:
                        self._phys_base = val
                        parsed_fields.add("phys_base")
                    elif (
                        key == "NUMBER(page_offset_base)"
                        and (val & 0xFFF) == 0
                        and min_kernel_va <= val <= 0xFFFFFFFFFFFFF000
                    ):
                        self._page_offset_base = val
                        parsed_fields.add("page_offset_base")
                    elif (
                        key == "NUMBER(vmalloc_base)"
                        and (val & 0xFFF) == 0
                        and min_kernel_va <= val <= 0xFFFFFFFFFFFFF000
                    ):
                        self._vmalloc_base = val
                        parsed_fields.add("vmalloc_base")
                    elif (
                        key == "NUMBER(vmemmap_base)"
                        and (val & 0xFFF) == 0
                        and min_kernel_va <= val <= 0xFFFFFFFFFFFFF000
                    ):
                        self._vmemmap_base = val
                        parsed_fields.add("vmemmap_base")
                    elif (
                        key
                        in (
                            "OFFSET(task_struct.tasks)",
                            "OFFSET(task_struct.pid)",
                            "OFFSET(task_struct.comm)",
                            "OFFSET(task_struct.real_parent)",
                            "OFFSET(task_struct.tgid)",
                        )
                        and 0 <= val <= 0x3FE0
                    ):
                        self._vmcoreinfo[key] = val
                    elif (
                        key == "SYMBOL(init_task)"
                        and min_kernel_va <= val <= 0xFFFFFFFFFFFFF000
                    ):
                        self._vmcoreinfo[key] = val
                return True
            pos = idx + 4
        return False

    def _extract_randomize_memory_bases(self) -> None:
        """Extract CONFIG_RANDOMIZE_MEMORY bases from VMCOREINFO or page-table probes."""
        self._page_offset_base = (
            0xFF11000000000000 if self._pml5_enabled else 0xFFFF888000000000
        )
        self._vmalloc_base = (
            0xFFA0000000000000 if self._pml5_enabled else 0xFFFFC90000000000
        )
        self._vmemmap_base = (
            0xFFD4000000000000 if self._pml5_enabled else 0xFFFFEA0000000000
        )

        parsed_fields: set[str] = set()
        min_kernel_va = 0xFF00000000000000 if self._pml5_enabled else 0xFFFF800000000000
        found_vmcore = False

        if self._dump_handle is not None:
            scan_limit = min(4 * 1024 * 1024, self._file_size)
            self._dump_handle.seek(0)
            header_buf = self._dump_handle.read(scan_limit)
            self._dump_handle.seek(0)
            found_vmcore = self._parse_vmcoreinfo_buffer(
                header_buf, min_kernel_va, parsed_fields
            )

        if (
            not found_vmcore
            and self._phys_map is not None
            and self._phys_map.format_name != "raw"
        ):
            phys_budget = 4 * 1024 * 1024
            for run_start, run_end, _file_off in self._phys_map.runs:
                if phys_budget <= 0:
                    break
                to_read = min(phys_budget, run_end - run_start)
                if to_read <= 0:
                    continue
                phys_buf = self._phys_map.read_phys(run_start, to_read)
                if phys_buf and self._parse_vmcoreinfo_buffer(
                    phys_buf, min_kernel_va, parsed_fields
                ):
                    break
                phys_budget -= to_read

        if "page_offset_base" not in parsed_fields:
            self._scan_page_offset_base()

        active_cr3 = (
            self._kernel_cr3
            if self._kpti_enabled and self._kernel_cr3
            else self._detected_cr3_phys
        )
        cr3_masked = active_cr3 & 0xFFFFFFFFFFFFF000

        if "vmalloc_base" not in parsed_fields:
            vmalloc_indices = range(320, 384) if self._pml5_enabled else range(402, 450)
            found_vmalloc = False
            for idx in vmalloc_indices:
                entry = self._read_phys_u64(cr3_masked + idx * 8)
                if (entry & 1) and (
                    self._phys_map is not None
                    and self._phys_map.has_phys_addr(entry & 0x000FFFFFFFFFF000)
                ):
                    self._vmalloc_base = (
                        (0xFF00000000000000 | (idx << 48))
                        if self._pml5_enabled
                        else (0xFFFF000000000000 | (idx << 39))
                    )
                    found_vmalloc = True
                    break
            if not found_vmalloc:
                logger.warning(
                    "vmalloc_base could not be determined; using default 0x%x",
                    self._vmalloc_base,
                )

        if "vmemmap_base" not in parsed_fields:
            vmemmap_indices = range(426, 448) if self._pml5_enabled else range(468, 476)
            found_vmemmap = False
            for idx in vmemmap_indices:
                entry = self._read_phys_u64(cr3_masked + idx * 8)
                if (entry & 1) and (
                    self._phys_map is not None
                    and self._phys_map.has_phys_addr(entry & 0x000FFFFFFFFFF000)
                ):
                    self._vmemmap_base = (
                        (0xFF00000000000000 | (idx << 48))
                        if self._pml5_enabled
                        else (0xFFFF000000000000 | (idx << 39))
                    )
                    found_vmemmap = True
                    break
            if not found_vmemmap:
                logger.warning(
                    "vmemmap_base could not be determined; using default 0x%x",
                    self._vmemmap_base,
                )

    def get_memory_layout(self) -> dict[str, int | bool]:
        """Return resolved virtual and physical memory layout parameters.

        Returns:
            Dictionary containing ``page_offset_base``, ``vmalloc_base``,
            ``vmemmap_base``, ``phys_base``, ``pml5_enabled``, and ``kpti_enabled``.

        """
        return {
            "page_offset_base": self._page_offset_base,
            "vmalloc_base": self._vmalloc_base,
            "vmemmap_base": self._vmemmap_base,
            "phys_base": self._phys_base,
            "pml5_enabled": self._pml5_enabled,
            "kpti_enabled": self._kpti_enabled,
        }

    def _detect_kpti(self) -> None:
        """Detect KPTI dual-PGD configuration."""
        if not self._kaslr_detected or self._phys_map is None:
            self._kpti_enabled = False
            logger.info("KPTI not detected")
            return

        user_cr3_phys = (
            self._detected_cr3_phys
            if self._detected_cr3_phys != 0
            else self._idt_hint_phys
        )
        if user_cr3_phys is None:
            self._kpti_enabled = False
            logger.info("KPTI not detected")
            return
        candidate_kernel_cr3 = user_cr3_phys + 0x1000
        if not self._phys_map.has_phys_addr(candidate_kernel_cr3 + 511 * 8):
            self._kpti_enabled = False
            logger.info("KPTI not detected")
            return

        entry = self._read_phys_u64(candidate_kernel_cr3 + 511 * 8)
        if entry & 1:
            addr = entry & 0x000FFFFFFFFFF000
            if self._phys_map.has_phys_addr(addr):
                self._kpti_enabled = True
                self._kernel_cr3 = candidate_kernel_cr3
                logger.info("KPTI dual-PGD detected (kernel CR3 phys = 0x%x)", self._kernel_cr3)
                return

        self._kpti_enabled = False
        logger.info("KPTI not detected")

    def _walk_pml4_with_pte(self, cr3: int, vaddr: int) -> tuple[Optional[int], int]:
        """Perform 4-level PML4 walk returning ``(resolved_phys, raw_leaf_pte)``."""
        if self._phys_map is None:
            return None, 0
        cr3_masked = cr3 & 0xFFFFFFFFFFFFF000

        pml4i = (vaddr >> 39) & 0x1FF
        pdpti = (vaddr >> 30) & 0x1FF
        pdi = (vaddr >> 21) & 0x1FF
        pti = (vaddr >> 12) & 0x1FF
        page_off = vaddr & 0xFFF

        # Level 1: PML4
        entry = self._read_phys_u64(cr3_masked + pml4i * 8)
        if not (entry & 1):
            return None, 0
        pdpt_phys = entry & 0x000FFFFFFFFFF000

        # Level 2: PDPT
        entry = self._read_phys_u64(pdpt_phys + pdpti * 8)
        if not (entry & 1):
            return None, 0
        pd_phys = entry & 0x000FFFFFFFFFF000

        # Level 3: PD
        entry = self._read_phys_u64(pd_phys + pdi * 8)
        if not (entry & 1):
            return None, 0
        if entry & (1 << 7):
            resolved = (entry & 0x000FFFFFFFE00000) + (vaddr & 0x1FFFFF)
            if not self._phys_map.has_phys_addr(resolved):
                return None, 0
            return resolved, 0
        pt_phys = entry & 0x000FFFFFFFFFF000

        # Level 4: PT (leaf)
        entry = self._read_phys_u64(pt_phys + pti * 8)
        if not (entry & 1):
            return (None, entry) if entry != 0 else (None, 0)
        page_phys = entry & 0x000FFFFFFFFFF000

        resolved = page_phys + page_off
        if not self._phys_map.has_phys_addr(resolved):
            return None, 0
        return resolved, 0

    def _walk_pml4(self, cr3: int, vaddr: int) -> Optional[int]:
        """Perform iterative 4-level PML4 page table walk.

        Args:
            cr3: Control Register 3 value (page directory base address).
            vaddr: Virtual address to translate.

        Returns:
            Resolved physical address, or None if translation fails or unmapped.

        """
        phys, _ = self._walk_pml4_with_pte(cr3, vaddr)
        return phys

    def _resolve_leaf_pte(self, cr3: int, vaddr: int) -> tuple[Optional[int], int]:
        """Walk PML5 or PML4 page tables and return ``(resolved_phys, raw_leaf_pte)``.

        Args:
            cr3: Control Register 3 value.
            vaddr: Virtual address to resolve.

        Returns:
            ``(resolved_phys, 0)`` if present, ``(None, raw_pt_entry)`` when a
            non-present Level-4 PT leaf entry is non-zero, or ``(None, 0)``
            when an upper directory entry is non-present.

        """
        if self._pml5_enabled:
            return self._walk_pml5_with_pte(cr3, vaddr)
        return self._walk_pml4_with_pte(cr3, vaddr)

    def read_virtual(self, namespace_id: str, virtual_address: int, length: int) -> bytes:
        """Read virtual memory bytes across pages using PML4/PML5 page walking.

        Args:
            namespace_id: CR3 hex string or 'GLOBAL_KERNEL'.
            virtual_address: Starting virtual address.
            length: Number of bytes to read.

        Returns:
            Bytes object of length bytes. Unmapped regions are zero-filled.

        Raises:
            PageFaultError: If no pages could be resolved.

        """
        if self._dump_handle is None or self._phys_map is None:
            raise PageFaultError("X86_64TranslationBackend is not initialized")

        # Check 1 — GLOBAL_KERNEL direct-map fast-path
        if (
            namespace_id == "GLOBAL_KERNEL"
            and virtual_address >= self._page_offset_base
            and self._phys_base != 0
        ):
            phys = virtual_address - self._page_offset_base + self._phys_base
            read_bytes = self._phys_map.read_phys(phys, length)
            if read_bytes is not None:
                return read_bytes

        try:
            cr3 = int(namespace_id, 16) if namespace_id.startswith("0x") else 0
        except ValueError:
            cr3 = 0

        # Check 3 — KPTI kernel-CR3 promotion or non-KPTI GLOBAL_KERNEL CR3 promotion
        if namespace_id == "GLOBAL_KERNEL":
            if self._kpti_enabled and self._kernel_cr3 != 0:
                cr3 = self._kernel_cr3
            elif cr3 == 0 and self._detected_cr3_phys != 0:
                cr3 = self._detected_cr3_phys

        result = bytearray()
        bytes_left = length
        curr_vaddr = virtual_address
        resolved_pages = 0
        total_pages = 0

        while bytes_left > 0:
            total_pages += 1
            page_off = curr_vaddr & 0xFFF
            chunk_len = min(bytes_left, 0x1000 - page_off)

            phys, raw_pte = self._resolve_leaf_pte(cr3, curr_vaddr)

            if phys is None:
                swap_bytes: Optional[bytes] = None
                if raw_pte != 0:
                    for swp_type, swp_offset in LinuxSwapReader.decode_x86_64_swap_pte_candidates(
                        raw_pte
                    ):
                        candidate: Optional[bytes] = None
                        if self._compressed_swap is not None:
                            candidate = self._compressed_swap.resolve_page(swp_type, swp_offset)
                        if candidate is None and self._swap_reader is not None:
                            candidate = self._swap_reader.read_swap_page(swp_type, swp_offset)
                        if candidate is not None and len(candidate) == 4096:
                            swap_bytes = candidate
                            break

                if swap_bytes is not None:
                    resolved_pages += 1
                    result.extend(swap_bytes[page_off : page_off + chunk_len])
                else:
                    result.extend(b"\x00" * chunk_len)
            else:
                read_bytes = self._phys_map.read_phys(phys, chunk_len)
                if read_bytes is not None:
                    resolved_pages += 1
                    result.extend(read_bytes)
                else:
                    result.extend(b"\x00" * chunk_len)

            curr_vaddr += chunk_len
            bytes_left -= chunk_len

        if resolved_pages == 0:
            raise PageFaultError(
                f"Page fault: 0 of {total_pages} pages resolved for vaddr 0x{virtual_address:x}"
            )

        return bytes(result)

    def close(self) -> None:
        """Close open swap reader resources if initialized."""
        if self._swap_reader is not None:
            self._swap_reader.close()
            self._swap_reader = None

    def enumerate_processes(self) -> list[tuple[str, str, int]]:
        """Enumerate active processes found in memory image.

        Returns:
            List containing placeholder tuple for global kernel context.

        """
        return [("GLOBAL_KERNEL", "unknown", 0)]

    def get_kernel_base(self) -> int:
        """Get calculated kernel virtual base address.

        Returns:
            Kernel base address integer.

        """
        return self._kernel_base

    def get_architecture_name(self) -> str:
        """Get architecture string identifier.

        Returns:
            String 'x86_64'.

        """
        return "x86_64"
