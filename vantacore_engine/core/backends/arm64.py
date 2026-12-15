"""ARM64 (AArch64) physical-to-virtual memory translation backend."""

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

_EM_AARCH64 = 183
_DTB_MAGIC = b"\xd0\x0d\xfe\xed"
_ARM64_IMAGE_MAGIC = b"ARM\x64"
_TCR_MARKER = b"VANTACORE_ARM64_TCR\x00"
_VALID_VA_BITS = {39, 42, 48, 52}
_TG1_TO_GRANULE = {
    0b10: 4096,
    0b01: 16384,
    0b11: 65536,
}
_PAGE_SHIFT_BY_GRANULE = {
    4096: 12,
    16384: 14,
    65536: 16,
}


class ARM64TranslationBackend(TranslationBackend):
    """Translation backend for AArch64 (ARM64) memory dumps across 4KB/16KB/64KB granules."""

    def __init__(self) -> None:
        """Initialize an uninitialized ARM64 translation backend instance."""
        self._dump_handle: Optional[BinaryIO] = None
        self._file_size: int = 0
        self._phys_map: Optional[PhysicalMemoryMap] = None
        self._vmcoreinfo: dict[str, int] = {}
        self._granule_size: int = 4096
        self._va_bits: int = 48
        self._ttbr0_phys: int = 0
        self._ttbr1_phys: int = 0
        self._kernel_base: int = 0xFFFF000000000000
        self._kaslr_slide: int = 0
        self._kpti_enabled: bool = False
        self._warned_unsupported_va_bits: bool = False
        self._swap_reader: Optional[LinuxSwapReader] = None
        self._compressed_swap: Optional[CompressedSwapResolver] = None

    def _ttbr_addr_mask(self) -> int:
        """Return TTBR physical address mask stripping ASID [63:48] and alignment bits."""
        return 0x0000FFFFFFFFFFFF & ~(self._granule_size - 1)

    def detect(self, dump_handle: BinaryIO) -> bool:
        """Detect whether the memory dump is an ARM64 (AArch64) image.

        Args:
            dump_handle: Open file-like handle to binary memory dump.

        Returns:
            True if the dump is an ELF64 AArch64 core dump or raw ARM64 image
            containing a valid DTB, Linux ARM64 Image header, or exception vector table.

        """
        dump_handle.seek(0, 2)
        file_size = dump_handle.tell()
        dump_handle.seek(0)
        data = dump_handle.read(64)
        dump_handle.seek(0)

        if len(data) >= 20 and data[:4] == b"\x7fELF":
            is_64bit = data[4] == 2
            is_le = data[5] == 1
            e_machine = struct.unpack_from("<H", data, 18)[0]
            return is_64bit and is_le and e_machine == _EM_AARCH64

        is_lime = PhysicalMemoryMap.is_lime_header(data)
        if not is_lime and file_size < 65536:
            return False

        if is_lime:
            phys_map = PhysicalMemoryMap(dump_handle, file_size)
            chunks = bytearray()
            budget = 4 * 1024 * 1024
            for run_start, run_end, _file_off in phys_map.runs:
                if budget <= 0:
                    break
                take = min(budget, run_end - run_start)
                if take > 0:
                    part = phys_map.read_phys(run_start, take)
                    if part:
                        chunks.extend(part)
                        budget -= len(part)
            buf = bytes(chunks)
            dump_handle.seek(0)
        else:
            scan_limit = min(4 * 1024 * 1024, file_size)
            dump_handle.seek(0)
            buf = dump_handle.read(scan_limit)
            dump_handle.seek(0)

        # (a) Flattened DTB header on 4KB boundary
        for offset in range(0, len(buf) - 40, 0x1000):
            if buf[offset : offset + 4] == _DTB_MAGIC:
                totalsize = struct.unpack_from(">I", buf, offset + 4)[0]
                version = struct.unpack_from(">I", buf, offset + 20)[0]
                if 40 <= totalsize <= 16 * 1024 * 1024 and version in (16, 17):
                    return True

        # (b) ARM64 Linux Image magic "ARM\x64" at offset + 0x38 on 2MB boundary
        for offset in range(0, len(buf) - 0x40, 2 * 1024 * 1024):
            if buf[offset + 0x38 : offset + 0x3C] == _ARM64_IMAGE_MAGIC:
                return True

        # (c) 2KB-aligned exception vector table with >= 8 unconditional A64 B instructions
        vec_limit = min(2 * 1024 * 1024, len(buf))
        for offset in range(0, vec_limit - 0x800 + 1, 0x800):
            b_count = 0
            for slot in range(16):
                insn = struct.unpack_from("<I", buf, offset + slot * 0x80)[0]
                if (insn >> 26) == 0b000101:
                    b_count += 1
            if b_count >= 8:
                return True

        return False

    def initialize(self, dump_handle: BinaryIO, swap_path: Optional[str] = None) -> None:
        """Initialize ARM64 translation state, TCR_EL1 config, KASLR, and KPTI.

        Args:
            dump_handle: Open file-like handle to binary memory dump.
            swap_path: Optional path to a Linux swap image.

        """
        self.close()
        self._dump_handle = dump_handle
        dump_handle.seek(0, 2)
        self._file_size = dump_handle.tell()
        dump_handle.seek(0)

        self._granule_size = 4096
        self._va_bits = 48
        self._ttbr0_phys = 0
        self._ttbr1_phys = 0
        self._kaslr_slide = 0
        self._kpti_enabled = False
        self._warned_unsupported_va_bits = False
        self._vmcoreinfo = {}
        self._phys_map = PhysicalMemoryMap(dump_handle, self._file_size)

        marker_found = self._scan_tcr_marker()
        if not marker_found:
            self._heuristic_ttbr_scan()

        self._kernel_base = (-(1 << self._va_bits)) & 0xFFFFFFFFFFFFFFFF
        self._scan_kaslr()
        self._detect_kpti()

        self._swap_reader = (
            LinuxSwapReader(swap_path, page_size=self._granule_size) if swap_path else None
        )
        self._compressed_swap = CompressedSwapResolver(dump_handle, self._file_size)

        logger.info(
            "Initialized ARM64TranslationBackend (format=%s, granule=%d, va_bits=%d, kernel_base=0x%x)",
            self._phys_map.format_name,
            self._granule_size,
            self._va_bits,
            self._kernel_base,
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

    def _read_phys_u64(self, phys_offset: int) -> int:
        """Read 8-byte unsigned little-endian integer from physical offset."""
        if self._phys_map is None:
            return 0
        return self._phys_map.read_phys_u64(phys_offset)

    def _scan_tcr_marker(self) -> bool:
        """Scan dump prefix for VANTACORE_ARM64_TCR marker and decode TCR/TTBR registers."""
        if self._dump_handle is None or self._phys_map is None:
            return False

        if self._phys_map.format_name != "raw" and self._phys_map.runs:
            run_start, run_end, _ = self._phys_map.runs[0]
            buf = self._phys_map.read_phys(run_start, min(1 * 1024 * 1024, run_end - run_start)) or b""
        else:
            scan_limit = min(1 * 1024 * 1024, self._file_size)
            self._dump_handle.seek(0)
            buf = self._dump_handle.read(scan_limit)
            self._dump_handle.seek(0)

        idx = buf.find(_TCR_MARKER)
        if idx == -1 or idx + len(_TCR_MARKER) + 24 > len(buf):
            return False

        tcr_el1, ttbr0_el1, ttbr1_el1 = struct.unpack_from(
            "<QQQ", buf, idx + len(_TCR_MARKER)
        )
        tg1 = (tcr_el1 >> 30) & 0x3
        self._granule_size = _TG1_TO_GRANULE.get(tg1, 4096)

        t1sz = (tcr_el1 >> 16) & 0x3F
        candidate_va_bits = 64 - t1sz
        self._va_bits = candidate_va_bits if candidate_va_bits in _VALID_VA_BITS else 48

        mask = self._ttbr_addr_mask()
        ttbr0_masked = ttbr0_el1 & mask
        ttbr1_masked = ttbr1_el1 & mask
        self._ttbr0_phys = ttbr0_masked if self._phys_map.has_phys_addr(ttbr0_masked) else 0
        self._ttbr1_phys = ttbr1_masked if self._phys_map.has_phys_addr(ttbr1_masked) else 0
        return True

    def _heuristic_ttbr_scan(self) -> None:
        """Heuristically locate candidate ARM64 TTBR0/TTBR1 page tables when TCR marker is absent."""
        if self._dump_handle is None or self._phys_map is None:
            return

        scan_limit = 4 * 1024 * 1024
        scanned = 0
        entries_per_page = self._granule_size // 8
        mask = self._ttbr_addr_mask()
        candidates: list[int] = []

        for run_start, run_end, _file_off in self._phys_map.runs:
            if scanned >= scan_limit or len(candidates) >= 2:
                break
            page_pa = ((run_start + self._granule_size - 1) // self._granule_size) * self._granule_size
            while page_pa + self._granule_size <= run_end and scanned < scan_limit:
                page_bytes = self._phys_map.read_phys(page_pa, self._granule_size)
                if not page_bytes:
                    break
                scanned += self._granule_size

                valid_tables = 0
                for idx in range(entries_per_page):
                    desc = struct.unpack_from("<Q", page_bytes, idx * 8)[0]
                    if (desc & 0x3) == 0x3:
                        target = desc & mask
                        if target != 0 and self._phys_map.has_phys_addr(target):
                            valid_tables += 1
                            break
                if valid_tables > 0:
                    candidates.append(page_pa)
                    if len(candidates) >= 2:
                        break
                page_pa += self._granule_size

        if candidates:
            self._ttbr0_phys = candidates[0]
            if len(candidates) > 1:
                self._ttbr1_phys = candidates[1]
            logger.info(
                "ARM64 heuristic TTBR scan: ttbr0=0x%x ttbr1=0x%x (granule=4096, va_bits=48)",
                self._ttbr0_phys,
                self._ttbr1_phys,
            )
        else:
            logger.warning(
                "ARM64 heuristic TTBR scan found no table descriptors; defaulting to granule=4096, va_bits=48"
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

    def _parse_vmcoreinfo_buf(self, buf: bytes) -> bool:
        """Parse VMCOREINFO lines for KERNELOFFSET, task_struct offsets, and init_task."""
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
                    if key == "KERNELOFFSET":
                        token = raw_val.strip()
                        try:
                            slide = int(token, 16)
                        except ValueError:
                            continue
                        if 0 <= slide <= 0x10000000000 and (slide & 0xFFF) == 0:
                            self._kaslr_slide = slide
                            self._kernel_base = (self._kernel_base + slide) & 0xFFFFFFFFFFFFFFFF
                        continue
                    val = self._parse_vmcoreinfo_int(raw_val)
                    if val is None:
                        continue
                    if (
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
                        and self._kernel_base <= val <= 0xFFFFFFFFFFFFF000
                    ):
                        self._vmcoreinfo[key] = val
                return True
            pos = idx + 4
        return False

    def _scan_kaslr(self) -> None:
        """Check ELF VMCOREINFO KERNELOFFSET= or ARM64 Image header for KASLR slide."""
        if self._dump_handle is None:
            return

        scan_limit = min(4 * 1024 * 1024, self._file_size)
        self._dump_handle.seek(0)
        buf = self._dump_handle.read(scan_limit)
        self._dump_handle.seek(0)

        found_vmcore = self._parse_vmcoreinfo_buf(buf)
        if (
            not found_vmcore
            and self._phys_map is not None
            and self._phys_map.format_name != "raw"
        ):
            budget = 4 * 1024 * 1024
            for run_start, run_end, _file_off in self._phys_map.runs:
                if budget <= 0:
                    break
                take = min(budget, run_end - run_start)
                if take <= 0:
                    continue
                phys_buf = self._phys_map.read_phys(run_start, take)
                if phys_buf and self._parse_vmcoreinfo_buf(phys_buf):
                    found_vmcore = True
                    break
                budget -= take

        if self._kaslr_slide != 0:
            return

        for offset in range(0, len(buf) - 0x40, 2 * 1024 * 1024):
            if buf[offset + 0x38 : offset + 0x3C] == _ARM64_IMAGE_MAGIC:
                text_offset = struct.unpack_from("<Q", buf, offset + 0x08)[0]
                if 0 < text_offset <= 0x40000000 and (text_offset & 0xFFF) == 0:
                    self._kaslr_slide = text_offset
                    self._kernel_base = (self._kernel_base + text_offset) & 0xFFFFFFFFFFFFFFFF
                return

    def _detect_kpti(self) -> None:
        """Detect ARM64 KPTI dual-PGD layout when TTBR1 is adjacent to TTBR0."""
        if self._ttbr1_phys != 0 or self._ttbr0_phys == 0 or self._phys_map is None:
            self._kpti_enabled = False
            return

        candidate = self._ttbr0_phys + self._granule_size
        page_bytes = self._phys_map.read_phys(candidate, self._granule_size)
        if not page_bytes or len(page_bytes) < self._granule_size:
            self._kpti_enabled = False
            return

        mask = self._ttbr_addr_mask()
        entries_per_page = self._granule_size // 8
        for idx in range(entries_per_page):
            desc = struct.unpack_from("<Q", page_bytes, idx * 8)[0]
            if (desc & 0x3) == 0x3:
                target = desc & mask
                if self._phys_map.has_phys_addr(target):
                    self._kpti_enabled = True
                    self._ttbr1_phys = candidate
                    logger.info("ARM64 KPTI detected (ttbr1_phys=0x%x)", self._ttbr1_phys)
                    return

        self._kpti_enabled = False

    def _walk_arm64_with_pte(self, ttbr_phys: int, vaddr: int) -> tuple[Optional[int], int]:
        """Walk ARM64 translation tables iteratively and return ``(phys_addr, raw_leaf_pte)``."""
        if self._phys_map is None or ttbr_phys == 0 or not self._phys_map.has_phys_addr(ttbr_phys):
            return None, 0
        if vaddr < 0 or vaddr >= (1 << 64):
            return None, 0

        is_kernel = bool(vaddr & (1 << 55))
        untagged = (vaddr | 0xFF00000000000000) if is_kernel else (vaddr & 0x00FFFFFFFFFFFFFF)

        if self._va_bits < 56:
            sign_width = 56 - self._va_bits
            sign_mask = ((1 << sign_width) - 1) << self._va_bits
            expected_sign = sign_mask if is_kernel else 0
            if (untagged & sign_mask) != expected_sign:
                return None, 0

        granule = self._granule_size
        page_shift = _PAGE_SHIFT_BY_GRANULE[granule]
        stride = page_shift - 3
        addr_mask = 0x0000FFFFFFFFFFFF & ~(granule - 1)

        if page_shift + stride * 4 < self._va_bits:
            if not self._warned_unsupported_va_bits:
                logger.warning(
                    "ARM64TranslationBackend: granule=%d with va_bits=%d requires non-LPA2 5-level paging, which is unsupported.",
                    granule,
                    self._va_bits,
                )
                self._warned_unsupported_va_bits = True
            return None, 0

        start_level = 0
        for level_cand in (3, 2, 1, 0):
            if page_shift + stride * (4 - level_cand) >= self._va_bits:
                start_level = level_cand
                break

        table_pa = ttbr_phys & addr_mask
        for level in range(start_level, 4):
            shift = page_shift + stride * (3 - level)
            if level == start_level:
                idx_bits = max(1, self._va_bits - shift)
                idx_mask = (1 << min(idx_bits, stride)) - 1
            else:
                idx_mask = (1 << stride) - 1

            idx = (untagged >> shift) & idx_mask
            desc = self._read_phys_u64(table_pa + idx * 8)
            desc_type = desc & 0x3

            if level == 3:
                if desc_type == 0x3:
                    pa = (desc & addr_mask) + (untagged & (granule - 1))
                    return (pa, 0) if self._phys_map.has_phys_addr(pa) else (None, 0)
                if desc_type == 0x1:
                    # ARMv8 L3 0b01 descriptor is reserved/invalid
                    return None, 0
                if (desc & 0x1) == 0:
                    return (None, desc) if desc != 0 else (None, 0)
                return None, 0

            # Non-leaf level (< 3)
            if desc_type == 0x3:
                next_pa = desc & addr_mask
                if not self._phys_map.has_phys_addr(next_pa):
                    return None, 0
                table_pa = next_pa
            elif desc_type == 0x1:
                valid_block = (
                    level in (1, 2) if granule == 4096 else level == 2
                )
                if not valid_block:
                    return None, 0
                block_shift = page_shift + stride * (3 - level)
                block_size = 1 << block_shift
                pa = (desc & 0x0000FFFFFFFFFFFF & ~(block_size - 1)) + (
                    untagged & (block_size - 1)
                )
                return (pa, 0) if self._phys_map.has_phys_addr(pa) else (None, 0)
            else:
                return None, 0

        return None, 0

    def read_virtual(self, namespace_id: str, virtual_address: int, length: int) -> bytes:
        """Read virtual memory bytes across ARM64 translation granules.

        Args:
            namespace_id: TTBR0 hex string for user context or ``'GLOBAL_KERNEL'``.
            virtual_address: Starting 64-bit virtual address (with optional TBI tag).
            length: Number of bytes to read.

        Returns:
            Bytes object of exact length ``length``. Unresolvable pages are zero-filled.

        Raises:
            PageFaultError: If the backend is uninitialized or zero pages resolved.

        """
        if self._dump_handle is None or self._phys_map is None:
            raise PageFaultError("ARM64TranslationBackend is not initialized")
        if length <= 0:
            return b""

        granule = self._granule_size
        mask = self._ttbr_addr_mask()
        user_ttbr = self._ttbr0_phys
        if namespace_id != "GLOBAL_KERNEL" and namespace_id.startswith("0x"):
            try:
                user_ttbr = int(namespace_id, 16) & mask
            except ValueError:
                user_ttbr = self._ttbr0_phys

        result = bytearray()
        bytes_left = length
        curr_vaddr = virtual_address
        resolved_pages = 0
        total_pages = 0

        while bytes_left > 0:
            total_pages += 1
            page_off = curr_vaddr & (granule - 1)
            chunk_len = min(bytes_left, granule - page_off)

            if namespace_id == "GLOBAL_KERNEL" or (curr_vaddr & (1 << 55)) != 0:
                active_ttbr = self._ttbr1_phys
            else:
                active_ttbr = user_ttbr

            phys, raw_pte = self._walk_arm64_with_pte(active_ttbr, curr_vaddr)
            if phys is None:
                swap_bytes: Optional[bytes] = None
                if raw_pte != 0:
                    for swp_type, swp_offset in LinuxSwapReader.decode_arm64_swap_pte_candidates(
                        raw_pte
                    ):
                        cand: Optional[bytes] = None
                        if self._compressed_swap is not None:
                            cand = self._compressed_swap.resolve_page(swp_type, swp_offset)
                        if cand is None and self._swap_reader is not None:
                            cand = self._swap_reader.read_swap_page(swp_type, swp_offset)
                        if cand is not None and len(cand) == granule:
                            swap_bytes = cand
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

    def get_translation_config(self) -> dict[str, int | bool]:
        """Return resolved ARM64 translation parameters.

        Returns:
            Dictionary with ``granule_size``, ``va_bits``, ``ttbr0_phys``,
            ``ttbr1_phys``, ``kernel_base``, ``kaslr_slide``, and ``kpti_enabled``.

        """
        return {
            "granule_size": self._granule_size,
            "va_bits": self._va_bits,
            "ttbr0_phys": self._ttbr0_phys,
            "ttbr1_phys": self._ttbr1_phys,
            "kernel_base": self._kernel_base,
            "kaslr_slide": self._kaslr_slide,
            "kpti_enabled": self._kpti_enabled,
        }

    def enumerate_processes(self) -> list[tuple[str, str, int]]:
        """Enumerate active process address spaces in ARM64 context.

        Returns:
            List containing placeholder tuple for global kernel context.

        """
        return [("GLOBAL_KERNEL", "unknown", 0)]

    def get_kernel_base(self) -> int:
        """Get calculated ARM64 kernel virtual base address.

        Returns:
            Kernel virtual base address integer.

        """
        return self._kernel_base

    def get_architecture_name(self) -> str:
        """Get target architecture identifier.

        Returns:
            String ``'arm64'``.

        """
        return "arm64"

    def close(self) -> None:
        """Close open swap reader resources if initialized."""
        if self._swap_reader is not None:
            self._swap_reader.close()
            self._swap_reader = None
