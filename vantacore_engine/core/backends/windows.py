"""Windows x64 physical-to-virtual translation backend and pagefile reader."""

import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import (
    PageFaultError,
    TranslationBackend,
)
from vantacore_engine.extractors.windows.layouts import select_windows_layout

logger = logging.getLogger(__name__)

_PAGEDU64_MAGIC = b"PAGEDU64"
_KDBG_MAGIC = b"KDBG"
_MAX_CRASH_RUNS = 128
_SCAN_LIMIT = 16 * 1024 * 1024
_CHUNK_SIZE = 65536
_CHUNK_OVERLAP = 64
_POOL_SCAN_CHUNK = 65536


class WindowsPagefileReader:
    """Reader for Windows ``pagefile.sys`` swap page images."""

    def __init__(self, pagefile_path: str | Path, page_size: int = 4096) -> None:
        """Open a Windows pagefile image for random-access page reads.

        Args:
            pagefile_path: Path to ``pagefile.sys``.
            page_size: Page size in bytes (default ``4096``).

        """
        self._page_size = page_size
        self._fh: Optional[BinaryIO] = None
        self._pagefile_size: int = 0
        self._available: bool = False

        try:
            fh = open(pagefile_path, "rb")
        except OSError as exc:
            logger.warning("WindowsPagefileReader: unable to open pagefile: %s", exc)
            return

        try:
            fh.seek(0, 2)
            pf_size = fh.tell()
            if pf_size < page_size:
                logger.warning(
                    "WindowsPagefileReader: pagefile too small (%d bytes < %d)",
                    pf_size,
                    page_size,
                )
                fh.close()
                return
            self._fh = fh
            self._pagefile_size = pf_size
            self._available = True
        except OSError as exc:
            logger.warning("WindowsPagefileReader: I/O error inspecting pagefile: %s", exc)
            fh.close()

    def close(self) -> None:
        """Close the open pagefile handle if active."""
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
                self._available = False

    def read_page(self, pagefile_num: int, pagefile_offset: int) -> Optional[bytes]:
        """Read a single 4 KB page from the pagefile at ``pagefile_offset``.

        Args:
            pagefile_num: Pagefile index from software PTE (``0..15``).
            pagefile_offset: Page index within the pagefile (must be ``> 0``).

        Returns:
            Page bytes of length ``page_size`` if valid and in bounds, else ``None``.

        """
        del pagefile_num
        if not self._available or self._fh is None or pagefile_offset <= 0:
            return None

        byte_offset = pagefile_offset * self._page_size
        if byte_offset + self._page_size > self._pagefile_size:
            return None

        self._fh.seek(byte_offset)
        data = self._fh.read(self._page_size)
        if len(data) != self._page_size:
            return None
        return data


class WindowsTranslationBackend(TranslationBackend):
    """Translation backend for Windows x64 raw DRAM and PAGEDU64 crash dumps."""

    def __init__(self) -> None:
        """Initialize an uninitialized Windows x64 translation backend."""
        self._dump_handle: Optional[BinaryIO] = None
        self._file_size: int = 0
        self._is_crashdump: bool = False
        self._runs: list[tuple[int, int, int]] = []
        self._max_gpa: int = 0
        self._kernel_base: int = 0xFFFFF80000000000
        self._system_dtb: int = 0
        self._kva_shadow_enabled: bool = False
        self._os_build: int = 19045
        self.ps_loaded_module_list: int = 0
        self.ps_active_process_head: int = 0
        self.kdbg_phys: int = 0
        self._pagefile_reader: Optional[WindowsPagefileReader] = None
        self._cached_processes: list[dict] = []
        self._cached_vads: list[dict] = []

    def detect(self, dump_handle: BinaryIO) -> bool:
        """Detect whether the memory dump is a Windows x64 image or crash dump.

        Args:
            dump_handle: Open file-like handle to binary memory dump.

        Returns:
            True when ``WindowsDetector`` confidence is at least ``0.60``.

        """
        from vantacore_engine.core.backends.appliances.windows_os import WindowsDetector

        dump_handle.seek(0, 2)
        file_size = dump_handle.tell()
        dump_handle.seek(0)
        score = WindowsDetector().detect(dump_handle, file_size)
        dump_handle.seek(0)
        return score >= 0.60

    def initialize(
        self,
        dump_handle: BinaryIO,
        swap_path: Optional[str] = None,
        pagefile_path: Optional[str] = None,
    ) -> None:
        """Initialize physical run mapping, KDBG metadata, KVA Shadow, and pagefile reader.

        Args:
            dump_handle: Open file-like handle to binary memory dump.
            swap_path: Optional swap/pagefile path fallback.
            pagefile_path: Preferred path to Windows ``pagefile.sys``.

        """
        self.close()
        self._dump_handle = dump_handle
        dump_handle.seek(0, 2)
        self._file_size = dump_handle.tell()
        dump_handle.seek(0)

        self._is_crashdump = False
        self._runs = []
        self._max_gpa = 0
        self._kernel_base = 0xFFFFF80000000000
        self._system_dtb = 0
        self._kva_shadow_enabled = False
        self._os_build = 19045
        self.ps_loaded_module_list = 0
        self.ps_active_process_head = 0
        self.kdbg_phys = 0
        self._cached_processes = []
        self._cached_vads = []

        effective_pf = pagefile_path or swap_path
        self._pagefile_reader = WindowsPagefileReader(effective_pf) if effective_pf else None

        self._parse_dump_runs()
        self._scan_kdbg()
        self._detect_kva_shadow()

        logger.info(
            "Initialized WindowsTranslationBackend (crashdump=%s, runs=%d, kernel_base=0x%x, dtb=0x%x)",
            self._is_crashdump,
            len(self._runs),
            self._kernel_base,
            self._system_dtb,
        )

    def _parse_dump_runs(self) -> None:
        """Parse PAGEDU64 physical memory runs or establish identity run for raw DRAM."""
        if self._dump_handle is None:
            return

        self._dump_handle.seek(0)
        hdr = self._dump_handle.read(min(0x2000, self._file_size))
        self._dump_handle.seek(0)

        if len(hdr) >= 0x2000 and hdr[:8] == _PAGEDU64_MAGIC:
            self._is_crashdump = True
            _major_ver, minor_ver = struct.unpack_from("<II", hdr, 0x08)
            if 10240 <= minor_ver <= 99999:
                self._os_build = minor_ver
            dtb = struct.unpack_from("<Q", hdr, 0x10)[0]
            num_runs, _pad, _num_pages = struct.unpack_from("<IIQ", hdr, 0x88)
            capped_runs = min(num_runs, _MAX_CRASH_RUNS)

            file_cursor = 0x2000
            for idx in range(capped_runs):
                entry_off = 0x98 + idx * 16
                if entry_off + 16 > len(hdr):
                    break
                base_page, page_count = struct.unpack_from("<QQ", hdr, entry_off)
                if (
                    page_count == 0
                    or base_page >= (1 << 52)
                    or page_count >= (1 << 52)
                    or base_page + page_count >= (1 << 52)
                ):
                    continue
                byte_len = page_count * 4096
                if byte_len > self._file_size - file_cursor:
                    avail_pages = max(0, (self._file_size - file_cursor) // 4096)
                    if avail_pages > 0:
                        gpa_start = base_page * 4096
                        gpa_end = (base_page + avail_pages) * 4096
                        self._runs.append((gpa_start, gpa_end, file_cursor))
                        file_cursor += avail_pages * 4096
                        if gpa_end > self._max_gpa:
                            self._max_gpa = gpa_end
                    logger.warning(
                        "Truncated PAGEDU64 dump at run %d: requested %d pages, %d pages available in file.",
                        idx,
                        page_count,
                        avail_pages,
                    )
                    break

                gpa_start = base_page * 4096
                gpa_end = (base_page + page_count) * 4096
                self._runs.append((gpa_start, gpa_end, file_cursor))
                file_cursor += byte_len
                if gpa_end > self._max_gpa:
                    self._max_gpa = gpa_end

            if dtb != 0:
                self._system_dtb = dtb & 0xFFFFFFFFFFFFF000
            return

        self._is_crashdump = False
        self._runs = [(0, self._file_size, 0)]
        self._max_gpa = self._file_size

    def read_phys(self, gpa: int, length: int) -> Optional[bytes]:
        """Read ``length`` bytes starting at guest physical address ``gpa`` via run mapping.

        Args:
            gpa: Guest physical byte address.
            length: Number of bytes to read.

        Returns:
            Read bytes of exact length ``length``, or ``None`` if ``gpa`` is out of bounds.

        """
        if self._dump_handle is None or gpa < 0 or length <= 0:
            return None

        for run_start, run_end, file_off in self._runs:
            if run_start <= gpa and gpa + length <= run_end:
                self._dump_handle.seek(file_off + (gpa - run_start))
                data = self._dump_handle.read(length)
                return data if len(data) == length else None

        # Multi-run / partial overlap path
        out = bytearray()
        cursor = gpa
        remaining = length
        any_mapped = False
        while remaining > 0:
            matched = False
            for run_start, run_end, file_off in self._runs:
                if run_start <= cursor < run_end:
                    take = min(remaining, run_end - cursor)
                    self._dump_handle.seek(file_off + (cursor - run_start))
                    chunk = self._dump_handle.read(take)
                    if len(chunk) != take:
                        return None
                    out.extend(chunk)
                    any_mapped = True
                    cursor += take
                    remaining -= take
                    matched = True
                    break
            if not matched:
                next_starts = [rs for rs, _re, _fo in self._runs if rs > cursor]
                gap = min(remaining, min(next_starts) - cursor) if next_starts else remaining
                out.extend(b"\x00" * gap)
                cursor += gap
                remaining -= gap

        return bytes(out) if any_mapped else None

    def _read_phys_u64(self, gpa: int) -> int:
        """Read 8-byte unsigned little-endian integer from guest physical address."""
        buf = self.read_phys(gpa, 8)
        if buf is None or len(buf) < 8:
            return 0
        return struct.unpack("<Q", buf)[0]

    def _scan_kdbg(self) -> None:
        """Scan physical runs (up to 16 MB) for _KDDEBUGGER_DATA64 header."""
        scanned_bytes = 0
        for run_start, run_end, _file_off in self._runs:
            if scanned_bytes >= _SCAN_LIMIT:
                break
            pos = run_start
            while pos < run_end and scanned_bytes < _SCAN_LIMIT:
                to_read = min(4 * 1024 * 1024, run_end - pos, _SCAN_LIMIT - scanned_bytes)
                chunk = self.read_phys(pos, to_read)
                if not chunk:
                    break
                scanned_bytes += len(chunk)

                search_idx = 0
                while search_idx < len(chunk):
                    hit = chunk.find(_KDBG_MAGIC, search_idx)
                    if hit == -1:
                        break
                    if hit >= 0x10:
                        kdbg_gpa = pos + hit - 0x10
                        kdbg_hdr = self.read_phys(kdbg_gpa, 0x60)
                        if kdbg_hdr is not None and len(kdbg_hdr) == 0x60:
                            size = struct.unpack_from("<I", kdbg_hdr, 0x14)[0]
                            kern_base = struct.unpack_from("<Q", kdbg_hdr, 0x18)[0]
                            if 0x290 <= size <= 0x600 and kern_base >= 0xFFFFF80000000000:
                                self._kernel_base = kern_base
                                self.ps_loaded_module_list = struct.unpack_from(
                                    "<Q", kdbg_hdr, 0x48
                                )[0]
                                self.ps_active_process_head = struct.unpack_from(
                                    "<Q", kdbg_hdr, 0x50
                                )[0]
                                opt_dtb = struct.unpack_from("<Q", kdbg_hdr, 0x58)[0]
                                if opt_dtb != 0 and (opt_dtb & 0xFFFFFFFFFFFFF000) < self._max_gpa:
                                    self._system_dtb = opt_dtb & 0xFFFFFFFFFFFFF000
                                self.kdbg_phys = kdbg_gpa
                                return
                    search_idx = hit + 4

                if len(chunk) == 4 * 1024 * 1024 and pos + len(chunk) < run_end:
                    pos += len(chunk) - _CHUNK_OVERLAP
                else:
                    pos += len(chunk)

    def _detect_kva_shadow(self) -> None:
        """Detect KVA Shadow (Meltdown mitigation) via UserDirectoryTableBase on EPROCESS."""
        layout = select_windows_layout(self._os_build if self._os_build > 0 else 19045)
        min_size = max(layout.eprocess_pid + 8, layout.kprocess_user_dtb + 8)
        udtb_offsets = tuple(dict.fromkeys((layout.kprocess_user_dtb, 0x280, 0x388)))

        hits = self.scan_pool_tags({b"Proc"}, max_hops=1024)
        for payload_gpa, _tag, body_size in hits:
            for obj_off in (0x00, 0x30):
                if body_size - obj_off < min_size:
                    continue
                eproc_gpa = payload_gpa + obj_off
                dtb = self._read_phys_u64(eproc_gpa + 0x28) & 0xFFFFFFFFFFFFF000
                if dtb == 0 or dtb >= self._max_gpa:
                    continue
                if self._system_dtb == 0:
                    pid = self._read_phys_u64(eproc_gpa + layout.eprocess_pid)
                    if pid != 4 and not self._is_crashdump and layout.eprocess_pid != 0x2E0:
                        pid = self._read_phys_u64(eproc_gpa + 0x2E0)
                    if pid == 4:
                        self._system_dtb = dtb
                if not self._kva_shadow_enabled:
                    for udtb_off in udtb_offsets:
                        udtb = self._read_phys_u64(eproc_gpa + udtb_off) & 0xFFFFFFFFFFFFF000
                        if udtb != 0 and udtb != dtb and udtb < self._max_gpa:
                            self._kva_shadow_enabled = True
                            break
                if self._kva_shadow_enabled and self._system_dtb != 0:
                    return

    def _walk_x64_with_pte(self, dtb: int, vaddr: int) -> tuple[Optional[int], int]:
        """Walk 4-level Windows x64 PML4 tables returning ``(gpa, raw_leaf_pte)``."""
        dtb_masked = dtb & 0xFFFFFFFFFFFFF000
        if dtb_masked == 0 or dtb_masked >= self._max_gpa:
            return None, 0

        pml4i = (vaddr >> 39) & 0x1FF
        pdpti = (vaddr >> 30) & 0x1FF
        pdi = (vaddr >> 21) & 0x1FF
        pti = (vaddr >> 12) & 0x1FF
        page_off = vaddr & 0xFFF

        # L1: PML4
        entry = self._read_phys_u64(dtb_masked + pml4i * 8)
        if not (entry & 1):
            return None, 0
        pdpt_gpa = entry & 0x000FFFFFFFFFF000

        # L2: PDPT (1 GB PS bit 7)
        entry = self._read_phys_u64(pdpt_gpa + pdpti * 8)
        if not (entry & 1):
            return None, 0
        if entry & (1 << 7):
            gpa = (entry & 0x000FFFFFC0000000) + (vaddr & 0x3FFFFFFF)
            return (gpa, 0) if self.read_phys(gpa, 1) is not None else (None, 0)
        pd_gpa = entry & 0x000FFFFFFFFFF000

        # L3: PD (2 MB PS bit 7)
        entry = self._read_phys_u64(pd_gpa + pdi * 8)
        if not (entry & 1):
            return None, 0
        if entry & (1 << 7):
            gpa = (entry & 0x000FFFFFFFE00000) + (vaddr & 0x1FFFFF)
            return (gpa, 0) if self.read_phys(gpa, 1) is not None else (None, 0)
        pt_gpa = entry & 0x000FFFFFFFFFF000

        # L4: PT leaf (bit 7 is PAT, NEVER large page)
        entry = self._read_phys_u64(pt_gpa + pti * 8)
        if not (entry & 1):
            return (None, entry) if entry != 0 else (None, 0)

        gpa = (entry & 0x000FFFFFFFFFF000) + page_off
        return (gpa, 0) if self.read_phys(gpa, 1) is not None else (None, 0)

    def read_virtual(self, namespace_id: str, virtual_address: int, length: int) -> bytes:
        """Read virtual memory bytes across Windows x64 pages, Transition PTEs, and pagefile.

        Args:
            namespace_id: Process DTB hex string or ``'GLOBAL_KERNEL'``.
            virtual_address: Starting virtual address.
            length: Number of bytes to read.

        Returns:
            Bytes object of exact length ``length``. Unresolvable pages are zero-filled.

        Raises:
            PageFaultError: If the backend is uninitialized or zero pages resolved.

        """
        if self._dump_handle is None:
            raise PageFaultError("WindowsTranslationBackend is not initialized")
        if length <= 0:
            return b""

        try:
            proc_dtb = int(namespace_id, 16) if namespace_id.startswith("0x") else 0
        except ValueError:
            proc_dtb = 0
        proc_dtb &= 0xFFFFFFFFFFFFF000

        result = bytearray()
        bytes_left = length
        curr_vaddr = virtual_address
        resolved_pages = 0
        total_pages = 0

        while bytes_left > 0:
            total_pages += 1
            page_off = curr_vaddr & 0xFFF
            chunk_len = min(bytes_left, 0x1000 - page_off)

            if (
                namespace_id == "GLOBAL_KERNEL" or curr_vaddr >= 0xFFFF800000000000
            ) and self._system_dtb != 0:
                active_dtb = self._system_dtb & 0xFFFFFFFFFFFFF000
            else:
                active_dtb = proc_dtb if proc_dtb != 0 else (self._system_dtb & 0xFFFFFFFFFFFFF000)

            gpa, raw_pte = self._walk_x64_with_pte(active_dtb, curr_vaddr)
            if gpa is not None:
                data = self.read_phys(gpa, chunk_len)
                if data is not None:
                    resolved_pages += 1
                    result.extend(data)
                else:
                    result.extend(b"\x00" * chunk_len)
            elif raw_pte != 0:
                if (raw_pte & (1 << 10)) != 0:
                    # Prototype PTE -> zero-fill
                    result.extend(b"\x00" * chunk_len)
                elif (raw_pte & (1 << 11)) != 0:
                    # Transition PTE -> physical RAM PFN
                    trans_gpa = ((raw_pte >> 12) & 0xFFFFFFFFF) * 4096 + page_off
                    trans_data = self.read_phys(trans_gpa, chunk_len)
                    if trans_data is not None:
                        resolved_pages += 1
                        result.extend(trans_data)
                    else:
                        result.extend(b"\x00" * chunk_len)
                else:
                    # Software PTE -> pagefile.sys if PageFileHigh > 0, else DemandZero
                    pf_num = (raw_pte >> 1) & 0xF
                    pf_high = (raw_pte >> 32) & 0xFFFFFFFF
                    if pf_high > 0 and self._pagefile_reader is not None:
                        pf_page = self._pagefile_reader.read_page(pf_num, pf_high)
                        if pf_page is not None:
                            resolved_pages += 1
                            result.extend(pf_page[page_off : page_off + chunk_len])
                        else:
                            result.extend(b"\x00" * chunk_len)
                    else:
                        result.extend(b"\x00" * chunk_len)
            else:
                result.extend(b"\x00" * chunk_len)

            curr_vaddr += chunk_len
            bytes_left -= chunk_len

        if resolved_pages == 0:
            raise PageFaultError(
                f"Page fault: 0 of {total_pages} pages resolved for vaddr 0x{virtual_address:x}"
            )

        return bytes(result)

    def scan_pool_tags(
        self, tags: set[bytes], max_hops: int = 500_000
    ) -> list[tuple[int, bytes, int]]:
        """Scan physical memory runs for 16-byte aligned Windows ``_POOL_HEADER`` blocks.

        Args:
            tags: Set of 4-byte normalized pool tags to match (e.g., ``{b"Proc", b"TcpE"}``).
            max_hops: Maximum chunk/hit iterations before truncating.

        Returns:
            List of tuples ``(payload_gpa, norm_tag, payload_bytes)``.

        """
        if self._dump_handle is None or not tags:
            return []

        hits: list[tuple[int, bytes, int]] = []
        seen_gpas: set[int] = set()
        hops = 0

        for run_start, run_end, _file_off in self._runs:
            pos = run_start
            while pos < run_end:
                if hops >= max_hops:
                    logger.warning("WindowsTranslationBackend.scan_pool_tags hit hop cap %d", max_hops)
                    return hits

                to_read = min(_POOL_SCAN_CHUNK, run_end - pos)
                chunk = self.read_phys(pos, to_read)
                if not chunk:
                    break
                hops += 1

                limit = len(chunk) - 16
                for off in range(0, max(0, limit + 1), 16):
                    pool_type = chunk[off + 3]
                    if pool_type == 0:
                        continue
                    block_size = chunk[off + 2] * 16
                    if block_size < 32:
                        continue
                    raw_tag = chunk[off + 4 : off + 8]
                    norm_tag = raw_tag[:3] + bytes([raw_tag[3] & 0x7F])
                    if norm_tag in tags:
                        hdr_gpa = pos + off
                        if hdr_gpa not in seen_gpas:
                            seen_gpas.add(hdr_gpa)
                            hits.append((hdr_gpa + 16, norm_tag, block_size - 16))

                if len(chunk) == _POOL_SCAN_CHUNK and pos + len(chunk) < run_end:
                    pos += len(chunk) - _CHUNK_OVERLAP
                else:
                    pos += len(chunk)

        return hits

    def cache_processes(self, procs: list[dict]) -> None:
        """Store extracted process metadata in backend DAG context cache."""
        self._cached_processes = list(procs)

    def get_cached_processes(self) -> list[dict]:
        """Return cached process metadata from prior ``windows/process`` extraction."""
        return list(self._cached_processes)

    def cache_vads(self, vads: list[dict]) -> None:
        """Store extracted VAD metadata in backend DAG context cache."""
        self._cached_vads = list(vads)

    def get_cached_vads(self) -> list[dict]:
        """Return cached VAD metadata from prior ``windows/vad`` extraction."""
        return list(self._cached_vads)

    def enumerate_processes(self) -> list[tuple[str, str, int]]:
        """Enumerate cached processes or return global kernel context."""
        if self._cached_processes:
            return [
                (str(p.get("dtb", "GLOBAL_KERNEL")), str(p.get("name", "unknown")), int(p.get("pid", 0)))
                for p in self._cached_processes
            ]
        return [("GLOBAL_KERNEL", "unknown", 0)]

    def get_kernel_base(self) -> int:
        """Get calculated Windows kernel virtual base address."""
        return self._kernel_base

    def get_architecture_name(self) -> str:
        """Get target architecture identifier string."""
        return "windows_x86_64"

    def close(self) -> None:
        """Close open pagefile reader resources if initialized."""
        if self._pagefile_reader is not None:
            self._pagefile_reader.close()
            self._pagefile_reader = None
