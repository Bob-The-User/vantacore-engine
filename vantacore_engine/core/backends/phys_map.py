"""Physical memory run mapper for LiME/AVML, ELF64 PT_LOAD, and raw DRAM images."""

import logging
import struct
from typing import BinaryIO, Optional

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

logger = logging.getLogger(__name__)

_LIME_MAGIC = 0x4C694D45  # "EMiL" little-endian
_LIME_HDR_SIZE = 32
_MAX_RUNS = 4096
_MAX_PHYS_ADDR = 1 << 52


class PhysicalMemoryMap:
    """Maps guest/system physical addresses to file offsets across dump formats.

    Supports LiME/AVML multi-range captures (``"lime"``), ELF64 ``PT_LOAD``
    physical-address segments (``"elf64"``), and contiguous raw DRAM (``"raw"``).
    """

    def __init__(self, dump_handle: BinaryIO, file_size: int) -> None:
        """Initialize physical memory map by inspecting dump headers.

        Args:
            dump_handle: Open binary memory dump handle.
            file_size: Total size of the dump file in bytes.

        """
        self._dump_handle = dump_handle
        self._file_size = max(0, file_size)
        self._format_name: str = "raw"
        self._runs: list[tuple[int, int, int]] = []
        self._max_phys: int = 0

        self._parse_runs()

    @property
    def format_name(self) -> str:
        """Return detected container format: ``'lime'``, ``'elf64'``, or ``'raw'``."""
        return self._format_name

    @property
    def runs(self) -> list[tuple[int, int, int]]:
        """Return list of ``(phys_start, phys_end_exclusive, file_offset)`` runs."""
        return list(self._runs)

    @property
    def max_phys(self) -> int:
        """Return exclusive upper bound of mapped physical addresses."""
        return self._max_phys

    @staticmethod
    def is_lime_header(prefix: bytes) -> bool:
        """Check whether ``prefix`` begins with a valid LiME/AVML v1 range header.

        Args:
            prefix: At least 32 leading bytes from the dump file.

        Returns:
            True if ``prefix`` matches LiME/AVML magic, version 1, and valid address bounds.

        """
        if len(prefix) < _LIME_HDR_SIZE:
            return False
        magic, version, s_addr, e_addr, _reserved = struct.unpack_from("<IIQQ8s", prefix, 0)
        if magic != _LIME_MAGIC or version != 1 or s_addr > e_addr:
            return False
        return (e_addr - s_addr + 1) <= _MAX_PHYS_ADDR

    def _parse_runs(self) -> None:
        """Detect format and populate physical-to-file runs iteratively."""
        if self._file_size <= 0:
            self._format_name = "raw"
            self._runs = [(0, 0, 0)]
            self._max_phys = 0
            return

        self._dump_handle.seek(0)
        hdr = self._dump_handle.read(min(_LIME_HDR_SIZE, self._file_size))
        self._dump_handle.seek(0)

        # Gate 1: LiME / AVML format
        if self.is_lime_header(hdr):
            runs: list[tuple[int, int, int]] = []
            cursor = 0
            for idx in range(_MAX_RUNS):
                if cursor + _LIME_HDR_SIZE > self._file_size:
                    break
                self._dump_handle.seek(cursor)
                raw_hdr = self._dump_handle.read(_LIME_HDR_SIZE)
                if len(raw_hdr) < _LIME_HDR_SIZE:
                    break
                magic, version, s_addr, e_addr, _reserved = struct.unpack_from(
                    "<IIQQ8s", raw_hdr, 0
                )
                if magic != _LIME_MAGIC or version != 1 or s_addr > e_addr:
                    break
                range_len = e_addr - s_addr + 1
                if range_len > _MAX_PHYS_ADDR:
                    break

                data_start = cursor + _LIME_HDR_SIZE
                if data_start >= self._file_size:
                    logger.warning(
                        "Truncated LiME range %d at offset 0x%x: no payload bytes remain.",
                        idx,
                        cursor,
                    )
                    break

                available = self._file_size - data_start
                if range_len > available:
                    if available > 0:
                        runs.append((s_addr, s_addr + available, data_start))
                    logger.warning(
                        "Truncated LiME range %d: requested %d bytes, clamped to %d bytes.",
                        idx,
                        range_len,
                        available,
                    )
                    break

                runs.append((s_addr, s_addr + range_len, data_start))
                cursor = data_start + range_len

            self._dump_handle.seek(0)
            if runs:
                self._format_name = "lime"
                self._runs = runs
                self._max_phys = max(r[1] for r in runs)
                return

        # Gate 2: ELF64 PT_LOAD physical-run gate
        if (
            len(hdr) >= 20
            and hdr[:4] == b"\x7fELF"
            and hdr[4] == 2
            and hdr[5] == 1
        ):
            try:
                self._dump_handle.seek(0)
                elf = ELFFile(self._dump_handle)
                collected: list[tuple[int, int, int, int]] = []
                for seg in elf.iter_segments():
                    if len(collected) >= _MAX_RUNS:
                        break
                    if seg["p_type"] != "PT_LOAD":
                        continue
                    p_offset = int(seg["p_offset"])
                    p_filesz = int(seg["p_filesz"])
                    p_paddr = int(seg["p_paddr"])
                    p_vaddr = int(seg["p_vaddr"])
                    if (
                        p_filesz > 0
                        and 0 <= p_offset <= self._file_size
                        and p_filesz <= self._file_size - p_offset
                        and p_paddr >= 0
                        and p_paddr + p_filesz < _MAX_PHYS_ADDR
                    ):
                        collected.append((p_paddr, p_paddr + p_filesz, p_offset, p_vaddr))

                if collected:
                    sorted_segs = sorted(collected, key=lambda item: item[0])
                    non_overlapping = all(
                        sorted_segs[i][1] <= sorted_segs[i + 1][0]
                        for i in range(len(sorted_segs) - 1)
                    )
                    has_phys_semantics = any(
                        s[0] > 0 and s[0] != s[3] for s in sorted_segs
                    ) or any(s[3] == 0 and s[2] >= 64 for s in sorted_segs)
                    if non_overlapping and has_phys_semantics:
                        self._format_name = "elf64"
                        self._runs = [(s[0], s[1], s[2]) for s in sorted_segs]
                        self._max_phys = max(r[1] for r in self._runs)
                        self._dump_handle.seek(0)
                        return
            except (ELFError, struct.error, OSError, ValueError) as exc:
                logger.debug("PhysicalMemoryMap ELF64 PT_LOAD parse skipped: %s", exc)
            finally:
                self._dump_handle.seek(0)

        # Gate 3: Raw contiguous DRAM fallback
        self._format_name = "raw"
        self._runs = [(0, self._file_size, 0)]
        self._max_phys = self._file_size

    def has_phys_addr(self, phys_addr: int) -> bool:
        """Return True iff ``phys_addr`` lies within at least one mapped physical run.

        Args:
            phys_addr: Physical byte address to check.

        Returns:
            True if mapped, else False.

        """
        if phys_addr < 0:
            return False
        for run_start, run_end, _file_off in self._runs:
            if run_start <= phys_addr < run_end:
                return True
        return False

    def read_phys(self, phys_addr: int, length: int) -> Optional[bytes]:
        """Read ``length`` bytes starting at physical address ``phys_addr``.

        Zero-fills unmapped gaps when a read spans a physical hole as long as at
        least one byte in the requested range is mapped.

        Args:
            phys_addr: Starting physical byte address.
            length: Number of bytes to read.

        Returns:
            Exact ``length`` bytes if any part is mapped, or ``None`` if out of bounds.

        """
        if phys_addr < 0 or length <= 0:
            return None

        for run_start, run_end, file_off in self._runs:
            if run_start <= phys_addr and phys_addr + length <= run_end:
                self._dump_handle.seek(file_off + (phys_addr - run_start))
                data = self._dump_handle.read(length)
                return data if len(data) == length else None

        out = bytearray()
        cursor = phys_addr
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

    def read_phys_u64(self, phys_addr: int) -> int:
        """Read an 8-byte little-endian unsigned integer at ``phys_addr``.

        Args:
            phys_addr: Physical byte address.

        Returns:
            64-bit unsigned integer, or ``0`` if unmapped or truncated.

        """
        buf = self.read_phys(phys_addr, 8)
        if buf is None or len(buf) < 8:
            return 0
        return struct.unpack("<Q", buf)[0]
