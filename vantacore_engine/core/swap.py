"""Linux swap space and compressed swap (zram / zswap) page resolution."""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.utils.decompression import DecompressionError, decompress_page

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024  # 64 MB scan cap for compressed swap metadata
_CHUNK_SIZE = 4 * 1024 * 1024   # 4 MB chunk size
_OVERLAP = 64
_MAX_HOPS = 500_000
_ZRAM_MAGIC = b"ZRAMTBL\x00"
_ZSWP_MAGIC = b"ZSWP"
_MAX_ZRAM_ENTRIES = 65536
_ZRAM_ENTRY_SIZE = 20
_ZSWP_NODE_SIZE = 40
_ZRAM_SAME_FLAG = 0x01

_ALGO_MAP: dict[int, str] = {
    0: "auto",
    1: "lz4_block",
    2: "lzo",
    3: "zstd",
    4: "raw",
}


class LinuxSwapReader:
    """Reader for Linux swap partition/file images (``SWAPSPACE2`` / ``SWAP-SPACE``)."""

    def __init__(self, swap_path: str | Path, page_size: int = 4096) -> None:
        """Open and validate a Linux swap image file.

        Args:
            swap_path: Path to the swap partition or file image.
            page_size: Swap page size in bytes (default ``4096``).

        """
        self._page_size = page_size
        self._fh: Optional[BinaryIO] = None
        self._swap_size: int = 0
        self._last_page: int = 0
        self._available: bool = False

        try:
            fh = open(swap_path, "rb")
        except OSError as exc:
            logger.warning("LinuxSwapReader: unable to open swap path: %s", exc)
            return

        try:
            fh.seek(0, 2)
            swap_size = fh.tell()
            if swap_size < page_size:
                logger.warning(
                    "LinuxSwapReader: swap image too small (%d bytes < %d)",
                    swap_size,
                    page_size,
                )
                fh.close()
                return

            fh.seek(page_size - 10)
            magic = fh.read(10)
            if magic not in (b"SWAPSPACE2", b"SWAP-SPACE"):
                logger.warning("LinuxSwapReader: invalid swap signature; disabling swap reader")
                fh.close()
                return

            fh.seek(1024)
            hdr = fh.read(12)
            if len(hdr) < 12:
                logger.warning("LinuxSwapReader: truncated swap header; disabling swap reader")
                fh.close()
                return

            _version, last_page, _nr_badpages = struct.unpack("<III", hdr)
            self._fh = fh
            self._swap_size = swap_size
            self._last_page = last_page
            self._available = True
        except OSError as exc:
            logger.warning("LinuxSwapReader: I/O error reading swap header: %s", exc)
            fh.close()

    def close(self) -> None:
        """Close the open swap file handle if active."""
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
                self._available = False

    @staticmethod
    def decode_x86_64_swap_pte(pte: int) -> Optional[tuple[int, int]]:
        """Decode a non-present x86_64 Linux swap PTE into ``(swp_type, swp_offset)``.

        Args:
            pte: Raw 64-bit page table entry value.

        Returns:
            Tuple ``(swp_type, swp_offset)`` if valid swap PTE, else ``None``.

        """
        if pte <= 0 or (pte & 1) == 1:
            return None
        swp_type = (pte >> 1) & 0x1F
        swp_offset = (pte >> 6) & 0x3FFFFFFFFFFFF
        if swp_offset == 0:
            return None
        return (swp_type, swp_offset)

    @staticmethod
    def decode_x86_64_swap_pte_candidates(pte: int) -> list[tuple[int, int]]:
        """Decode uninverted and L1TF-inverted x86_64 swap PTE candidates.

        Args:
            pte: Raw 64-bit non-present page table entry value.

        Returns:
            Ordered list of unique ``(swp_type, swp_offset)`` candidates with
            ``swp_offset > 0``, starting with the uninverted PTE encoding
            followed by L1TF-inverted candidates across physical address widths.

        """
        if pte <= 0 or (pte & 1) == 1:
            return []

        candidates: list[tuple[int, int]] = []
        seen: set[tuple[int, int]] = set()

        def _add(swp_type: int, swp_offset: int) -> None:
            if swp_offset > 0:
                pair = (swp_type, swp_offset)
                if pair not in seen:
                    seen.add(pair)
                    candidates.append(pair)

        uninv_type = (pte >> 1) & 0x1F
        uninv_offset = (pte >> 6) & 0x3FFFFFFFFFFFF
        _add(uninv_type, uninv_offset)

        for phys_bits in (46, 39, 48, 52):
            inv = (~pte) & ((1 << phys_bits) - 1)
            swp_type_a = (inv >> 1) & 0x1F
            swp_off_a = (inv >> 6) & ((1 << (phys_bits - 6)) - 1)
            _add(swp_type_a, swp_off_a)

            swp_type_b = ((~pte) >> 59) & 0x1F
            swp_off_b = inv >> 9
            _add(swp_type_b, swp_off_b)

        return candidates

    @staticmethod
    def decode_arm64_swap_pte_candidates(pte: int) -> list[tuple[int, int]]:
        """Decode Linux AArch64 swap PTE encodings into ``(swp_type, swp_offset)`` candidates.

        Supports Linux 5.x/6.x AArch64 (type ``[7:3]``, offset ``[57:8]``),
        Linux 4.x legacy AArch64 (type ``[6:2]``, offset ``[57:12]``), and
        synthetic compat layouts (type ``[5:1]``, offset ``[55:6]``).

        Args:
            pte: Raw 64-bit non-present page table entry value.

        Returns:
            Ordered list of unique ``(swp_type, swp_offset)`` candidates with
            ``swp_offset > 0``.

        """
        if pte <= 0 or (pte & 1) == 1:
            return []

        candidates: list[tuple[int, int]] = []
        seen: set[tuple[int, int]] = set()

        def _add(swp_type: int, swp_offset: int) -> None:
            if swp_offset > 0:
                pair = (swp_type, swp_offset)
                if pair not in seen:
                    seen.add(pair)
                    candidates.append(pair)

        # Candidate 1: Linux 5.x/6.x AArch64 swap PTE
        _add((pte >> 3) & 0x1F, (pte >> 8) & 0x3FFFFFFFFFFFF)
        # Candidate 2: Linux 4.x / legacy AArch64 swap PTE
        _add((pte >> 2) & 0x1F, (pte >> 12) & 0x3FFFFFFFFFFF)
        # Candidate 3: compat fallback for legacy synthetic layouts
        _add((pte >> 1) & 0x1F, (pte >> 6) & 0x3FFFFFFFFFFFF)

        return candidates

    def read_swap_page(self, swp_type: int, swp_offset: int) -> Optional[bytes]:
        """Read a 4 KB page from the swap file at ``swp_offset``.

        Args:
            swp_type: Swap device type index.
            swp_offset: Page offset within the swap image (>= 1).

        Returns:
            Page bytes of length ``page_size`` if valid, else ``None``.

        """
        del swp_type
        if not self._available or self._fh is None:
            return None
        if swp_offset < 1:
            return None
        if self._last_page > 0 and swp_offset > self._last_page:
            return None
        byte_offset = swp_offset * self._page_size
        if byte_offset + self._page_size > self._swap_size:
            return None

        self._fh.seek(byte_offset)
        data = self._fh.read(self._page_size)
        if len(data) != self._page_size:
            return None
        return data


class CompressedSwapResolver:
    """Lazy resolver for in-memory compressed swap pages (``zram`` and ``zswap``)."""

    def __init__(self, dump_handle: BinaryIO, file_size: int) -> None:
        """Initialize resolver with memory dump handle and file bounds.

        Args:
            dump_handle: Open binary memory dump file handle.
            file_size: Total dump file size in bytes.

        """
        self._dump_handle = dump_handle
        self._file_size = file_size
        self._indexed = False
        self._detected_algo = "auto"
        self._zram_entries: dict[int, tuple[int, int, int, int]] = {}
        self._zswap_entries: dict[tuple[int, int], tuple[int, int, int]] = {}

    def _detect_algorithm_in_chunk(self, chunk: bytes) -> None:
        """Inspect chunk for zram/zswap compressor configuration strings."""
        if self._detected_algo != "auto":
            return

        for prefix in (b"zram_comp_algorithm=", b"zswap.compressor="):
            idx = chunk.find(prefix)
            if idx != -1:
                tail = chunk[idx + len(prefix) : idx + len(prefix) + 16]
                token = tail.split(b"\x00")[0].split(b" ")[0].split(b"\n")[0].decode("ascii", errors="ignore").lower()
                if token in ("lz4", "lz4_block"):
                    self._detected_algo = "lz4_block"
                    return
                if token in ("lzo", "lzo-rle"):
                    self._detected_algo = "lzo"
                    return
                if token == "zstd":
                    self._detected_algo = "zstd"
                    return

        for marker, algo in (
            (b"[lz4]", "lz4_block"),
            (b"[lzo-rle]", "lzo"),
            (b"[lzo]", "lzo"),
            (b"[zstd]", "zstd"),
        ):
            if chunk.find(marker) != -1:
                self._detected_algo = algo
                return

    def _read_phys_bytes(self, phys: int, length: int) -> Optional[bytes]:
        """Bounds-checked physical read helper."""
        if phys < 0 or length <= 0 or phys + length > self._file_size:
            return None
        self._dump_handle.seek(phys)
        buf = self._dump_handle.read(length)
        if len(buf) != length:
            return None
        return buf

    def _parse_zram_table(self, table_phys: int) -> None:
        """Parse a ZRAMTBL descriptor table at ``table_phys``."""
        hdr = self._read_phys_bytes(table_phys + 8, 8)
        if hdr is None:
            return
        entry_count, _reserved = struct.unpack("<II", hdr)
        if entry_count == 0 or entry_count > _MAX_ZRAM_ENTRIES:
            return

        entries_offset = table_phys + 16
        needed = entry_count * _ZRAM_ENTRY_SIZE
        if entries_offset + needed > self._file_size:
            return

        raw_entries = self._read_phys_bytes(entries_offset, needed)
        if raw_entries is None:
            return

        for i in range(entry_count):
            swp_offset, comp_len, data_phys, algo_id, flags, _pad = struct.unpack_from(
                "<IIQBBH", raw_entries, i * _ZRAM_ENTRY_SIZE
            )
            if swp_offset not in self._zram_entries:
                self._zram_entries[swp_offset] = (comp_len, data_phys, algo_id, flags)

    def _traverse_zswap_roots(self, root_offsets: list[int]) -> None:
        """Traverse discovered zswap RB-tree nodes iteratively with cycle and hop guards."""
        if not root_offsets:
            return

        queue: deque[int] = deque(root_offsets)
        visited: set[int] = set()
        hops = 0

        while queue and hops < _MAX_HOPS:
            node_phys = queue.popleft()
            if node_phys in visited or node_phys <= 0 or node_phys > self._file_size - _ZSWP_NODE_SIZE:
                continue
            visited.add(node_phys)
            hops += 1

            raw = self._read_phys_bytes(node_phys, _ZSWP_NODE_SIZE)
            if raw is None:
                continue
            magic, swp_type, algo_id, comp_len, swp_offset, rb_left, rb_right, data_phys = struct.unpack(
                "<4sBBHQQQQ", raw
            )
            if magic != _ZSWP_MAGIC:
                continue

            key = (swp_type, swp_offset)
            if key not in self._zswap_entries:
                self._zswap_entries[key] = (comp_len, data_phys, algo_id)

            for child_phys in (rb_left, rb_right):
                if 0 < child_phys <= self._file_size - _ZSWP_NODE_SIZE and child_phys not in visited:
                    queue.append(child_phys)

        if hops >= _MAX_HOPS:
            logger.warning("CompressedSwapResolver: zswap RB-tree traversal hit 500K hop cap")

    def _build_index(self) -> None:
        """Scan dump prefix in 4 MB chunks to index zram tables and zswap trees."""
        if self._indexed:
            return
        self._indexed = True

        max_bytes = min(self._file_size, _SCAN_LIMIT)
        if max_bytes <= 0:
            return

        pos_offset = 0
        zswap_roots: list[int] = []
        zram_tables: list[int] = []

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            self._dump_handle.seek(pos_offset)
            chunk = self._dump_handle.read(to_read)
            if not chunk:
                break

            self._detect_algorithm_in_chunk(chunk)

            idx = 0
            while idx < len(chunk):
                hit = chunk.find(_ZRAM_MAGIC, idx)
                if hit == -1:
                    break
                zram_tables.append(pos_offset + hit)
                idx = hit + len(_ZRAM_MAGIC)

            idx = 0
            while idx < len(chunk):
                hit = chunk.find(_ZSWP_MAGIC, idx)
                if hit == -1:
                    break
                zswap_roots.append(pos_offset + hit)
                idx = hit + len(_ZSWP_MAGIC)

            if len(chunk) == _CHUNK_SIZE and _OVERLAP > 0 and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        for tbl_phys in zram_tables:
            self._parse_zram_table(tbl_phys)

        self._traverse_zswap_roots(zswap_roots)

    def _decode_compressed_entry(
        self,
        comp_len: int,
        data_phys: int,
        algo_id: int,
    ) -> Optional[bytes]:
        """Read and decompress a compressed swap entry with strict bounds checks."""
        if algo_id == 4:
            if comp_len != 4096:
                return None
            return self._read_phys_bytes(data_phys, 4096)

        if comp_len <= 0 or comp_len > 4096:
            return None
        comp_bytes = self._read_phys_bytes(data_phys, comp_len)
        if comp_bytes is None:
            return None

        algo_name = _ALGO_MAP.get(algo_id, "auto")
        if algo_name == "auto" and self._detected_algo != "auto":
            algo_name = self._detected_algo

        try:
            return decompress_page(comp_bytes, algorithm=algo_name, page_size=4096)
        except DecompressionError as exc:
            logger.warning(
                "CompressedSwapResolver: decompression failed at phys 0x%x (%s)",
                data_phys,
                exc,
            )
            return None

    def resolve_page(self, swp_type: int, swp_offset: int) -> Optional[bytes]:
        """Resolve a swapped-out page via zswap first, then zram.

        Args:
            swp_type: Swap area index from PTE.
            swp_offset: Swap page slot offset from PTE.

        Returns:
            Decompressed 4096-byte page if found and valid, else ``None``.

        """
        if not self._indexed:
            self._build_index()

        zswap_entry = self._zswap_entries.get((swp_type, swp_offset))
        if zswap_entry is not None:
            comp_len, data_phys, algo_id = zswap_entry
            res = self._decode_compressed_entry(comp_len, data_phys, algo_id)
            if res is not None:
                return res

        zram_entry = self._zram_entries.get(swp_offset)
        if zram_entry is not None:
            comp_len, data_phys, algo_id, flags = zram_entry
            if flags & _ZRAM_SAME_FLAG:
                return bytes([comp_len & 0xFF]) * 4096
            return self._decode_compressed_entry(comp_len, data_phys, algo_id)

        return None
