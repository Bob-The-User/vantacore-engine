"""Shared iterative traversal, secret-scanning, and parsing helpers for appliance extractors."""

from collections import deque
import logging
import struct
from typing import Any, BinaryIO, Callable, Iterator, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import (
    ELFVAMapper,
    iter_sentinel_structs,
    read_memory,
)
from vantacore_engine.utils.format_filter import _is_contaminated, filter_record

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def detect_version_from_prefix(dump_handle: BinaryIO, version_re: Any) -> str:
    """Detect appliance firmware version string from the first 256 KB of the dump.

    Args:
        dump_handle: Open binary memory dump handle.
        version_re: Compiled ``google-re2`` pattern with group 1 capturing version.

    Returns:
        Matched version string, or ``'unknown'``.

    """
    dump_handle.seek(0)
    buf = dump_handle.read(256 * 1024)
    dump_handle.seek(0)
    match = version_re.search(buf)
    return match.group(1).decode("ascii", errors="ignore") if match else "unknown"


def is_valid_ipv4(ip_str: str) -> bool:
    """Validate that ``ip_str`` is a non-zero, non-broadcast dotted-quad IPv4 address.

    Args:
        ip_str: IPv4 address string.

    Returns:
        True if valid and non-zero/non-broadcast, else False.

    """
    if ip_str in ("0.0.0.0", "255.255.255.255"):
        return False
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
    except ValueError:
        return False
    if any(o < 0 or o > 255 for o in octets):
        return False
    if octets[0] in (0, 255):
        return False
    return True


def extract_ascii_token(buf: bytes, offset: int, max_len: int = 128) -> Optional[str]:
    """Extract a printable ASCII token from ``buf`` starting at ``offset`` until whitespace or NUL.

    Args:
        buf: Raw byte buffer.
        offset: Starting offset inside ``buf``.
        max_len: Maximum bytes to inspect.

    Returns:
        Decoded printable token or ``None``.

    """
    end = offset
    limit = min(len(buf), offset + max_len)
    while end < limit:
        b = buf[end]
        if b in (0, 9, 10, 13, 32) or b < 32 or b > 126:
            break
        end += 1
    if end == offset:
        return None
    token = buf[offset:end].decode("ascii", errors="ignore").strip()
    return token if token else None


def parse_kv_tokens(line: str) -> dict[str, str]:
    """Parse whitespace-separated ``key=value`` pairs from a text line.

    Args:
        line: Decoded ASCII/Latin-1 text line.

    Returns:
        Dictionary mapping lower-cased keys to string values.

    """
    kv: dict[str, str] = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k.lower()] = v
    return kv


def iter_text_chunks(
    dump_handle: BinaryIO,
    total_size: int,
    hop_tracker: HopTracker,
    extractor_name: str,
    chunk_size: int = _CHUNK_SIZE,
    overlap: int = _OVERLAP,
) -> Iterator[tuple[int, bytes, int]]:
    """Yield overlapping physical chunks while enforcing the 500K-hop cap.

    Args:
        dump_handle: Open binary memory dump handle.
        total_size: Total size of the dump in bytes.
        hop_tracker: Shared ``HopTracker`` instance.
        extractor_name: Extractor class name for warning logs.
        chunk_size: Bytes per chunk.
        overlap: Overlap bytes between adjacent chunks.

    Yields:
        Tuple ``(offset, chunk_bytes, next_offset)``.

    """
    offset = 0
    while offset < total_size:
        if hop_tracker.hops_consumed >= _MAX_HOPS:
            hop_tracker.truncated = True
            hop_tracker.truncation_offset = offset
            logger.warning("%s: 500K hop cap reached.", extractor_name)
            break

        dump_handle.seek(offset)
        chunk = dump_handle.read(chunk_size)
        if not chunk:
            break
        hop_tracker.hops_consumed += 1
        next_offset = (
            offset + len(chunk) - overlap
            if len(chunk) == chunk_size and offset + len(chunk) < total_size
            else offset + len(chunk)
        )
        yield offset, chunk, next_offset
        offset = next_offset


def walk_sentinel_chains(
    dump_handle: BinaryIO,
    total_size: int,
    magic: int,
    struct_size: int,
    hop_tracker: HopTracker,
    extractor_name: str,
    mapper: ELFVAMapper,
    backend: TranslationBackend,
    parse_fn: Callable[[bytes, int], Optional[tuple[Any, int]]],
) -> list[Any]:
    """Scan sentinel-tagged structs iteratively and follow ``next_va`` pointer chains.

    Args:
        dump_handle: Open binary memory dump handle.
        total_size: Total dump file size in bytes.
        magic: 32-bit little-endian sentinel magic integer.
        struct_size: Fixed struct byte size.
        hop_tracker: Shared ``HopTracker`` instance.
        extractor_name: Extractor class name for logging.
        mapper: ``ELFVAMapper`` instance for physical-to-virtual translation.
        backend: Active ``TranslationBackend`` instance.
        parse_fn: Callable ``(struct_bytes, va) -> (parsed_payload, next_va) | None``.

    Returns:
        List of parsed payloads yielded by ``parse_fn``.

    """
    results: list[Any] = []
    visited: set[int] = set()
    chain_queue: deque[int] = deque()
    sentinel_bytes = struct.pack("<I", magic)

    for phys_off, struct_bytes in iter_sentinel_structs(
        dump_handle,
        total_size,
        magic,
        struct_size,
        hop_tracker,
        extractor_name,
    ):
        mapped_va = mapper.phys_to_va(phys_off)
        node_va = mapped_va if mapped_va is not None else phys_off
        if node_va in visited:
            continue
        parsed = parse_fn(struct_bytes, node_va)
        if parsed is None:
            continue
        visited.add(node_va)
        payload, next_va = parsed
        results.append(payload)
        if mapped_va is not None and next_va != 0 and next_va not in visited:
            chain_queue.append(next_va)

        while chain_queue:
            if hop_tracker.hops_consumed >= _MAX_HOPS:
                hop_tracker.truncated = True
                hop_tracker.truncation_offset = chain_queue[0]
                logger.warning("%s: 500K hop cap reached.", extractor_name)
                chain_queue.clear()
                break
            va = chain_queue.popleft()
            if va == 0 or va in visited:
                continue
            visited.add(va)
            hop_tracker.hops_consumed += 1
            buf = read_memory(mapper, backend, va, struct_size)
            if buf is None or buf[:4] != sentinel_bytes:
                continue
            chained = parse_fn(buf, va)
            if chained is None:
                continue
            c_payload, c_next = chained
            results.append(c_payload)
            if c_next != 0 and c_next not in visited:
                chain_queue.append(c_next)

        if hop_tracker.truncated:
            break

    return results


def scan_prefixed_secrets(
    dump_handle: BinaryIO,
    total_size: int,
    hop_tracker: HopTracker,
    extractor_name: str,
    vendor_label: str,
    prefix_specs: tuple[tuple[bytes, str], ...],
    fw_version: str,
    include_secrets: bool,
    struct_layout_version: str = "N/A",
) -> list[dict]:
    """Scan dump chunks for prefixed cleartext secrets with format-string pre-filtering.

    Args:
        dump_handle: Open binary memory dump handle.
        total_size: Total size of dump in bytes.
        hop_tracker: Shared ``HopTracker`` instance.
        extractor_name: Extractor class name for hop-cap warnings.
        vendor_label: Human-readable vendor name for secret warnings.
        prefix_specs: Tuple of ``(prefix_bytes, secret_type)`` pairs.
        fw_version: Detected firmware version string.
        include_secrets: Whether plaintext secrets should be included.
        struct_layout_version: Layout version string (default ``'N/A'``).

    Returns:
        List of filtered secret records.

    """
    secrets: list[dict] = []
    seen_buckets: set[tuple[str, int]] = set()

    for offset, chunk, _next_offset in iter_text_chunks(
        dump_handle, total_size, hop_tracker, extractor_name
    ):
        for prefix, secret_type in prefix_specs:
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(prefix, pos)
                if idx == -1:
                    break
                phys_off = offset + idx + len(prefix)
                pos = idx + len(prefix)
                if idx + len(prefix) + 64 <= len(chunk) or phys_off + 64 > total_size:
                    token = extract_ascii_token(chunk, idx + len(prefix), 64)
                else:
                    dump_handle.seek(phys_off)
                    buf = dump_handle.read(64)
                    token = extract_ascii_token(buf, 0, 64)

                bucket = (secret_type, phys_off // 64)
                if token and not _is_contaminated(token) and bucket not in seen_buckets:
                    seen_buckets.add(bucket)
                    logger.warning(
                        "%s secret (%s) extracted at 0x%x. Handle with care.",
                        vendor_label,
                        secret_type,
                        phys_off,
                    )
                    secrets.append(
                        filter_record(
                            {
                                "secret_type": secret_type,
                                "value": token if include_secrets else None,
                                "redacted": not include_secrets,
                                "physical_offset": phys_off,
                                "extraction_method": "text_pattern",
                                "firmware_version": fw_version,
                                "struct_layout_version": struct_layout_version,
                            }
                        )
                    )
    return secrets


def read_text_line_at(
    dump_handle: BinaryIO,
    chunk: bytes,
    idx: int,
    offset: int,
    total_size: int,
    max_len: int = 240,
) -> str:
    """Read a single NUL/newline-terminated ASCII/Latin-1 line around ``offset + idx``."""
    phys_off = offset + idx
    if idx + max_len <= len(chunk) or phys_off + max_len > total_size:
        raw_line = chunk[idx : idx + max_len]
    else:
        dump_handle.seek(phys_off)
        raw_line = dump_handle.read(max_len)
    return (
        raw_line.decode("latin-1", errors="ignore")
        .split("\x00", 1)[0]
        .split("\n", 1)[0]
        .strip()
    )
