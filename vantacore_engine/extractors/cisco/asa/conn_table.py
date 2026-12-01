"""Connection table extractor for Cisco ASA appliances (struct-walk + text fallback).

Validated against Cisco ASA 9.14.1.6 ``lina`` ELF64 coredump layouts (9.12-9.16),
with version-tagged layouts for 8.x and 9.17+ derived from Volatility ASA research.
"""

from collections import deque
from datetime import datetime, timezone
import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import (
    _CONN_MAGIC,
    ASAStructLayout,
    ELFVAMapper,
    detect_asa_firmware_version,
    iter_sentinel_structs,
    read_ascii_at_va,
    read_memory,
    select_layout,
)
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}
_FLAG_BITS = [
    (0x1, "UIO"),
    (0x2, "ESTABLISHED"),
    (0x4, "EMBRYONIC"),
    (0x8, "NAT"),
    (0x10, "INBOUND"),
]
_CHUNK_SIZE = 65536
_MAX_HOPS = 500_000


def _is_valid_ip(s: str) -> bool:
    """Validate IPv4 dotted-decimal string.

    Args:
        s: IP address string.

    Returns:
        True if valid non-broadcast, non-zero IPv4 address, False otherwise.

    """
    if s in ("0.0.0.0", "255.255.255.255"):
        return False
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
        return all(0 <= o <= 255 for o in octets)
    except ValueError:
        return False


def _parse_ip_port(token: str) -> Optional[tuple[str, int]]:
    """Parse and validate an IP:port string.

    Args:
        token: String containing IP and port separated by colon.

    Returns:
        Tuple of (ip, port) or None if invalid.

    """
    clean = token.rstrip(",;)")
    if ":" not in clean:
        return None
    ip_part, port_part = clean.rsplit(":", 1)
    if not _is_valid_ip(ip_part):
        return None
    try:
        port = int(port_part)
        if 1 <= port <= 65535:
            return ip_part, port
    except ValueError:
        return None
    return None


def _parse_conn_struct(
    buf: bytes,
    va: int,
    layout: ASAStructLayout,
    fw_version: str,
    mapper: ELFVAMapper,
    backend: TranslationBackend,
) -> Optional[tuple[dict, int]]:
    """Parse a single ``conn_t`` struct buffer into a record and ``next_va``."""
    proto_id = struct.unpack_from("<B", buf, layout.conn_proto_off)[0]
    protocol = _PROTO_MAP.get(proto_id)
    if protocol is None:
        return None

    src_ip = socket.inet_ntoa(buf[layout.conn_src_ip_off : layout.conn_src_ip_off + 4])
    dst_ip = socket.inet_ntoa(buf[layout.conn_dst_ip_off : layout.conn_dst_ip_off + 4])
    if not _is_valid_ip(src_ip) or not _is_valid_ip(dst_ip):
        return None

    conn_id = struct.unpack_from("<I", buf, layout.conn_id_off)[0]
    src_port = struct.unpack_from(">H", buf, layout.conn_src_port_off)[0]
    dst_port = struct.unpack_from(">H", buf, layout.conn_dst_port_off)[0]
    flags_val = struct.unpack_from("<I", buf, layout.conn_flags_off)[0]
    bytes_in = struct.unpack_from("<Q", buf, layout.conn_bytes_in_off)[0]
    bytes_out = struct.unpack_from("<Q", buf, layout.conn_bytes_out_off)[0]
    last_used_unix = struct.unpack_from("<I", buf, layout.conn_last_used_off)[0]
    ifc_in = struct.unpack_from("<B", buf, layout.conn_ifc_in_off)[0]
    ifc_out = struct.unpack_from("<B", buf, layout.conn_ifc_out_off)[0]
    next_va = struct.unpack_from("<Q", buf, layout.conn_next_va_off)[0]

    flags = [name for bit, name in _FLAG_BITS if flags_val & bit]
    last_used_iso = (
        datetime.fromtimestamp(last_used_unix, tz=timezone.utc).isoformat()
        if last_used_unix > 0
        else ""
    )

    partial = False
    ingress_ifc: Optional[str] = str(ifc_in)
    egress_ifc: Optional[str] = str(ifc_out)

    if layout.conn_ifc_in_ptr_off is not None:
        ptr = struct.unpack_from("<Q", buf, layout.conn_ifc_in_ptr_off)[0]
        if ptr != 0:
            resolved = read_ascii_at_va(mapper, backend, ptr, max_len=64)
            if resolved is None:
                ingress_ifc = None
                partial = True
            else:
                ingress_ifc = resolved

    if layout.conn_ifc_out_ptr_off is not None:
        ptr = struct.unpack_from("<Q", buf, layout.conn_ifc_out_ptr_off)[0]
        if ptr != 0:
            resolved = read_ascii_at_va(mapper, backend, ptr, max_len=64)
            if resolved is None:
                egress_ifc = None
                partial = True
            else:
                egress_ifc = resolved

    rec = filter_record(
        {
            "conn_id": conn_id,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "flags": flags,
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "last_used_unix": last_used_unix,
            "last_used_iso": last_used_iso,
            "ingress_interface": ingress_ifc,
            "egress_interface": egress_ifc,
            "virtual_address": hex(va),
            "extraction_method": "struct_partial" if partial else "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": layout.version,
        }
    )
    return rec, next_va


class ASAConnTableExtractor(BaseExtractor):
    """Extractor recovering active stateful connections from Cisco ASA dumps."""

    name = "cisco/asa/conn_table"
    compatible_platforms = ["cisco_asa"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self,
        dump_handle: BinaryIO,
        total_size: int,
        fw_version: str,
    ) -> list[dict]:
        """Level 3 text-pattern scan fallback for ASA connection lines."""
        connections: list[dict] = []
        conn_id_counter = 1
        seen_tuples: set[tuple[str, str, int, str, int]] = set()
        dump_handle.seek(0)

        while True:
            offset = dump_handle.tell()
            if offset >= total_size:
                break
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                self._hop_tracker.truncation_offset = offset
                logger.warning(
                    "%s: 500K hop cap reached at 0x%x. Consumed %d hops. Results are truncated.",
                    self.__class__.__name__,
                    self._hop_tracker.truncation_offset,
                    self._hop_tracker.hops_consumed,
                )
                break

            chunk = dump_handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            self._hop_tracker.hops_consumed += 1

            for pat in (b"   TCP ", b"   UDP ", b"   ICMP "):
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(pat, pos)
                    if idx == -1:
                        break
                    snippet = chunk[idx : idx + 128]
                    pos = idx + len(pat)
                    try:
                        line = snippet.decode("latin-1", errors="ignore").split("\n")[0].strip()
                        tokens = line.split()
                        if len(tokens) < 3:
                            continue
                        protocol = tokens[0].upper()
                        src = _parse_ip_port(tokens[1])
                        dst = _parse_ip_port(tokens[2])
                        if src is None or dst is None:
                            continue
                        src_ip, src_port = src
                        dst_ip, dst_port = dst
                        key = (protocol, src_ip, src_port, dst_ip, dst_port)
                        if key in seen_tuples:
                            continue
                        seen_tuples.add(key)

                        flags: list[str] = []
                        if "flags" in line:
                            flags_idx = tokens.index("flags") if "flags" in tokens else -1
                            if flags_idx != -1 and flags_idx + 1 < len(tokens):
                                raw_parts = tokens[flags_idx + 1].split("\x00")[0].split()
                                raw_flag = raw_parts[0].strip(",") if raw_parts else ""
                                flags = [raw_flag] if raw_flag else []

                        bytes_val = 0
                        if "bytes" in line:
                            bytes_idx = tokens.index("bytes") if "bytes" in tokens else -1
                            if bytes_idx != -1 and bytes_idx + 1 < len(tokens):
                                try:
                                    bytes_val = int(tokens[bytes_idx + 1].strip(","))
                                except ValueError:
                                    bytes_val = 0

                        connections.append(
                            filter_record(
                                {
                                    "conn_id": conn_id_counter,
                                    "protocol": protocol,
                                    "src_ip": src_ip,
                                    "src_port": src_port,
                                    "dst_ip": dst_ip,
                                    "dst_port": dst_port,
                                    "flags": flags,
                                    "bytes_in": bytes_val,
                                    "bytes_out": 0,
                                    "last_used_unix": 0,
                                    "last_used_iso": "",
                                    "ingress_interface": "",
                                    "egress_interface": "",
                                    "virtual_address": hex(offset + idx),
                                    "extraction_method": "text_pattern",
                                    "firmware_version": fw_version,
                                    "struct_layout_version": "N/A",
                                }
                            )
                        )
                        conn_id_counter += 1
                    except Exception:
                        continue

        return connections

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract active ASA connections via ``conn_t`` struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``connections`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_asa_firmware_version(dump_handle)
        layout = select_layout(fw_version)
        mapper = ELFVAMapper(dump_handle, total_size)

        connections: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _CONN_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _CONN_MAGIC,
            layout.conn_size,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_conn_struct(
                struct_bytes, node_va, layout, fw_version, mapper, backend
            )
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            connections.append(rec)
            if next_va != 0 and next_va not in visited:
                chain_queue.append(next_va)

            while chain_queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = chain_queue[0]
                    logger.warning(
                        "%s: 500K hop cap reached at 0x%x. Consumed %d hops. Results are truncated.",
                        self.__class__.__name__,
                        self._hop_tracker.truncation_offset,
                        self._hop_tracker.hops_consumed,
                    )
                    chain_queue.clear()
                    break

                va = chain_queue.popleft()
                if va == 0 or va in visited:
                    continue
                visited.add(va)
                self._hop_tracker.hops_consumed += 1

                buf = read_memory(mapper, backend, va, layout.conn_size)
                if buf is None or buf[:4] != sentinel_bytes:
                    continue
                chained = _parse_conn_struct(
                    buf, va, layout, fw_version, mapper, backend
                )
                if chained is None:
                    continue
                c_rec, c_next = chained
                connections.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not connections:
            logger.warning(
                "ASAConnTableExtractor: 0 conn_t structs matched; falling back to text_pattern scan."
            )
            connections = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"connections": connections}
