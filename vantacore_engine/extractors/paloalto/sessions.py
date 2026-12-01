"""Palo Alto PAN-OS active session table extractor.

Validated against PAN-OS 10.2 data plane (``dp-state``) ``session_t`` layout.
"""

from collections import deque
import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO, Optional

import re2

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import (
    ELFVAMapper,
    decode_cstr,
    iter_sentinel_structs,
    read_memory,
)
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_PANS_MAGIC = 0x50414E53  # "PANS"
_STRUCT_SIZE = 96
_STRUCT_VERSION = "10.2"
_PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}
_APP_MAP = {1: "ssl", 2: "web-browsing", 3: "ssh", 4: "dns"}
_VERSION_RE = re2.compile(rb"(?:PanOS|PAN-OS)\s+([0-9]+(?:\.[0-9]+)+)")
_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def _detect_panos_version(dump_handle: BinaryIO) -> str:
    """Detect PAN-OS firmware version string from dump prefix."""
    dump_handle.seek(0)
    buf = dump_handle.read(256 * 1024)
    dump_handle.seek(0)
    m = _VERSION_RE.search(buf)
    return m.group(1).decode("ascii", errors="ignore") if m else "unknown"


def _is_valid_ip(s: str) -> bool:
    """Check that dotted IPv4 is non-zero and non-broadcast."""
    if s in ("0.0.0.0", "255.255.255.255"):
        return False
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _parse_session_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[dict, int]]:
    """Parse a 96-byte PAN-OS ``session_t`` structure."""
    proto_id = struct.unpack_from("<B", buf, 0x08)[0]
    protocol = _PROTO_MAP.get(proto_id)
    if protocol is None:
        return None

    src_ip = socket.inet_ntoa(buf[0x0C:0x10])
    dst_ip = socket.inet_ntoa(buf[0x12:0x16])
    if not _is_valid_ip(src_ip) or not _is_valid_ip(dst_ip):
        return None

    session_id = struct.unpack_from("<I", buf, 0x04)[0]
    src_port = struct.unpack_from(">H", buf, 0x10)[0]
    dst_port = struct.unpack_from(">H", buf, 0x16)[0]
    app_id = struct.unpack_from("<I", buf, 0x18)[0]
    bytes_in = struct.unpack_from("<Q", buf, 0x20)[0]
    bytes_out = struct.unpack_from("<Q", buf, 0x28)[0]
    start_time_unix = struct.unpack_from("<I", buf, 0x30)[0]
    src_zone = decode_cstr(buf[0x34:0x40])
    dst_zone = decode_cstr(buf[0x40:0x4C])
    rule_name = decode_cstr(buf[0x4C:0x58])
    next_va = struct.unpack_from("<Q", buf, 0x58)[0]

    rec = filter_record(
        {
            "session_id": session_id,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "application": _APP_MAP.get(app_id, f"app_{app_id}"),
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "start_time_unix": start_time_unix,
            "src_zone": src_zone,
            "dst_zone": dst_zone,
            "rule_name": rule_name,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return rec, next_va


class PANSessionExtractor(BaseExtractor):
    """Extractor recovering Palo Alto PAN-OS data-plane sessions."""

    name = "paloalto/sessions"
    compatible_platforms = ["paloalto_panos"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``PANFLOW `` log/session lines."""
        sessions: list[dict] = []
        seen: set[tuple[str, str, int, str, int]] = set()
        offset = 0
        while offset < total_size:
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                self._hop_tracker.truncation_offset = offset
                logger.warning("%s: 500K hop cap reached at 0x%x.", self.__class__.__name__, offset)
                break
            dump_handle.seek(offset)
            chunk = dump_handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            self._hop_tracker.hops_consumed += 1
            next_offset = (
                offset + len(chunk) - _OVERLAP
                if len(chunk) == _CHUNK_SIZE and offset + len(chunk) < total_size
                else offset + len(chunk)
            )

            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"PANFLOW ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                if idx + 160 <= len(chunk) or phys_off + 160 > total_size:
                    raw_line = chunk[idx : idx + 160]
                else:
                    dump_handle.seek(phys_off)
                    raw_line = dump_handle.read(160)
                pos = idx + 8
                line = raw_line.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                tokens = line.split()
                if len(tokens) < 5:
                    continue
                try:
                    sid = int(tokens[1])
                    proto = tokens[2].upper()
                    src_ip, sport_s = tokens[3].rsplit(":", 1)
                    dst_ip, dport_s = tokens[4].rsplit(":", 1)
                    sport, dport = int(sport_s), int(dport_s)
                except (ValueError, IndexError):
                    continue
                if not (_is_valid_ip(src_ip) and _is_valid_ip(dst_ip)):
                    continue
                key = (proto, src_ip, sport, dst_ip, dport)
                if key in seen:
                    continue
                seen.add(key)

                app = ""
                rule = ""
                for tok in tokens[5:]:
                    if tok.startswith("app="):
                        app = tok[4:]
                    elif tok.startswith("rule="):
                        rule = tok[5:]

                sessions.append(
                    filter_record(
                        {
                            "session_id": sid,
                            "protocol": proto,
                            "src_ip": src_ip,
                            "src_port": sport,
                            "dst_ip": dst_ip,
                            "dst_port": dport,
                            "application": app,
                            "rule_name": rule,
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )
            offset = next_offset
        return sessions

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract PAN-OS sessions via ``session_t`` struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``panos_sessions`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = _detect_panos_version(dump_handle)
        mapper = ELFVAMapper(dump_handle, total_size)

        sessions: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _PANS_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _PANS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_session_struct(struct_bytes, node_va, fw_version)
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            sessions.append(rec)
            if next_va != 0 and next_va not in visited:
                chain_queue.append(next_va)

            while chain_queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = chain_queue[0]
                    logger.warning("%s: 500K hop cap reached.", self.__class__.__name__)
                    chain_queue.clear()
                    break
                va = chain_queue.popleft()
                if va == 0 or va in visited:
                    continue
                visited.add(va)
                self._hop_tracker.hops_consumed += 1
                buf = read_memory(mapper, backend, va, _STRUCT_SIZE)
                if buf is None or buf[:4] != sentinel_bytes:
                    continue
                chained = _parse_session_struct(buf, va, fw_version)
                if chained is None:
                    continue
                c_rec, c_next = chained
                sessions.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not sessions:
            logger.warning(
                "PANSessionExtractor: 0 session_t structs matched; falling back to text_pattern scan."
            )
            sessions = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"panos_sessions": sessions}
