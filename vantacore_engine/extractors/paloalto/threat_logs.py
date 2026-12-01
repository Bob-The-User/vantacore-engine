"""Palo Alto PAN-OS in-memory threat log buffer extractor.

Validated against PAN-OS 10.2 data plane buffered threat log layout.
"""

from collections import deque
import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import (
    ELFVAMapper,
    decode_cstr,
    iter_sentinel_structs,
    read_memory,
)
from vantacore_engine.extractors.paloalto.sessions import _detect_panos_version, _is_valid_ip
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_PANT_MAGIC = 0x50414E54  # "PANT"
_STRUCT_SIZE = 96
_STRUCT_VERSION = "10.2"
_SEVERITY_MAP = {
    1: "informational",
    2: "low",
    3: "medium",
    4: "high",
    5: "critical",
}
_ACTION_MAP = {1: "alert", 2: "drop", 3: "reset-both"}
_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def _parse_threat_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[dict, int]]:
    """Parse a 96-byte PAN-OS threat log entry struct."""
    sev_id = struct.unpack_from("<B", buf, 0x08)[0]
    severity = _SEVERITY_MAP.get(sev_id)
    action_id = struct.unpack_from("<B", buf, 0x09)[0]
    action = _ACTION_MAP.get(action_id)
    if severity is None or action is None:
        return None

    src_ip = socket.inet_ntoa(buf[0x0C:0x10])
    dst_ip = socket.inet_ntoa(buf[0x12:0x16])
    if not (_is_valid_ip(src_ip) and _is_valid_ip(dst_ip)):
        return None

    threat_id = struct.unpack_from("<I", buf, 0x04)[0]
    src_port = struct.unpack_from(">H", buf, 0x10)[0]
    dst_port = struct.unpack_from(">H", buf, 0x16)[0]
    timestamp_unix = struct.unpack_from("<I", buf, 0x18)[0]
    application = decode_cstr(buf[0x1C:0x28])
    url = decode_cstr(buf[0x28:0x50])
    next_va = struct.unpack_from("<Q", buf, 0x50)[0]

    rec = filter_record(
        {
            "threat_id": threat_id,
            "severity": severity,
            "action": action,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "timestamp_unix": timestamp_unix,
            "application": application,
            "url": url,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return rec, next_va


class PANThreatLogExtractor(BaseExtractor):
    """Extractor recovering buffered Palo Alto PAN-OS threat log entries."""

    name = "paloalto/threat_logs"
    compatible_platforms = ["paloalto_panos"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``THREAT,`` CSV entries."""
        logs: list[dict] = []
        seen: set[str] = set()
        offset = 0
        while offset < total_size:
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                self._hop_tracker.truncation_offset = offset
                logger.warning("%s: 500K hop cap reached.", self.__class__.__name__)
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
                idx = chunk.find(b"THREAT,", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                if idx + 200 <= len(chunk) or phys_off + 200 > total_size:
                    raw_line = chunk[idx : idx + 200]
                else:
                    dump_handle.seek(phys_off)
                    raw_line = dump_handle.read(200)
                pos = idx + 7
                line = raw_line.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                if line in seen:
                    continue
                parts = [p.strip() for p in line.split(",")]
                if len(parts) < 8:
                    continue
                try:
                    threat_id = int(parts[1])
                except ValueError:
                    continue
                severity, src_ip, dst_ip, app, action, url = (
                    parts[2].lower(),
                    parts[3],
                    parts[4],
                    parts[5],
                    parts[6].lower(),
                    parts[7],
                )
                if not (_is_valid_ip(src_ip) and _is_valid_ip(dst_ip)):
                    continue
                seen.add(line)
                logs.append(
                    filter_record(
                        {
                            "threat_id": threat_id,
                            "severity": severity,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "application": app,
                            "action": action,
                            "url": url,
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )
            offset = next_offset
        return logs

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract PAN-OS threat logs via struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``panos_threat_logs`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = _detect_panos_version(dump_handle)
        mapper = ELFVAMapper(dump_handle, total_size)

        logs: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _PANT_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _PANT_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_threat_struct(struct_bytes, node_va, fw_version)
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            logs.append(rec)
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
                chained = _parse_threat_struct(buf, va, fw_version)
                if chained is None:
                    continue
                c_rec, c_next = chained
                logs.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not logs:
            logger.warning(
                "PANThreatLogExtractor: 0 threat_log structs matched; falling back to text_pattern scan."
            )
            logs = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"panos_threat_logs": logs}
