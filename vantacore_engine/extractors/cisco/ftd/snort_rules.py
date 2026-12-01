"""Cisco Firepower Threat Defense (FTD) Snort IPS rule extractor.

Validated against Cisco FTD 7.x Snort 3 rule compilation structures.
"""

from collections import deque
import logging
from pathlib import Path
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

_SNRT_MAGIC = 0x534E5254  # "SNRT"
_STRUCT_SIZE = 96
_STRUCT_VERSION = "7.0"
_ACTION_MAP = {1: "alert", 2: "drop", 3: "reject", 4: "pass", 5: "log"}
_PROTO_MAP = {1: "icmp", 6: "tcp", 17: "udp", 0: "ip"}
_VERSION_RE = re2.compile(rb"Cisco Firepower Threat Defense[^0-9\r\n]{0,20}([0-9]+(?:\.[0-9]+)+)")
_SNORT_TEXT_RE = re2.compile(
    r'^(alert|drop|reject|pass|log)\s+(tcp|udp|icmp|ip)\b.*?\bmsg:"([^"]+)".*?\bsid:(\d+)'
)
_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def _detect_ftd_version(dump_handle: BinaryIO) -> str:
    """Detect Cisco FTD firmware version string from dump prefix."""
    dump_handle.seek(0)
    buf = dump_handle.read(256 * 1024)
    dump_handle.seek(0)
    m = _VERSION_RE.search(buf)
    return m.group(1).decode("ascii", errors="ignore") if m else "unknown"


def _parse_snort_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[dict, int]]:
    """Parse a 96-byte ``snort_rule_t`` struct."""
    action_id = struct.unpack_from("<B", buf, 0x10)[0]
    proto_id = struct.unpack_from("<B", buf, 0x11)[0]
    action = _ACTION_MAP.get(action_id)
    proto = _PROTO_MAP.get(proto_id)
    if action is None or proto is None:
        return None

    gid = struct.unpack_from("<I", buf, 0x04)[0]
    sid = struct.unpack_from("<I", buf, 0x08)[0]
    rev = struct.unpack_from("<I", buf, 0x0C)[0]
    classtype = decode_cstr(buf[0x14:0x28])
    msg = decode_cstr(buf[0x28:0x50])
    next_va = struct.unpack_from("<Q", buf, 0x50)[0]
    if sid == 0 or not msg:
        return None

    rec = filter_record(
        {
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "action": action,
            "protocol": proto,
            "classtype": classtype,
            "msg": msg,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return rec, next_va


class FTDSnortRulesExtractor(BaseExtractor):
    """Extractor recovering compiled Snort IPS rules from Cisco FTD memory."""

    name = "cisco/ftd/snort_rules"
    compatible_platforms = ["cisco_ftd"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for Snort rule definitions."""
        rules: list[dict] = []
        seen_sids: set[int] = set()
        offset = 0
        prefixes = (b"alert tcp", b"drop tcp", b"alert udp", b"drop udp", b"alert ip", b"drop ip")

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

            for prefix in prefixes:
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(prefix, pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    if idx + 256 <= len(chunk) or phys_off + 256 > total_size:
                        raw_line = chunk[idx : idx + 256]
                    else:
                        dump_handle.seek(phys_off)
                        raw_line = dump_handle.read(256)
                    pos = idx + len(prefix)
                    line = raw_line.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                    m = _SNORT_TEXT_RE.search(line)
                    if m is None:
                        continue
                    sid = int(m.group(4))
                    if sid in seen_sids:
                        continue
                    seen_sids.add(sid)
                    rules.append(
                        filter_record(
                            {
                                "gid": 1,
                                "sid": sid,
                                "rev": 1,
                                "action": m.group(1),
                                "protocol": m.group(2),
                                "classtype": "",
                                "msg": m.group(3),
                                "physical_offset": phys_off,
                                "extraction_method": "text_pattern",
                                "firmware_version": fw_version,
                                "struct_layout_version": "N/A",
                            }
                        )
                    )
            offset = next_offset
        return rules

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract Cisco FTD Snort rules via struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``ftd_snort_rules`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = _detect_ftd_version(dump_handle)
        mapper = ELFVAMapper(dump_handle, total_size)

        rules: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _SNRT_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _SNRT_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_snort_struct(struct_bytes, node_va, fw_version)
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            rules.append(rec)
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
                chained = _parse_snort_struct(buf, va, fw_version)
                if chained is None:
                    continue
                c_rec, c_next = chained
                rules.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not rules:
            logger.warning(
                "FTDSnortRulesExtractor: 0 snort_rule_t structs matched; falling back to text_pattern scan."
            )
            rules = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"ftd_snort_rules": rules}
