"""Access Control List (ACL) extractor for Cisco ASA appliances.

Validated against Cisco ASA 9.14.1.6 ``lina`` ELF64 coredump layouts (9.12-9.16),
with version-tagged layouts for 8.x and 9.17+ derived from Volatility ASA research.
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
    _ACE_MAGIC,
    ASAStructLayout,
    ELFVAMapper,
    decode_cstr,
    detect_asa_firmware_version,
    iter_sentinel_structs,
    read_ascii_at_va,
    read_memory,
    select_layout,
)
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_ACL_PREFIX = b"access-list "
_ACTION_MAP = {1: "permit", 2: "deny"}
_PROTO_MAP = {0: "ip", 1: "icmp", 6: "tcp", 17: "udp"}
_CHUNK_SIZE = 65536
_MAX_HOPS = 500_000


def _format_ip_mask(ip_bytes: bytes, mask_bytes: bytes) -> str:
    """Format an IPv4 address + netmask pair concisely."""
    ip_str = socket.inet_ntoa(ip_bytes)
    mask_str = socket.inet_ntoa(mask_bytes)
    if ip_str == "0.0.0.0" and mask_str == "0.0.0.0":
        return "any"
    if mask_str == "255.255.255.255":
        return f"host {ip_str}"
    return f"{ip_str}/{mask_str}"


def _parse_ace_struct(
    buf: bytes,
    va: int,
    layout: ASAStructLayout,
    fw_version: str,
    mapper: ELFVAMapper,
    backend: TranslationBackend,
) -> Optional[tuple[dict, int]]:
    """Parse a single ``ace_t`` struct buffer into a record and ``next_va``."""
    action_id = struct.unpack_from("<B", buf, layout.ace_action_off)[0]
    action = _ACTION_MAP.get(action_id)
    if action is None:
        return None

    proto_id = struct.unpack_from("<B", buf, layout.ace_proto_off)[0]
    protocol = _PROTO_MAP.get(proto_id)
    if protocol is None:
        return None

    acl_name = decode_cstr(buf[layout.ace_name_off : layout.ace_name_off + layout.ace_name_len])
    if not acl_name:
        return None

    source = _format_ip_mask(
        buf[layout.ace_src_ip_off : layout.ace_src_ip_off + 4],
        buf[layout.ace_src_mask_off : layout.ace_src_mask_off + 4],
    )
    destination = _format_ip_mask(
        buf[layout.ace_dst_ip_off : layout.ace_dst_ip_off + 4],
        buf[layout.ace_dst_mask_off : layout.ace_dst_mask_off + 4],
    )
    src_port = struct.unpack_from(">H", buf, layout.ace_src_port_off)[0]
    dst_port = struct.unpack_from(">H", buf, layout.ace_dst_port_off)[0]
    hit_count = struct.unpack_from("<I", buf, layout.ace_hit_count_off)[0]
    next_va = struct.unpack_from("<Q", buf, layout.ace_next_va_off)[0]

    partial = False
    remark: Optional[str] = None
    if layout.ace_remark_ptr_off is not None:
        remark_ptr = struct.unpack_from("<Q", buf, layout.ace_remark_ptr_off)[0]
        if remark_ptr != 0:
            remark = read_ascii_at_va(mapper, backend, remark_ptr, max_len=128)
            if remark is None:
                partial = True

    rec = filter_record(
        {
            "acl_name": acl_name,
            "action": action,
            "protocol": protocol,
            "source": source,
            "destination": destination,
            "src_port": src_port,
            "dst_port": dst_port,
            "hit_count": hit_count,
            "remark": remark,
            "virtual_address": hex(va),
            "extraction_method": "struct_partial" if partial else "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": layout.version,
        }
    )
    return rec, next_va


class ASAACLRulesExtractor(BaseExtractor):
    """Extractor recovering compiled and textual ACL rules from Cisco ASA dumps."""

    name = "cisco/asa/acl_rules"
    compatible_platforms = ["cisco_asa"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self,
        dump_handle: BinaryIO,
        total_size: int,
        fw_version: str,
    ) -> list[dict]:
        """Level 3 text-pattern fallback for access-list strings."""
        acl_rules: list[dict] = []
        seen_rules: set[str] = set()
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

            pos = 0
            while pos < len(chunk):
                idx = chunk.find(_ACL_PREFIX, pos)
                if idx == -1:
                    break
                snippet = chunk[idx : idx + 256]
                pos = idx + len(_ACL_PREFIX)

                try:
                    line = snippet.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                    if line in seen_rules:
                        continue
                    tokens = line.split()
                    if len(tokens) < 4:
                        continue

                    act_idx = -1
                    action = ""
                    for i, tok in enumerate(tokens):
                        if tok.lower() in ("permit", "deny"):
                            act_idx = i
                            action = tok.lower()
                            break
                    if act_idx == -1:
                        continue

                    acl_name = tokens[1] if len(tokens) > 1 and tokens[0] == "access-list" else tokens[0]
                    protocol = tokens[act_idx + 1] if act_idx + 1 < len(tokens) else "ip"
                    rest = tokens[act_idx + 2 :] if act_idx + 2 < len(tokens) else []

                    source = "any"
                    destination = "any"
                    if len(rest) == 1:
                        source = rest[0]
                    elif len(rest) == 2:
                        source = rest[0]
                        destination = rest[1]
                    elif len(rest) > 2:
                        if rest[0] == "any":
                            source = "any"
                            destination = " ".join(rest[1:])
                        elif rest[0] == "host" and len(rest) > 2:
                            source = f"host {rest[1]}"
                            destination = " ".join(rest[2:])
                        else:
                            half = len(rest) // 2
                            source = " ".join(rest[:half])
                            destination = " ".join(rest[half:])

                    seen_rules.add(line)
                    acl_rules.append(
                        filter_record(
                            {
                                "acl_name": acl_name,
                                "action": action,
                                "protocol": protocol,
                                "source": source,
                                "destination": destination,
                                "extraction_method": "text_pattern",
                                "firmware_version": fw_version,
                                "struct_layout_version": "N/A",
                            }
                        )
                    )
                except Exception:
                    continue

        return acl_rules

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract ASA ACL rules via ``ace_t`` struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``acl_rules`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_asa_firmware_version(dump_handle)
        layout = select_layout(fw_version)
        mapper = ELFVAMapper(dump_handle, total_size)

        acl_rules: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _ACE_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _ACE_MAGIC,
            layout.ace_size,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_ace_struct(
                struct_bytes, node_va, layout, fw_version, mapper, backend
            )
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            acl_rules.append(rec)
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

                buf = read_memory(mapper, backend, va, layout.ace_size)
                if buf is None or buf[:4] != sentinel_bytes:
                    continue
                chained = _parse_ace_struct(
                    buf, va, layout, fw_version, mapper, backend
                )
                if chained is None:
                    continue
                c_rec, c_next = chained
                acl_rules.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not acl_rules:
            logger.warning(
                "ASAACLRulesExtractor: 0 ace_t structs matched; falling back to text_pattern scan."
            )
            acl_rules = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"acl_rules": acl_rules}
