"""Palo Alto PAN-OS compiled security policy extractor.

Validated against PAN-OS 10.2 data plane compiled policy rule structure.
"""

from collections import deque
import logging
from pathlib import Path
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
from vantacore_engine.extractors.paloalto.sessions import _detect_panos_version
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_PANP_MAGIC = 0x50414E50  # "PANP"
_STRUCT_SIZE = 96
_STRUCT_VERSION = "10.2"
_ACTION_MAP = {
    1: "allow",
    2: "deny",
    3: "drop",
    4: "reset-client",
    5: "reset-server",
}
_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def _parse_policy_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[dict, int]]:
    """Parse a 96-byte PAN-OS policy rule struct."""
    action_id = struct.unpack_from("<B", buf, 0x04)[0]
    action = _ACTION_MAP.get(action_id)
    if action is None:
        return None

    rule_name = decode_cstr(buf[0x08:0x20])
    if not rule_name:
        return None
    src_zone = decode_cstr(buf[0x20:0x30])
    dst_zone = decode_cstr(buf[0x30:0x40])
    application = decode_cstr(buf[0x40:0x50])
    profile_group = decode_cstr(buf[0x50:0x58])
    next_va = struct.unpack_from("<Q", buf, 0x58)[0]

    rec = filter_record(
        {
            "rule_name": rule_name,
            "action": action,
            "src_zone": src_zone,
            "dst_zone": dst_zone,
            "application": application,
            "profile_group": profile_group,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return rec, next_va


class PANPolicyExtractor(BaseExtractor):
    """Extractor recovering Palo Alto PAN-OS compiled security policies."""

    name = "paloalto/policies"
    compatible_platforms = ["paloalto_panos"]
    dependencies: list[str] = []

    def _run_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``pan-policy `` rules."""
        policies: list[dict] = []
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
                idx = chunk.find(b"pan-policy ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                if idx + 160 <= len(chunk) or phys_off + 160 > total_size:
                    raw_line = chunk[idx : idx + 160]
                else:
                    dump_handle.seek(phys_off)
                    raw_line = dump_handle.read(160)
                pos = idx + 11
                line = raw_line.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                tokens = line.split()
                if len(tokens) < 6:
                    continue
                rule_name = tokens[1]
                if rule_name in seen:
                    continue
                seen.add(rule_name)
                policies.append(
                    filter_record(
                        {
                            "rule_name": rule_name,
                            "src_zone": tokens[2],
                            "dst_zone": tokens[3],
                            "application": tokens[4],
                            "action": tokens[5].lower(),
                            "profile_group": "",
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )
            offset = next_offset
        return policies

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract PAN-OS security policy rules via struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``panos_policies`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = _detect_panos_version(dump_handle)
        mapper = ELFVAMapper(dump_handle, total_size)

        policies: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _PANP_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _PANP_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_policy_struct(struct_bytes, node_va, fw_version)
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            policies.append(rec)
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
                chained = _parse_policy_struct(buf, va, fw_version)
                if chained is None:
                    continue
                c_rec, c_next = chained
                policies.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not policies:
            logger.warning(
                "PANPolicyExtractor: 0 policy structs matched; falling back to text_pattern scan."
            )
            policies = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"panos_policies": policies}
