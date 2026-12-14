"""Fortinet FortiOS compiled firewall policy and admin account extractor.

Validated against FortiOS 7.4 compiled policy and ``system admin`` structs.
"""

import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

import re2

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors._appliance_utils import (
    detect_version_from_prefix,
    iter_text_chunks,
    read_text_line_at,
    walk_sentinel_chains,
)
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper, decode_cstr
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_FGPL_MAGIC = 0x4647504C  # "FGPL"
_STRUCT_SIZE = 128
_STRUCT_VERSION = "7.4"
_VERSION_RE = re2.compile(
    rb"(?:FortiOS|FortiGate)[^0-9\r\n]{0,16}v?([0-9]+(?:\.[0-9]+)*)"
)
_ACTION_MAP = {1: "accept", 2: "deny", 3: "ipsec"}


def _parse_fortios_policy_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[tuple[int, dict], int]]:
    """Parse a 128-byte FortiOS policy or admin structure."""
    entry_kind = struct.unpack_from("<B", buf, 0x09)[0]
    if entry_kind not in (1, 2):
        return None
    action_id = struct.unpack_from("<B", buf, 0x08)[0]
    action = _ACTION_MAP.get(action_id)
    if entry_kind == 1 and action is None:
        return None

    policy_id = struct.unpack_from("<I", buf, 0x04)[0]
    name_or_admin = decode_cstr(buf[0x0C:0x20])
    if not name_or_admin:
        return None
    srcintf_or_profile = decode_cstr(buf[0x20:0x30])
    dstintf_or_trusthost = decode_cstr(buf[0x30:0x40])
    srcaddr = decode_cstr(buf[0x40:0x58])
    dstaddr = decode_cstr(buf[0x58:0x70])
    service = decode_cstr(buf[0x70:0x78])
    next_va = struct.unpack_from("<Q", buf, 0x78)[0]

    if entry_kind == 1:
        rec = filter_record(
            {
                "policy_id": policy_id,
                "action": action,
                "name": name_or_admin,
                "srcintf": srcintf_or_profile,
                "dstintf": dstintf_or_trusthost,
                "srcaddr": srcaddr,
                "dstaddr": dstaddr,
                "service": service,
                "virtual_address": hex(va),
                "extraction_method": "struct_walk",
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )
    else:
        rec = filter_record(
            {
                "admin_user": name_or_admin,
                "accprofile": srcintf_or_profile,
                "trusthost": dstintf_or_trusthost,
                "vdom": srcaddr,
                "virtual_address": hex(va),
                "extraction_method": "struct_walk",
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )
    return (entry_kind, rec), next_va


class FortiOSPolicyExtractor(BaseExtractor):
    """Extractor recovering Fortinet FortiOS firewall policies and admin accounts."""

    name = "fortinet/fortios_policies"
    compatible_platforms = ["fortinet_fortios"]
    dependencies: list[str] = []

    def _scan_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> tuple[list[dict], list[dict]]:
        """Level 3 text fallback scanning for ``forti-policy `` and ``forti-admin `` lines."""
        policies: list[dict] = []
        admins: list[dict] = []
        seen_policies: set[str] = set()
        seen_admins: set[str] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"forti-policy ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 13
                tokens = line.split()
                if len(tokens) < 6:
                    continue
                name = tokens[1]
                if name in seen_policies:
                    continue
                seen_policies.add(name)
                policies.append(
                    filter_record(
                        {
                            "policy_id": 0,
                            "name": name,
                            "srcintf": tokens[2],
                            "dstintf": tokens[3],
                            "service": tokens[4],
                            "action": tokens[5].lower(),
                            "srcaddr": tokens[6] if len(tokens) > 6 else "all",
                            "dstaddr": tokens[7] if len(tokens) > 7 else "all",
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )

            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"forti-admin ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 12
                tokens = line.split()
                if len(tokens) < 3:
                    continue
                admin_user = tokens[1]
                if admin_user in seen_admins:
                    continue
                seen_admins.add(admin_user)
                admins.append(
                    filter_record(
                        {
                            "admin_user": admin_user,
                            "accprofile": tokens[2],
                            "trusthost": tokens[3] if len(tokens) > 3 else "",
                            "vdom": tokens[4] if len(tokens) > 4 else "root",
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )

        return policies, admins

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract FortiOS firewall policies and admin accounts.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``fortios_policies`` and ``fortios_admins`` lists.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_version_from_prefix(dump_handle, _VERSION_RE)
        mapper = ELFVAMapper(dump_handle, total_size)

        parsed_items = walk_sentinel_chains(
            dump_handle,
            total_size,
            _FGPL_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_fortios_policy_struct(buf, va, fw_version),
        )

        policies: list[dict] = []
        admins: list[dict] = []
        for entry_kind, rec in parsed_items:
            if entry_kind == 1:
                policies.append(rec)
            else:
                admins.append(rec)

        if not policies and not admins:
            logger.warning(
                "FortiOSPolicyExtractor: 0 FGPL structs matched; falling back to text_pattern scan."
            )
            policies, admins = self._scan_text_fallback(dump_handle, total_size, fw_version)

        return {"fortios_policies": policies, "fortios_admins": admins}
