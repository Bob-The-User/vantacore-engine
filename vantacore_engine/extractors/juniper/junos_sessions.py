"""Juniper Junos OS flowd session, rpd route, and kmd secret extractor.

Validated against Junos OS 23.2 ``flowd`` / ``rpd`` / ``kmd`` structures.
"""

import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO, Optional

import re2

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors._appliance_utils import (
    detect_version_from_prefix,
    is_valid_ipv4,
    iter_text_chunks,
    read_text_line_at,
    scan_prefixed_secrets,
    walk_sentinel_chains,
)
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper, decode_cstr
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_JNSS_MAGIC = 0x4A4E5353  # "JNSS"
_STRUCT_SIZE = 144
_STRUCT_VERSION = "23.2"
_VERSION_RE = re2.compile(
    rb"JUNOS[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+(?:R[0-9.]+)?)*)"
)
_PROTO_MAP = {
    6: "TCP",
    17: "UDP",
    1: "ICMP",
    2: "BGP",
    3: "OSPF",
    4: "STATIC",
}


def _parse_junos_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[tuple[int, dict, Optional[dict]], int]]:
    """Parse a 144-byte Juniper Junos flowd session or rpd route struct."""
    entry_kind = struct.unpack_from("<B", buf, 0x08)[0]
    if entry_kind not in (1, 2):
        return None
    proto_id = struct.unpack_from("<B", buf, 0x09)[0]
    protocol = _PROTO_MAP.get(proto_id)
    if protocol is None:
        return None

    src_ip_or_prefix = socket.inet_ntoa(buf[0x0C:0x10])
    dst_ip_or_nexthop = socket.inet_ntoa(buf[0x10:0x14])
    if not is_valid_ipv4(src_ip_or_prefix) or not is_valid_ipv4(dst_ip_or_nexthop):
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    src_port = struct.unpack_from(">H", buf, 0x0A)[0]
    dst_port_or_prefixlen = struct.unpack_from(">H", buf, 0x14)[0]
    src_zone_or_iface = decode_cstr(buf[0x18:0x28])
    dst_zone = decode_cstr(buf[0x28:0x38])
    policy_name = decode_cstr(buf[0x38:0x50])
    key_bytes = buf[0x50:0x70]
    next_va = struct.unpack_from("<Q", buf, 0x80)[0]

    has_key = key_bytes != b"\x00" * 32
    secret_rec: Optional[dict] = None
    if has_key:
        logger.warning(
            "Juniper Junos secret (%s) extracted at 0x%x. Handle with care.",
            "session_key",
            va,
        )
        secret_rec = filter_record(
            {
                "secret_type": "session_key",
                "value": key_bytes.hex() if include_secrets else None,
                "redacted": not include_secrets,
                "virtual_address": hex(va),
                "policy_name": policy_name,
                "extraction_method": "struct_walk",
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )

    if entry_kind == 1:
        rec = filter_record(
            {
                "start_time_unix": start_time_unix,
                "protocol": protocol,
                "src_ip": src_ip_or_prefix,
                "src_port": src_port,
                "dst_ip": dst_ip_or_nexthop,
                "dst_port": dst_port_or_prefixlen,
                "src_zone": src_zone_or_iface,
                "dst_zone": dst_zone,
                "policy_name": policy_name,
                "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
                "redacted": (not include_secrets) if has_key else False,
                "virtual_address": hex(va),
                "extraction_method": "struct_walk",
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )
    else:
        rec = filter_record(
            {
                "protocol": protocol,
                "prefix": f"{src_ip_or_prefix}/{dst_port_or_prefixlen}",
                "next_hop": dst_ip_or_nexthop,
                "interface": src_zone_or_iface,
                "routing_instance": dst_zone or "inet.0",
                "policy_name": policy_name,
                "virtual_address": hex(va),
                "extraction_method": "struct_walk",
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )
    return (entry_kind, rec, secret_rec), next_va


class JunosSessionExtractor(BaseExtractor):
    """Extractor recovering Juniper Junos flowd sessions, rpd routes, and kmd secrets."""

    name = "juniper/junos_sessions"
    compatible_platforms = ["juniper_junos"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext session keys and PSKs/secrets.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_text_fallback(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> tuple[list[dict], list[dict]]:
        """Level 3 text fallback scanning for ``junos-session `` and ``junos-route `` lines."""
        sessions: list[dict] = []
        routes: list[dict] = []
        seen_sessions: set[tuple[str, str, str]] = set()
        seen_routes: set[tuple[str, str]] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"junos-session ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 14
                tokens = line.split()
                if len(tokens) < 5:
                    continue
                proto, src_ep, dst_ep, policy_name = tokens[1], tokens[2], tokens[3], tokens[4]
                src_ip, _, src_p = src_ep.partition(":")
                dst_ip, _, dst_p = dst_ep.partition(":")
                if not (is_valid_ipv4(src_ip) and is_valid_ipv4(dst_ip)):
                    continue
                dedup = (proto, src_ep, dst_ep)
                if dedup in seen_sessions:
                    continue
                seen_sessions.add(dedup)
                sessions.append(
                    filter_record(
                        {
                            "protocol": proto.upper(),
                            "src_ip": src_ip,
                            "src_port": int(src_p) if src_p.isdigit() else 0,
                            "dst_ip": dst_ip,
                            "dst_port": int(dst_p) if dst_p.isdigit() else 0,
                            "policy_name": policy_name,
                            "session_key": None,
                            "redacted": False,
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )

            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"junos-route ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 12
                tokens = line.split()
                if len(tokens) < 5:
                    continue
                proto, prefix, next_hop, iface = tokens[1], tokens[2], tokens[3], tokens[4]
                prefix_ip = prefix.split("/", 1)[0]
                if not (is_valid_ipv4(prefix_ip) and is_valid_ipv4(next_hop)):
                    continue
                dedup_r = (prefix, next_hop)
                if dedup_r in seen_routes:
                    continue
                seen_routes.add(dedup_r)
                routes.append(
                    filter_record(
                        {
                            "protocol": proto.upper(),
                            "prefix": prefix,
                            "next_hop": next_hop,
                            "interface": iface,
                            "routing_instance": "inet.0",
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )

        return sessions, routes

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract Juniper Junos sessions, routes, and cached secrets.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``junos_sessions``, ``junos_routes``, and ``junos_secrets``.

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
            _JNSS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_junos_struct(
                buf, va, fw_version, self._include_secrets
            ),
        )

        sessions: list[dict] = []
        routes: list[dict] = []
        secrets: list[dict] = []
        for entry_kind, rec, sec_rec in parsed_items:
            if entry_kind == 1:
                sessions.append(rec)
            else:
                routes.append(rec)
            if sec_rec is not None:
                secrets.append(sec_rec)

        if not sessions and not routes:
            logger.warning(
                "JunosSessionExtractor: 0 JNSS structs matched; falling back to text_pattern scan."
            )
            sessions, routes = self._scan_text_fallback(dump_handle, total_size, fw_version)

        secret_prefixes: tuple[tuple[bytes, str], ...] = (
            (b"pre-shared-key ", "pre-shared-key"),
            (b"tacplus-secret ", "tacplus-secret"),
            (b"radius-secret ", "radius-secret"),
        )
        secrets.extend(
            scan_prefixed_secrets(
                dump_handle,
                total_size,
                self._hop_tracker,
                self.__class__.__name__,
                "Juniper Junos",
                secret_prefixes,
                fw_version,
                self._include_secrets,
            )
        )

        return {
            "junos_sessions": sessions,
            "junos_routes": routes,
            "junos_secrets": secrets,
        }
