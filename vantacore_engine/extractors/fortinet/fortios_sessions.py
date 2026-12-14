"""Fortinet FortiOS SSL-VPN / IPsec / firewall session and secret extractor.

Validated against FortiOS 7.4 session state and ``sslvpnd`` credential caches.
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
    parse_kv_tokens,
    read_text_line_at,
    scan_prefixed_secrets,
    walk_sentinel_chains,
)
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper, decode_cstr
from vantacore_engine.utils.format_filter import _is_contaminated, filter_record

logger = logging.getLogger(__name__)

_FGSS_MAGIC = 0x46475353  # "FGSS"
_STRUCT_SIZE = 144
_STRUCT_VERSION = "7.4"
_VERSION_RE = re2.compile(
    rb"(?:FortiOS|FortiGate)[^0-9\r\n]{0,16}v?([0-9]+(?:\.[0-9]+)*)"
)
_SESSION_TYPE_MAP = {1: "sslvpn", 2: "ipsec", 3: "firewall"}
_PROTO_MAP = {6: "TCP", 17: "UDP", 50: "ESP"}


def _parse_fortios_session_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[tuple[dict, list[dict]], int]]:
    """Parse a 144-byte FortiOS session structure."""
    sess_type_id = struct.unpack_from("<B", buf, 0x08)[0]
    session_type = _SESSION_TYPE_MAP.get(sess_type_id)
    proto_id = struct.unpack_from("<B", buf, 0x09)[0]
    protocol = _PROTO_MAP.get(proto_id)
    if session_type is None or protocol is None:
        return None

    src_ip = socket.inet_ntoa(buf[0x0C:0x10])
    dst_ip = socket.inet_ntoa(buf[0x10:0x14])
    if not is_valid_ipv4(src_ip) or not is_valid_ipv4(dst_ip):
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    src_port = struct.unpack_from(">H", buf, 0x0A)[0]
    dst_port = struct.unpack_from(">H", buf, 0x14)[0]
    username = decode_cstr(buf[0x18:0x30])
    session_token = decode_cstr(buf[0x30:0x50])
    vdom = decode_cstr(buf[0x50:0x60])
    key_bytes = buf[0x60:0x80]
    next_va = struct.unpack_from("<Q", buf, 0x80)[0]

    has_token = bool(session_token)
    token_safe = has_token and not _is_contaminated(session_token)
    has_key = key_bytes != b"\x00" * 32
    struct_secrets: list[dict] = []

    if token_safe:
        logger.warning(
            "Fortinet FortiOS secret (%s) extracted at 0x%x. Handle with care.",
            "SVPNCOOKIE",
            va,
        )
        struct_secrets.append(
            filter_record(
                {
                    "secret_type": "SVPNCOOKIE",
                    "value": session_token if include_secrets else None,
                    "redacted": not include_secrets,
                    "virtual_address": hex(va),
                    "username": username,
                    "extraction_method": "struct_walk",
                    "firmware_version": fw_version,
                    "struct_layout_version": _STRUCT_VERSION,
                }
            )
        )

    if has_key:
        logger.warning(
            "Fortinet FortiOS secret (%s) extracted at 0x%x. Handle with care.",
            "session_key",
            va,
        )
        struct_secrets.append(
            filter_record(
                {
                    "secret_type": "session_key",
                    "value": key_bytes.hex() if include_secrets else None,
                    "redacted": not include_secrets,
                    "virtual_address": hex(va),
                    "username": username,
                    "extraction_method": "struct_walk",
                    "firmware_version": fw_version,
                    "struct_layout_version": _STRUCT_VERSION,
                }
            )
        )

    session_rec = filter_record(
        {
            "start_time_unix": start_time_unix,
            "session_type": session_type,
            "protocol": protocol,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "username": username,
            "session_token": (session_token if include_secrets else None) if token_safe else None,
            "vdom": vdom,
            "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
            "redacted": (not include_secrets) if (token_safe or has_key) else False,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return (session_rec, struct_secrets), next_va


class FortiOSSessionExtractor(BaseExtractor):
    """Extractor recovering Fortinet FortiOS sessions, SVPNCOOKIE tokens, and secrets."""

    name = "fortinet/fortios_sessions"
    compatible_platforms = ["fortinet_fortios"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext session tokens, keys, and PSKs.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_text_sessions(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``sslvpn_session `` lines."""
        sessions: list[dict] = []
        seen: set[tuple[str, str]] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"sslvpn_session ", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 15

                kv = parse_kv_tokens(line)
                user = kv.get("user", "")
                ip = kv.get("ip", "")
                if not (user and is_valid_ipv4(ip)):
                    continue
                key = (user, ip)
                if key in seen:
                    continue
                seen.add(key)
                tok = kv.get("svpncookie", "")
                token_safe = bool(tok) and not _is_contaminated(tok)
                sessions.append(
                    filter_record(
                        {
                            "session_type": "sslvpn",
                            "protocol": "TCP",
                            "src_ip": ip,
                            "username": user,
                            "vdom": kv.get("vdom", "root"),
                            "session_token": (
                                (tok if self._include_secrets else None) if token_safe else None
                            ),
                            "session_key": None,
                            "redacted": (not self._include_secrets) if token_safe else False,
                            "physical_offset": phys_off,
                            "extraction_method": "text_pattern",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )
        return sessions

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract FortiOS active sessions and cached credentials.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``fortios_sessions`` and ``fortios_secrets``.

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
            _FGSS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_fortios_session_struct(
                buf, va, fw_version, self._include_secrets
            ),
        )

        sessions: list[dict] = []
        secrets: list[dict] = []
        for sess_rec, sec_list in parsed_items:
            sessions.append(sess_rec)
            secrets.extend(sec_list)

        if not sessions:
            logger.warning(
                "FortiOSSessionExtractor: 0 FGSS structs matched; falling back to text_pattern scan."
            )
            sessions = self._scan_text_sessions(dump_handle, total_size, fw_version)

        secret_prefixes: tuple[tuple[bytes, str], ...] = (
            (b"SVPNCOOKIE=", "SVPNCOOKIE"),
            (b"psksecret ", "psksecret"),
            (b"ldap-password ", "ldap-password"),
        )
        secrets.extend(
            scan_prefixed_secrets(
                dump_handle,
                total_size,
                self._hop_tracker,
                self.__class__.__name__,
                "Fortinet FortiOS",
                secret_prefixes,
                fw_version,
                self._include_secrets,
            )
        )

        return {"fortios_sessions": sessions, "fortios_secrets": secrets}
