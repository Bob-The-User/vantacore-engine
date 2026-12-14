"""F5 BIG-IP TMM flow and APM VPN session extractor.

Validated against F5 BIG-IP TMOS 17.1 TMM / APM session structures.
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

_F5TM_MAGIC = 0x4635544D  # "F5TM"
_STRUCT_SIZE = 152
_STRUCT_VERSION = "17.1"
_VERSION_RE = re2.compile(
    rb"(?:BIG-IP|TMOS)[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+)*)"
)
_SESSION_TYPE_MAP = {1: "tmm_flow", 2: "apm_vpn"}
_PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP"}


def _parse_f5_session_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[tuple[dict, list[dict]], int]]:
    """Parse a 152-byte F5 BIG-IP TMM/APM session structure."""
    sess_type_id = struct.unpack_from("<B", buf, 0x08)[0]
    session_type = _SESSION_TYPE_MAP.get(sess_type_id)
    if session_type is None:
        return None
    proto_id = struct.unpack_from("<B", buf, 0x09)[0]
    protocol = _PROTO_MAP.get(proto_id, f"PROTO_{proto_id}")

    client_ip = socket.inet_ntoa(buf[0x0C:0x10])
    vs_ip = socket.inet_ntoa(buf[0x10:0x14])
    if not is_valid_ipv4(client_ip) or not is_valid_ipv4(vs_ip):
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    client_port = struct.unpack_from(">H", buf, 0x0A)[0]
    vs_port = struct.unpack_from(">H", buf, 0x14)[0]
    username = decode_cstr(buf[0x18:0x30])
    virtual_server = decode_cstr(buf[0x30:0x48])
    mrh_session = decode_cstr(buf[0x48:0x68])
    key_bytes = buf[0x68:0x88]
    next_va = struct.unpack_from("<Q", buf, 0x88)[0]

    has_mrh = bool(mrh_session)
    mrh_safe = has_mrh and not _is_contaminated(mrh_session)
    has_key = key_bytes != b"\x00" * 32
    struct_secrets: list[dict] = []

    if mrh_safe:
        logger.warning(
            "F5 BIG-IP secret (%s) extracted at 0x%x. Handle with care.",
            "MRHSession",
            va,
        )
        struct_secrets.append(
            filter_record(
                {
                    "secret_type": "MRHSession",
                    "value": mrh_session if include_secrets else None,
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
            "F5 BIG-IP secret (%s) extracted at 0x%x. Handle with care.",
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
            "client_ip": client_ip,
            "client_port": client_port,
            "vs_ip": vs_ip,
            "vs_port": vs_port,
            "username": username,
            "virtual_server": virtual_server,
            "mrh_session": (mrh_session if include_secrets else None) if mrh_safe else None,
            "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
            "redacted": (not include_secrets) if (mrh_safe or has_key) else False,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return (session_rec, struct_secrets), next_va


class F5TMMSessionExtractor(BaseExtractor):
    """Extractor recovering F5 BIG-IP TMM/APM sessions, MRHSession tokens, and secrets."""

    name = "f5/tmm_sessions"
    compatible_platforms = ["f5_bigip"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext MRHSession cookies and keys.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_text_sessions(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``MRHSession=`` lines."""
        sessions: list[dict] = []
        seen: set[str] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"MRHSession=", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 11

                kv = parse_kv_tokens(line)
                mrh = kv.get("mrhsession", "")
                user = kv.get("user", "")
                ip = kv.get("ip", "")
                if not (mrh and user and is_valid_ipv4(ip) and mrh not in seen):
                    continue
                seen.add(mrh)
                mrh_safe = not _is_contaminated(mrh)
                sessions.append(
                    filter_record(
                        {
                            "session_type": "apm_vpn",
                            "protocol": "TCP",
                            "client_ip": ip,
                            "username": user,
                            "virtual_server": kv.get("vs", ""),
                            "mrh_session": (
                                (mrh if self._include_secrets else None) if mrh_safe else None
                            ),
                            "session_key": None,
                            "redacted": (not self._include_secrets) if mrh_safe else False,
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
        """Extract F5 BIG-IP TMM/APM sessions and cached secrets.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``f5_sessions`` and ``f5_secrets``.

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
            _F5TM_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_f5_session_struct(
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
                "F5TMMSessionExtractor: 0 F5TM structs matched; falling back to text_pattern scan."
            )
            sessions = self._scan_text_sessions(dump_handle, total_size, fw_version)

        secret_prefixes: tuple[tuple[bytes, str], ...] = (
            (b"MRHSession=", "MRHSession"),
            (b"LastMRH_Session=", "LastMRH_Session"),
            (b"radius-secret ", "radius-secret"),
        )
        secrets.extend(
            scan_prefixed_secrets(
                dump_handle,
                total_size,
                self._hop_tracker,
                self.__class__.__name__,
                "F5 BIG-IP",
                secret_prefixes,
                fw_version,
                self._include_secrets,
            )
        )

        return {"f5_sessions": sessions, "f5_secrets": secrets}
