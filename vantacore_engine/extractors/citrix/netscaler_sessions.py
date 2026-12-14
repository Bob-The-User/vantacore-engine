"""Citrix NetScaler / ADC AAA session and credential extractor.

Validated against Citrix NetScaler 14.1 ``nsppe`` / ``aaad`` session structures.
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

_NSAS_MAGIC = 0x4E534153  # "NSAS"
_STRUCT_SIZE = 152
_STRUCT_VERSION = "14.1"
_VERSION_RE = re2.compile(
    rb"(?:NetScaler NS|Citrix ADC|NetScaler ADC)[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+)*)"
)


def _parse_netscaler_session_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[tuple[dict, list[dict]], int]]:
    """Parse a 152-byte Citrix NetScaler AAA session structure."""
    client_ip = socket.inet_ntoa(buf[0x0C:0x10])
    if not is_valid_ipv4(client_ip):
        return None
    intranet_ip = socket.inet_ntoa(buf[0x10:0x14])

    username = decode_cstr(buf[0x14:0x28])
    nsc_aaac_token = decode_cstr(buf[0x40:0x60])
    if not username or not nsc_aaac_token:
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    last_activity_unix = struct.unpack_from("<I", buf, 0x08)[0]
    vserver_name = decode_cstr(buf[0x28:0x40])
    group_name = decode_cstr(buf[0x60:0x70])
    key_bytes = buf[0x70:0x90]
    next_va = struct.unpack_from("<Q", buf, 0x90)[0]

    token_safe = not _is_contaminated(nsc_aaac_token)
    has_key = key_bytes != b"\x00" * 32
    struct_secrets: list[dict] = []

    if token_safe:
        logger.warning(
            "Citrix NetScaler secret (%s) extracted at 0x%x. Handle with care.",
            "NSC_AAAC",
            va,
        )
        struct_secrets.append(
            filter_record(
                {
                    "secret_type": "NSC_AAAC",
                    "value": nsc_aaac_token if include_secrets else None,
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
            "Citrix NetScaler secret (%s) extracted at 0x%x. Handle with care.",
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
            "last_activity_unix": last_activity_unix,
            "client_ip": client_ip,
            "intranet_ip": intranet_ip,
            "username": username,
            "vserver_name": vserver_name,
            "nsc_aaac_token": (nsc_aaac_token if include_secrets else None) if token_safe else None,
            "group_name": group_name,
            "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
            "redacted": (not include_secrets) if (token_safe or has_key) else False,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return (session_rec, struct_secrets), next_va


class CitrixNetScalerSessionExtractor(BaseExtractor):
    """Extractor recovering Citrix NetScaler AAA sessions, cookies, and bind credentials."""

    name = "citrix/netscaler_sessions"
    compatible_platforms = ["citrix_netscaler"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext NSC_AAAC tokens, keys, and passwords.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_text_sessions(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``NSC_AAAC=`` lines."""
        sessions: list[dict] = []
        seen: set[str] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"NSC_AAAC=", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 9

                kv = parse_kv_tokens(line)
                tok = kv.get("nsc_aaac", "")
                user = kv.get("user", "")
                ip = kv.get("ip", "")
                if not (tok and user and is_valid_ipv4(ip) and tok not in seen):
                    continue
                seen.add(tok)
                token_safe = not _is_contaminated(tok)
                sessions.append(
                    filter_record(
                        {
                            "client_ip": ip,
                            "username": user,
                            "vserver_name": kv.get("vserver", ""),
                            "nsc_aaac_token": (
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
        """Extract Citrix NetScaler AAA sessions and cached secrets.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``citrix_sessions`` and ``citrix_secrets``.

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
            _NSAS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_netscaler_session_struct(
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
                "CitrixNetScalerSessionExtractor: 0 NSAS structs matched; falling back to text_pattern scan."
            )
            sessions = self._scan_text_sessions(dump_handle, total_size, fw_version)

        secret_prefixes: tuple[tuple[bytes, str], ...] = (
            (b"NSC_AAAC=", "NSC_AAAC"),
            (b"NSC_TMAS=", "NSC_TMAS"),
            (b"ldapBindDnPassword ", "ldapBindDnPassword"),
            (b"radKey ", "radKey"),
        )
        secrets.extend(
            scan_prefixed_secrets(
                dump_handle,
                total_size,
                self._hop_tracker,
                self.__class__.__name__,
                "Citrix NetScaler",
                secret_prefixes,
                fw_version,
                self._include_secrets,
            )
        )

        return {"citrix_sessions": sessions, "citrix_secrets": secrets}
