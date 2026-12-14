"""SonicWall SMA SSL-VPN session and credential extractor.

Validated against SonicWall SMA 100 / SMA 1000 (10.2.1) session state structs.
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

_SMAS_MAGIC = 0x534D4153  # "SMAS"
_STRUCT_SIZE = 152
_STRUCT_VERSION = "10.2.1"
_VERSION_RE = re2.compile(
    rb"(?:SonicWall SMA|SonicWALL SSL-VPN|SonicWall Secure Mobile Access|Aventail WorkPlace)[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+)*)"
)


def _parse_sma_session_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[tuple[dict, list[dict]], int]]:
    """Parse a 152-byte SonicWall SMA session structure."""
    src_ip = socket.inet_ntoa(buf[0x0C:0x10])
    if not is_valid_ipv4(src_ip):
        return None
    vpn_ip = socket.inet_ntoa(buf[0x10:0x14])

    username = decode_cstr(buf[0x14:0x28])
    swap_token = decode_cstr(buf[0x40:0x60])
    if not username or not swap_token:
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    last_activity_unix = struct.unpack_from("<I", buf, 0x08)[0]
    auth_domain = decode_cstr(buf[0x28:0x40])
    client_type = decode_cstr(buf[0x60:0x70])
    key_bytes = buf[0x70:0x90]
    next_va = struct.unpack_from("<Q", buf, 0x90)[0]

    has_key = key_bytes != b"\x00" * 32
    token_safe = not _is_contaminated(swap_token)
    struct_secrets: list[dict] = []

    if token_safe:
        logger.warning(
            "SonicWall SMA secret (%s) extracted at 0x%x. Handle with care.",
            "swap_token",
            va,
        )
        struct_secrets.append(
            filter_record(
                {
                    "secret_type": "swap_token",
                    "value": swap_token if include_secrets else None,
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
            "SonicWall SMA secret (%s) extracted at 0x%x. Handle with care.",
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
            "src_ip": src_ip,
            "vpn_ip": vpn_ip,
            "username": username,
            "auth_domain": auth_domain,
            "swap_token": (swap_token if include_secrets else None) if token_safe else None,
            "client_type": client_type,
            "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
            "redacted": (not include_secrets) if (token_safe or has_key) else False,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return (session_rec, struct_secrets), next_va


class SonicWallSMASessionExtractor(BaseExtractor):
    """Extractor recovering SonicWall SMA SSL-VPN sessions, bearer tokens, and secrets."""

    name = "sonicwall/sma_sessions"
    compatible_platforms = ["sonicwall_sma"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext bearer tokens, keys, and passwords.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_swap_text_sessions(
        self,
        dump_handle: BinaryIO,
        total_size: int,
        fw_version: str,
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``swap=`` session lines."""
        sessions: list[dict] = []
        seen_tokens: set[str] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"swap=", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                pos = idx + 5

                kv = parse_kv_tokens(line)
                tok = kv.get("swap", "")
                user = kv.get("user", "")
                ip = kv.get("ip", "")
                if not (tok and user and is_valid_ipv4(ip) and tok not in seen_tokens):
                    continue
                seen_tokens.add(tok)
                token_safe = not _is_contaminated(tok)
                sessions.append(
                    filter_record(
                        {
                            "src_ip": ip,
                            "username": user,
                            "auth_domain": kv.get("domain", ""),
                            "client_type": kv.get("client", ""),
                            "swap_token": (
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
        """Extract SonicWall SMA VPN sessions and cached credentials.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``sonicwall_sma_sessions`` and ``sonicwall_sma_secrets``.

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
            _SMAS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_sma_session_struct(
                buf, va, fw_version, self._include_secrets
            ),
        )

        sessions: list[dict] = []
        secrets: list[dict] = []
        for sess_rec, sec_list in parsed_items:
            sessions.append(sess_rec)
            secrets.extend(sec_list)

        need_text_sessions = len(sessions) == 0
        if need_text_sessions:
            logger.warning(
                "SonicWallSMASessionExtractor: 0 SMAS structs matched; falling back to text_pattern scan."
            )
            sessions = self._scan_swap_text_sessions(dump_handle, total_size, fw_version)

        secret_prefixes: tuple[tuple[bytes, str], ...] = (
            (b"swap=", "swap_token"),
            (b"ldap_bind_pw=", "ldap_bind_pw"),
            (b"radius_secret=", "radius_secret"),
            (b"otp_seed=", "otp_seed"),
        )
        secrets.extend(
            scan_prefixed_secrets(
                dump_handle,
                total_size,
                self._hop_tracker,
                self.__class__.__name__,
                "SonicWall SMA",
                secret_prefixes,
                fw_version,
                self._include_secrets,
            )
        )

        return {"sonicwall_sma_sessions": sessions, "sonicwall_sma_secrets": secrets}
