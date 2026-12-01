"""Ivanti Pulse Secure / Connect Secure SSL VPN session and credential extractor.

Validated against Pulse Connect Secure 9.1R11 session state and credential caches.
"""

from collections import deque
import logging
from pathlib import Path
import socket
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
from vantacore_engine.utils.format_filter import _is_contaminated, filter_record

logger = logging.getLogger(__name__)

_PULS_MAGIC = 0x50554C53  # "PULS"
_STRUCT_SIZE = 136
_STRUCT_VERSION = "9.1R11"
_VERSION_RE = re2.compile(
    rb"(?:Pulse Secure|Ivanti Connect Secure)[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+(?:R[0-9.]+)?)*)"
)
_CHUNK_SIZE = 65536
_OVERLAP = 16
_MAX_HOPS = 500_000


def _detect_ivanti_version(dump_handle: BinaryIO) -> str:
    """Detect Ivanti / Pulse Secure firmware version from dump prefix."""
    dump_handle.seek(0)
    buf = dump_handle.read(256 * 1024)
    dump_handle.seek(0)
    m = _VERSION_RE.search(buf)
    return m.group(1).decode("ascii", errors="ignore") if m else "unknown"


def _is_valid_ip(s: str) -> bool:
    """Validate non-zero/non-broadcast dotted IPv4 string."""
    if s in ("0.0.0.0", "255.255.255.255"):
        return False
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _extract_ascii_token(buf: bytes, offset: int, max_len: int = 128) -> Optional[str]:
    """Extract printable ASCII token up to whitespace or NUL."""
    end = offset
    limit = min(len(buf), offset + max_len)
    while end < limit:
        b = buf[end]
        if b in (0, 9, 10, 13, 32) or b < 32 or b > 126:
            break
        end += 1
    if end == offset:
        return None
    token = buf[offset:end].decode("ascii", errors="ignore").strip()
    return token if token else None


def _parse_pulse_struct(
    buf: bytes,
    va: int,
    fw_version: str,
    include_secrets: bool,
) -> Optional[tuple[dict, Optional[dict], int]]:
    """Parse a 136-byte ``pulse_session_t`` struct into session, secret, and ``next_va``."""
    src_ip = socket.inet_ntoa(buf[0x08:0x0C])
    if not _is_valid_ip(src_ip):
        return None

    username = decode_cstr(buf[0x0C:0x20])
    session_id = decode_cstr(buf[0x20:0x40])
    if not username or not session_id:
        return None

    start_time_unix = struct.unpack_from("<I", buf, 0x04)[0]
    auth_realm = decode_cstr(buf[0x40:0x50])
    role = decode_cstr(buf[0x50:0x60])
    key_bytes = buf[0x60:0x80]
    next_va = struct.unpack_from("<Q", buf, 0x80)[0]

    has_key = key_bytes != b"\x00" * 32
    secret_rec: Optional[dict] = None
    if has_key:
        logger.warning(
            "Ivanti secret (%s) extracted at 0x%x. Handle with care.",
            "session_key",
            va,
        )
        secret_rec = filter_record(
            {
                "secret_type": "session_key",
                "value": key_bytes.hex() if include_secrets else None,
                "redacted": not include_secrets,
                "virtual_address": hex(va),
                "username": username,
                "firmware_version": fw_version,
                "struct_layout_version": _STRUCT_VERSION,
            }
        )

    session_rec = filter_record(
        {
            "start_time_unix": start_time_unix,
            "src_ip": src_ip,
            "username": username,
            "session_id": session_id,
            "auth_realm": auth_realm,
            "role": role,
            "session_key": (key_bytes.hex() if include_secrets else None) if has_key else None,
            "redacted": (not include_secrets) if has_key else False,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return session_rec, secret_rec, next_va


class IvantiPulseSessionExtractor(BaseExtractor):
    """Extractor recovering Ivanti Pulse Secure VPN sessions and cached secrets."""

    name = "ivanti/pulse_sessions"
    compatible_platforms = ["ivanti_pulsesecure"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize extractor with secret-redaction control.

        Args:
            include_secrets: If True, include plaintext session keys and bind secrets.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _scan_text_secrets_and_dsid(
        self,
        dump_handle: BinaryIO,
        total_size: int,
        fw_version: str,
        collect_sessions: bool,
    ) -> tuple[list[dict], list[dict]]:
        """Scan for LDAP/RADIUS bind secrets and optionally DSID session lines."""
        sessions: list[dict] = []
        secrets: list[dict] = []
        seen_secret_offsets: set[int] = set()
        seen_dsids: set[str] = set()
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

            for prefix, secret_type in (
                (b"ldap-bind-password ", "ldap-bind-password"),
                (b"radius-secret ", "radius-secret"),
            ):
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(prefix, pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx + len(prefix)
                    pos = idx + len(prefix)
                    if idx + len(prefix) + 64 <= len(chunk) or phys_off + 64 > total_size:
                        token = _extract_ascii_token(chunk, idx + len(prefix), 64)
                    else:
                        dump_handle.seek(phys_off)
                        buf = dump_handle.read(64)
                        token = _extract_ascii_token(buf, 0, 64)

                    bucket = phys_off // 64
                    if token and not _is_contaminated(token) and bucket not in seen_secret_offsets:
                        seen_secret_offsets.add(bucket)
                        logger.warning(
                            "Ivanti secret (%s) extracted at 0x%x. Handle with care.",
                            secret_type,
                            phys_off,
                        )
                        secrets.append(
                            filter_record(
                                {
                                    "secret_type": secret_type,
                                    "value": token if self._include_secrets else None,
                                    "redacted": not self._include_secrets,
                                    "physical_offset": phys_off,
                                    "firmware_version": fw_version,
                                    "struct_layout_version": "N/A",
                                }
                            )
                        )

            if collect_sessions:
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(b"DSID=", pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    if idx + 200 <= len(chunk) or phys_off + 200 > total_size:
                        raw_line = chunk[idx : idx + 200]
                    else:
                        dump_handle.seek(phys_off)
                        raw_line = dump_handle.read(200)
                    pos = idx + 5

                    line = raw_line.decode("latin-1", errors="ignore").split("\x00")[0].split("\n")[0].strip()
                    kv: dict[str, str] = {}
                    for tok in line.split():
                        if "=" in tok:
                            k, v = tok.split("=", 1)
                            kv[k.lower()] = v
                    sid = kv.get("dsid", "")
                    user = kv.get("user", "")
                    ip = kv.get("ip", "")
                    if sid and user and _is_valid_ip(ip) and sid not in seen_dsids:
                        seen_dsids.add(sid)
                        sessions.append(
                            filter_record(
                                {
                                    "session_id": sid,
                                    "username": user,
                                    "src_ip": ip,
                                    "auth_realm": kv.get("realm", ""),
                                    "role": kv.get("role", ""),
                                    "session_key": None,
                                    "redacted": False,
                                    "physical_offset": phys_off,
                                    "extraction_method": "text_pattern",
                                    "firmware_version": fw_version,
                                    "struct_layout_version": "N/A",
                                }
                            )
                        )

            offset = next_offset

        return sessions, secrets

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract Ivanti VPN sessions and secrets via struct-walk + text scan.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``ivanti_sessions`` and ``ivanti_secrets`` lists.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = _detect_ivanti_version(dump_handle)
        mapper = ELFVAMapper(dump_handle, total_size)

        sessions: list[dict] = []
        secrets: list[dict] = []
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _PULS_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _PULS_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_pulse_struct(
                struct_bytes, node_va, fw_version, self._include_secrets
            )
            if parsed is None:
                continue
            visited.add(node_va)
            sess_rec, sec_rec, next_va = parsed
            sessions.append(sess_rec)
            if sec_rec is not None:
                secrets.append(sec_rec)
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
                chained = _parse_pulse_struct(
                    buf, va, fw_version, self._include_secrets
                )
                if chained is None:
                    continue
                c_sess, c_sec, c_next = chained
                sessions.append(c_sess)
                if c_sec is not None:
                    secrets.append(c_sec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        need_dsid_fallback = len(sessions) == 0
        if need_dsid_fallback:
            logger.warning(
                "IvantiPulseSessionExtractor: 0 pulse_session_t structs matched; falling back to DSID text scan."
            )

        text_sessions, text_secrets = self._scan_text_secrets_and_dsid(
            dump_handle,
            total_size,
            fw_version,
            collect_sessions=need_dsid_fallback,
        )
        if need_dsid_fallback:
            sessions = text_sessions
        secrets.extend(text_secrets)

        return {"ivanti_sessions": sessions, "ivanti_secrets": secrets}
