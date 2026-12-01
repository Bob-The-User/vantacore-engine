"""VPN sessions and pre-shared key extractor for Cisco ASA appliances.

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
    _VPN_MAGIC,
    ASAStructLayout,
    ELFVAMapper,
    detect_asa_firmware_version,
    iter_sentinel_structs,
    read_ascii_at_va,
    read_memory,
    select_layout,
)
from vantacore_engine.utils.format_filter import _is_contaminated, filter_record

logger = logging.getLogger(__name__)

_PSK_PREFIX = b"pre-shared-key "
_SESSION_PATTERNS = [b"IKEv", b"AnyConnect", b"Crypto map tag:", b"peer address:"]
_TYPE_MAP = {1: "IKEv1", 2: "IKEv2", 3: "SSL_VPN"}
_AUTH_MAP = {1: "PSK", 2: "CERT"}
_ENC_MAP = {1: "AES-128-CBC", 2: "AES-256-CBC", 3: "AES-256-GCM"}
_INTEG_MAP = {1: "SHA1", 2: "SHA256", 3: "SHA384", 4: "AEAD"}
_CHUNK_SIZE = 65536
_MAX_HOPS = 500_000


def _is_valid_ip(s: str) -> bool:
    """Validate IPv4 dotted-decimal string.

    Args:
        s: IP address string.

    Returns:
        True if valid non-broadcast, non-zero IPv4 address, False otherwise.

    """
    clean = s.strip(":,;()")
    if clean in ("0.0.0.0", "255.255.255.255"):
        return False
    parts = clean.split(".")
    if len(parts) != 4:
        return False
    try:
        octets = [int(p) for p in parts]
        return all(0 <= o <= 255 for o in octets)
    except ValueError:
        return False


def _extract_token(chunk: bytes, offset: int, max_len: int = 64) -> Optional[str]:
    """Extract a printable ASCII token up to whitespace or null.

    Args:
        chunk: Byte buffer.
        offset: Starting offset in buffer.
        max_len: Maximum length to scan.

    Returns:
        String token if valid printable ASCII, else None.

    """
    end = offset
    limit = min(len(chunk), offset + max_len)
    while end < limit:
        b = chunk[end]
        if b in (0, 9, 10, 13, 32):
            break
        if b < 32 or b > 126:
            break
        end += 1

    if end == offset:
        return None

    try:
        token = chunk[offset:end].decode("ascii").strip()
        return token if token else None
    except UnicodeDecodeError:
        return None


def _parse_vpn_struct(
    buf: bytes,
    va: int,
    layout: ASAStructLayout,
    fw_version: str,
    mapper: ELFVAMapper,
    backend: TranslationBackend,
    include_secrets: bool,
    seen_psk_vas: set[int],
) -> Optional[tuple[dict, Optional[dict], int]]:
    """Parse a single ``vpn_session_t`` struct buffer into session, optional PSK, and ``next_va``."""
    type_id = struct.unpack_from("<B", buf, layout.vpn_type_off)[0]
    session_type = _TYPE_MAP.get(type_id)
    if session_type is None:
        return None

    peer_ip = socket.inet_ntoa(buf[layout.vpn_peer_ip_off : layout.vpn_peer_ip_off + 4])
    local_ip = socket.inet_ntoa(buf[layout.vpn_local_ip_off : layout.vpn_local_ip_off + 4])
    if not _is_valid_ip(peer_ip):
        return None

    auth_id = struct.unpack_from("<B", buf, layout.vpn_auth_off)[0]
    enc_id = struct.unpack_from("<B", buf, layout.vpn_enc_off)[0]
    integ_id = struct.unpack_from("<B", buf, layout.vpn_integ_off)[0]
    established_unix = struct.unpack_from("<I", buf, layout.vpn_established_off)[0]
    psk_ptr = struct.unpack_from("<Q", buf, layout.vpn_psk_ptr_off)[0]
    next_va = struct.unpack_from("<Q", buf, layout.vpn_next_va_off)[0]

    partial = False
    cert_dn: Optional[str] = None
    if layout.vpn_cert_dn_ptr_off is not None:
        cert_ptr = struct.unpack_from("<Q", buf, layout.vpn_cert_dn_ptr_off)[0]
        if cert_ptr != 0:
            cert_dn = read_ascii_at_va(mapper, backend, cert_ptr, max_len=128)
            if cert_dn is None:
                partial = True

    psk_record: Optional[dict] = None
    if psk_ptr != 0 and psk_ptr not in seen_psk_vas:
        psk_val = read_ascii_at_va(mapper, backend, psk_ptr, max_len=128)
        if psk_val is not None:
            seen_psk_vas.add(psk_ptr)
            logger.warning(
                "VPN pre-shared key extracted from memory at VA 0x%x. Handle with care.",
                psk_ptr,
            )
            psk_record = filter_record(
                {
                    "value": psk_val if include_secrets else None,
                    "redacted": not include_secrets,
                    "virtual_address": hex(psk_ptr),
                    "firmware_version": fw_version,
                    "struct_layout_version": layout.version,
                }
            )

    session_record = filter_record(
        {
            "session_type": session_type,
            "auth_method": _AUTH_MAP.get(auth_id, "UNKNOWN"),
            "encryption": _ENC_MAP.get(enc_id, "UNKNOWN"),
            "integrity": _INTEG_MAP.get(integ_id, "UNKNOWN"),
            "peer_ip": peer_ip,
            "local_ip": local_ip,
            "established_unix": established_unix,
            "cert_dn": cert_dn,
            "virtual_address": hex(va),
            "extraction_method": "struct_partial" if partial else "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": layout.version,
        }
    )
    return session_record, psk_record, next_va


class ASAVPNSessionsExtractor(BaseExtractor):
    """Extractor recovering active VPN sessions and pre-shared keys from Cisco ASA dumps."""

    name = "cisco/asa/vpn_sessions"
    compatible_platforms = ["cisco_asa"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize ASAVPNSessionsExtractor with secret redaction control.

        Args:
            include_secrets: If True, include plaintext pre-shared keys in output.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def _run_text_fallback(
        self,
        dump_handle: BinaryIO,
        total_size: int,
        fw_version: str,
    ) -> tuple[list[dict], list[dict]]:
        """Level 3 text-pattern fallback for VPN sessions and PSKs."""
        sessions: list[dict] = []
        psks: list[dict] = []
        seen_psk_offsets: set[int] = set()
        seen_session_keys: set[tuple[str, str]] = set()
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
                idx = chunk.find(_PSK_PREFIX, pos)
                if idx == -1:
                    break
                val_start = idx + len(_PSK_PREFIX)
                token = _extract_token(chunk, val_start)
                if token and not _is_contaminated(token):
                    phys_off = offset + val_start
                    bucket = phys_off // 64
                    if bucket not in seen_psk_offsets:
                        seen_psk_offsets.add(bucket)
                        logger.warning(
                            "VPN pre-shared key found at physical offset 0x%x. Handle with care.",
                            phys_off,
                        )
                        psks.append(
                            filter_record(
                                {
                                    "value": token if self._include_secrets else None,
                                    "redacted": not self._include_secrets,
                                    "physical_offset": phys_off,
                                    "extraction_method": "text_pattern",
                                    "firmware_version": fw_version,
                                    "struct_layout_version": "N/A",
                                }
                            )
                        )
                pos = idx + len(_PSK_PREFIX)

            for pat in _SESSION_PATTERNS:
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(pat, pos)
                    if idx == -1:
                        break
                    snippet = chunk[idx : idx + 128]
                    pos = idx + len(pat)
                    try:
                        tokens = (
                            snippet.split(b"\x00", 1)[0]
                            .decode("latin-1", errors="ignore")
                            .split()
                        )
                        peer_ip = ""
                        for tok in tokens:
                            if _is_valid_ip(tok):
                                peer_ip = tok.strip(":,;()")
                                break
                        session_type = pat.decode("ascii", errors="ignore").strip(":")
                        key = (session_type, peer_ip)
                        if key not in seen_session_keys:
                            seen_session_keys.add(key)
                            sessions.append(
                                filter_record(
                                    {
                                        "session_type": session_type,
                                        "peer_ip": peer_ip,
                                        "physical_offset": offset + idx,
                                        "extraction_method": "text_pattern",
                                        "firmware_version": fw_version,
                                        "struct_layout_version": "N/A",
                                    }
                                )
                            )
                    except Exception:
                        continue

        return sessions, psks

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract VPN sessions and PSKs via ``vpn_session_t`` struct-walk with text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``vpn_sessions`` and ``vpn_psks`` lists.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_asa_firmware_version(dump_handle)
        layout = select_layout(fw_version)
        mapper = ELFVAMapper(dump_handle, total_size)

        sessions: list[dict] = []
        psks: list[dict] = []
        visited: set[int] = set()
        seen_psk_vas: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _VPN_MAGIC)

        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _VPN_MAGIC,
            layout.vpn_size,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_vpn_struct(
                struct_bytes,
                node_va,
                layout,
                fw_version,
                mapper,
                backend,
                self._include_secrets,
                seen_psk_vas,
            )
            if parsed is None:
                continue
            visited.add(node_va)
            sess_rec, psk_rec, next_va = parsed
            sessions.append(sess_rec)
            if psk_rec is not None:
                psks.append(psk_rec)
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

                buf = read_memory(mapper, backend, va, layout.vpn_size)
                if buf is None or buf[:4] != sentinel_bytes:
                    continue
                chained = _parse_vpn_struct(
                    buf,
                    va,
                    layout,
                    fw_version,
                    mapper,
                    backend,
                    self._include_secrets,
                    seen_psk_vas,
                )
                if chained is None:
                    continue
                c_sess, c_psk, c_next = chained
                sessions.append(c_sess)
                if c_psk is not None:
                    psks.append(c_psk)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        if not sessions and not psks:
            logger.warning(
                "ASAVPNSessionsExtractor: 0 vpn_session_t structs matched; falling back to text_pattern scan."
            )
            sessions, psks = self._run_text_fallback(dump_handle, total_size, fw_version)

        return {"vpn_sessions": sessions, "vpn_psks": psks}
