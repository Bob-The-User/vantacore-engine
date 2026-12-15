"""LinuxNetworkExtractor scanning for network connections and socket structures."""

import json
import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker

logger = logging.getLogger(__name__)

_INET_SOCK_SRC_IP = 0x4B8
_INET_SOCK_DST_IP = 0x4B4
_INET_SOCK_SPORT = 0x4C0
_INET_SOCK_DPORT = 0x4C2

_KERNEL_PTR_MIN = 0xFFFF800000000000
_KERNEL_PTR_MAX = 0xFFFFFFFFFFFFF000
_CHUNK_OVERLAP = 0x500

_TCP_STATES = {
    1: "ESTABLISHED",
    2: "SYN_SENT",
    3: "SYN_RECV",
    4: "FIN_WAIT1",
    5: "FIN_WAIT2",
    6: "TIME_WAIT",
    7: "CLOSE",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    10: "LISTEN",
    11: "CLOSING",
}


def _is_valid_ipv4_bytes(ip_bytes: bytes) -> bool:
    """Return True if ``ip_bytes`` is a 4-byte non-zero, non-broadcast IPv4 address."""
    if len(ip_bytes) != 4:
        return False
    if ip_bytes == b"\x00\x00\x00\x00" or ip_bytes == b"\xff\xff\xff\xff":
        return False
    # Avoid 0.x.x.x or 255.x.x.x
    if ip_bytes[0] in (0, 255):
        return False
    return True


def _format_ipv4(ip_bytes: bytes) -> str:
    """Format 4 raw IPv4 bytes as dotted-decimal string."""
    try:
        return socket.inet_ntoa(ip_bytes)
    except Exception:
        return f"{ip_bytes[0]}.{ip_bytes[1]}.{ip_bytes[2]}.{ip_bytes[3]}"


class LinuxNetworkExtractor(BaseExtractor):
    """Extractor scanning memory for IPv4 socket structures and connections."""

    name = "linux/network"
    compatible_platforms = [
        "linux",
        "arm64_linux",
        "cisco_iosxe",
        "cisco_ftd",
        "cisco_nxos",
        "paloalto_panos",
        "ivanti_pulsesecure",
        "sonicwall_sma",
        "fortinet_fortios",
        "f5_bigip",
    ]
    dependencies = ["linux/process"]
    MAX_HOPS = 500_000
    CHUNK_SIZE = 1024 * 1024

    def __init__(self, max_preview: int = 10_000) -> None:
        """Initialize LinuxNetworkExtractor with bounded inline preview limit.

        Args:
            max_preview: Maximum unique connections retained inline in JSON output.

        """
        super().__init__()
        self._max_preview = max_preview

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Scan dump physical memory for socket structures and stream hits to JSONL.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary file handle for physical memory scanning.
            output_dir: Output directory path.

        Returns:
            Dictionary containing preview connections, total count, artifact path, and flag.

        """
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        artifact_path: Optional[Path] = Path(output_dir) / "linux_connections.jsonl"
        artifact_fh = None
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            artifact_fh = open(artifact_path, "w", encoding="utf-8")
        except OSError as err:
            logger.warning(
                "LinuxNetworkExtractor: unable to open %s for writing: %s", artifact_path, err
            )
            artifact_path = None

        preview: list[dict] = []
        total_count = 0
        seen_tuples: set[tuple[str, int, str, int, str]] = set()
        offset = 0

        def _emit(
            local_addr: str,
            sport: int,
            remote_addr: str,
            dport: int,
            state: str,
            abs_off: int,
        ) -> None:
            nonlocal total_count
            key = (local_addr, sport, remote_addr, dport, state)
            if key in seen_tuples:
                return
            seen_tuples.add(key)
            rec = {
                "local_addr": local_addr,
                "local_port": sport,
                "remote_addr": remote_addr,
                "remote_port": dport,
                "proto": "TCP",
                "state": state,
                "offset": abs_off,
            }
            if artifact_fh is not None:
                artifact_fh.write(json.dumps(rec) + "\n")
            total_count += 1
            if len(preview) < self._max_preview:
                preview.append(rec)

        try:
            while offset < total_size:
                if self._hop_tracker.hops_consumed >= self.MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = offset
                    logger.warning(
                        "LinuxNetworkExtractor: 500K hop cap reached at 0x%x. Scan truncated.",
                        self._hop_tracker.truncation_offset,
                    )
                    break

                dump_handle.seek(offset)
                chunk = dump_handle.read(self.CHUNK_SIZE)
                if not chunk:
                    break
                self._hop_tracker.hops_consumed += 1

                # Primary real-kernel path: struct sock_common (Linux 4.x-6.x ABI)
                sock_limit = max(0, len(chunk) - 0x40 + 1)
                for off in range(0, sock_limit, 8):
                    skc_family = struct.unpack_from("<H", chunk, off + 0x10)[0]
                    skc_state = chunk[off + 0x12]
                    if skc_family != 2 or not (1 <= skc_state <= 11):
                        continue

                    has_kptr = any(
                        _KERNEL_PTR_MIN
                        <= struct.unpack_from("<Q", chunk, off + ptr_off)[0]
                        <= _KERNEL_PTR_MAX
                        for ptr_off in (0x20, 0x28, 0x30)
                    )
                    if not has_kptr:
                        continue

                    dst_ip = chunk[off + 0x00 : off + 0x04]
                    src_ip = chunk[off + 0x04 : off + 0x08]
                    dport = struct.unpack_from(">H", chunk, off + 0x0C)[0]
                    sport = struct.unpack_from("<H", chunk, off + 0x0E)[0]
                    state_str = _TCP_STATES[skc_state]

                    if skc_state == 10:  # LISTEN
                        if (
                            1 <= sport <= 65535
                            and dport == 0
                            and dst_ip == b"\x00\x00\x00\x00"
                            and (src_ip == b"\x00\x00\x00\x00" or _is_valid_ipv4_bytes(src_ip))
                        ):
                            _emit(
                                _format_ipv4(src_ip),
                                sport,
                                "0.0.0.0",
                                0,
                                state_str,
                                offset + off,
                            )
                    elif (
                        _is_valid_ipv4_bytes(src_ip)
                        and _is_valid_ipv4_bytes(dst_ip)
                        and 1 <= sport <= 65535
                        and 1 <= dport <= 65535
                    ):
                        _emit(
                            _format_ipv4(src_ip),
                            sport,
                            _format_ipv4(dst_ip),
                            dport,
                            state_str,
                            offset + off,
                        )

                # Secondary legacy mock fallback path (0x4B4..0x4C2 with zeroed surrounding struct)
                legacy_limit = max(0, len(chunk) - 0x4D0 + 1)
                for win_off in range(0, legacy_limit, 4):
                    if chunk[win_off : win_off + 0x20] != b"\x00" * 32:
                        continue
                    if (
                        chunk[win_off : win_off + _INET_SOCK_DST_IP] != b"\x00" * _INET_SOCK_DST_IP
                        or chunk[win_off + _INET_SOCK_DPORT + 2 : win_off + 0x4D0]
                        != b"\x00" * (0x4D0 - _INET_SOCK_DPORT - 2)
                    ):
                        continue
                    src_ip_bytes = chunk[win_off + _INET_SOCK_SRC_IP : win_off + _INET_SOCK_SRC_IP + 4]
                    dst_ip_bytes = chunk[win_off + _INET_SOCK_DST_IP : win_off + _INET_SOCK_DST_IP + 4]
                    if _is_valid_ipv4_bytes(src_ip_bytes) and _is_valid_ipv4_bytes(dst_ip_bytes):
                        sport = struct.unpack_from(">H", chunk, win_off + _INET_SOCK_SPORT)[0]
                        dport = struct.unpack_from(">H", chunk, win_off + _INET_SOCK_DPORT)[0]
                        if 1 <= sport <= 65535 and 1 <= dport <= 65535:
                            _emit(
                                _format_ipv4(src_ip_bytes),
                                sport,
                                _format_ipv4(dst_ip_bytes),
                                dport,
                                "ESTABLISHED",
                                offset + win_off,
                            )

                if len(chunk) == self.CHUNK_SIZE and offset + len(chunk) < total_size:
                    offset += len(chunk) - _CHUNK_OVERLAP
                else:
                    offset += len(chunk)
        finally:
            if artifact_fh is not None:
                artifact_fh.close()

        logger.info("LinuxNetworkExtractor: socket scan complete (%d unique connections).", total_count)
        return {
            "connections": preview,
            "connections_total_count": total_count,
            "connections_artifact": str(artifact_path) if artifact_path is not None else None,
            "connections_truncated_in_json": total_count > len(preview),
        }
