"""Windows x64 tcpip.sys pool-tag network connection extractor."""

import logging
from pathlib import Path
import socket
import struct
from typing import BinaryIO

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker

logger = logging.getLogger(__name__)

_MAX_HOPS = 500_000
_MIN_NET_PAYLOAD = 0x30
_INVALID_ADDRS = {"0.0.0.0", "255.255.255.255", "::"}
_TCP_STATES: dict[int, str] = {
    0: "CLOSED",
    1: "LISTENING",
    2: "SYN_SENT",
    3: "SYN_RCVD",
    4: "ESTABLISHED",
    5: "FIN_WAIT1",
    6: "FIN_WAIT2",
    7: "CLOSE_WAIT",
    8: "CLOSING",
    9: "LAST_ACK",
    10: "TIME_WAIT",
    12: "DELETE_TCB",
}


class WindowsNetworkExtractor(BaseExtractor):
    """Extractor recovering IPv4/IPv6 connections and listeners via ``TcpE``/``TcpL``/``UdpA`` pool tags."""

    name = "windows/network"
    compatible_platforms = ["windows"]
    dependencies = ["windows/process"]

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Scan physical pool blocks for Windows TCP/UDP endpoint structures.

        Args:
            backend: Active ``WindowsTranslationBackend`` instance.
            dump_handle: Open binary dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``windows_connections`` list.

        """
        del dump_handle, output_dir
        self._hop_tracker = HopTracker()
        connections: list[dict] = []

        if not hasattr(backend, "scan_pool_tags"):
            return {"windows_connections": connections}

        hits = backend.scan_pool_tags({b"TcpE", b"TcpL", b"UdpA"}, max_hops=_MAX_HOPS)
        self._hop_tracker.hops_consumed = min(_MAX_HOPS, max(1, len(hits)))

        for payload_gpa, tag, body_size in hits:
            if body_size < _MIN_NET_PAYLOAD:
                continue

            buf = backend.read_phys(payload_gpa, _MIN_NET_PAYLOAD)
            if buf is None or len(buf) < _MIN_NET_PAYLOAD:
                continue

            af = struct.unpack_from("<H", buf, 0x00)[0]
            if af not in (2, 23):
                continue

            state_id = struct.unpack_from("<B", buf, 0x02)[0]
            local_port = struct.unpack_from(">H", buf, 0x04)[0]
            remote_port = struct.unpack_from(">H", buf, 0x06)[0]
            pid = struct.unpack_from("<I", buf, 0x08)[0]

            if local_port < 1 or local_port > 65535:
                continue
            if tag == b"TcpE" and (remote_port < 1 or remote_port > 65535):
                continue

            try:
                if af == 2:
                    local_ip = socket.inet_ntop(socket.AF_INET, buf[0x10:0x14])
                    remote_ip = socket.inet_ntop(socket.AF_INET, buf[0x20:0x24])
                else:
                    local_ip = socket.inet_ntop(socket.AF_INET6, buf[0x10:0x20])
                    remote_ip = socket.inet_ntop(socket.AF_INET6, buf[0x20:0x30])
            except OSError:
                continue

            if local_ip in _INVALID_ADDRS:
                continue
            if tag == b"TcpE" and remote_ip in _INVALID_ADDRS:
                continue

            if tag == b"UdpA":
                proto = "UDP"
                state = "STATELESS"
            elif tag == b"TcpL":
                proto = "TCP"
                state = "LISTENING"
            else:
                proto = "TCP"
                state = _TCP_STATES.get(state_id, "UNKNOWN")

            connections.append(
                {
                    "protocol": proto,
                    "state": state,
                    "local_addr": local_ip,
                    "local_port": local_port,
                    "remote_addr": remote_ip,
                    "remote_port": remote_port,
                    "pid": pid,
                    "pool_tag": tag.decode("ascii", errors="ignore"),
                    "phys_offset": payload_gpa,
                }
            )

        return {"windows_connections": connections}
