"""Unit tests for LinuxNetworkExtractor."""

import io
from pathlib import Path
import struct

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.linux.network import (
    LinuxNetworkExtractor,
    _INET_SOCK_DPORT,
    _INET_SOCK_DST_IP,
    _INET_SOCK_SPORT,
    _INET_SOCK_SRC_IP,
)


def test_linux_network_all_zeros_returns_empty() -> None:
    """Verify zero-filled binary dump returns empty connections list."""
    ext = LinuxNetworkExtractor()
    backend = FlatImageBackend()
    fh = io.BytesIO(b"\x00" * 65536)

    res = ext.run(backend, fh, Path("/tmp"))

    assert res["connections"] == []


def test_linux_network_mock_valid_inet_sock() -> None:
    """Verify candidate inet_sock IPv4 structure is extracted."""
    ext = LinuxNetworkExtractor()
    backend = FlatImageBackend()

    buf = bytearray(65536)
    offset = 0x1000

    # Local IP: 192.168.1.10 (0xC0, 0xA8, 0x01, 0x0A)
    buf[offset + _INET_SOCK_SRC_IP : offset + _INET_SOCK_SRC_IP + 4] = b"\xc0\xa8\x01\x0a"
    # Remote IP: 10.0.0.1 (0x0A, 0x00, 0x00, 0x01)
    buf[offset + _INET_SOCK_DST_IP : offset + _INET_SOCK_DST_IP + 4] = b"\x0a\x00\x00\x01"
    # Ports: 443 -> 80
    struct.pack_into(">H", buf, offset + _INET_SOCK_SPORT, 443)
    struct.pack_into(">H", buf, offset + _INET_SOCK_DPORT, 80)

    fh = io.BytesIO(bytes(buf))
    res = ext.run(backend, fh, Path("/tmp"))

    assert len(res["connections"]) >= 1
    conn = res["connections"][0]
    assert conn["local_addr"] == "192.168.1.10"
    assert conn["local_port"] == 443
    assert conn["remote_addr"] == "10.0.0.1"
    assert conn["remote_port"] == 80


def test_is_valid_ipv4_bytes() -> None:
    """Verify _is_valid_ipv4_bytes filters invalid IP byte sequences."""
    from vantacore_engine.extractors.linux.network import _is_valid_ipv4_bytes

    assert _is_valid_ipv4_bytes(b"\xc0\xa8\x01\x01") is True
    assert _is_valid_ipv4_bytes(b"\x00\x00\x00\x00") is False
    assert _is_valid_ipv4_bytes(b"\xff\xff\xff\xff") is False
    assert _is_valid_ipv4_bytes(b"\x00\x01\x02\x03") is False
    assert _is_valid_ipv4_bytes(b"\xff\x01\x02\x03") is False
    assert _is_valid_ipv4_bytes(b"\x01\x02") is False


def test_format_ipv4() -> None:
    """Verify _format_ipv4 formats IP address bytes into dotted decimal."""
    from unittest.mock import patch
    from vantacore_engine.extractors.linux.network import _format_ipv4

    assert _format_ipv4(b"\x0a\x00\x00\x01") == "10.0.0.1"
    with patch("socket.inet_ntoa", side_effect=OSError("bad")):
        assert _format_ipv4(b"\xc0\xa8\x01\x05") == "192.168.1.5"


def test_linux_network_sock_common_noise_rejection_dedup_and_spill(tmp_path: Path) -> None:
    """Trap 10 & P4A-01: Reject noise, accept sock_common + legacy mock, deduplicate, and spill."""
    ext = LinuxNetworkExtractor(max_preview=10)
    backend = FlatImageBackend()

    # Deterministic high-noise buffer (no valid sock_common kernel ptr or 32-byte zero header)
    buf = bytearray((i * 73 + 17) & 0xFF for i in range(65536))
    # Clear an area for our synthetic valid structs
    for base in (0x1000, 0x1200, 0x1400, 0x2000):
        buf[base : base + 0x500] = b"\x00" * 0x500

    # 1. sock_common ESTABLISHED at 0x1000
    off1 = 0x1000
    buf[off1 + 0x00 : off1 + 0x04] = b"\x5d\xb8\xd8\x22"  # dst 93.184.216.34
    buf[off1 + 0x04 : off1 + 0x08] = b"\x0a\x00\x00\x05"  # src 10.0.0.5
    struct.pack_into(">H", buf, off1 + 0x0C, 443)           # dport
    struct.pack_into("<H", buf, off1 + 0x0E, 51234)         # sport
    struct.pack_into("<H", buf, off1 + 0x10, 2)             # AF_INET
    buf[off1 + 0x12] = 1                                    # TCP_ESTABLISHED
    struct.pack_into("<Q", buf, off1 + 0x28, 0xFFFFFFFF81E00000)

    # 2. Exact duplicate of #1 at 0x1200 (must be deduplicated)
    buf[0x1200 : 0x1240] = buf[0x1000 : 0x1040]

    # 3. sock_common LISTEN at 0x1400
    off3 = 0x1400
    buf[off3 + 0x00 : off3 + 0x04] = b"\x00\x00\x00\x00"
    buf[off3 + 0x04 : off3 + 0x08] = b"\x00\x00\x00\x00"
    struct.pack_into(">H", buf, off3 + 0x0C, 0)
    struct.pack_into("<H", buf, off3 + 0x0E, 8080)
    struct.pack_into("<H", buf, off3 + 0x10, 2)
    buf[off3 + 0x12] = 10                                   # TCP_LISTEN
    struct.pack_into("<Q", buf, off3 + 0x20, 0xFFFF888000123000)

    # 4. Legacy mock layout at 0x2000 (with 32-byte zero header)
    off4 = 0x2000
    buf[off4 + _INET_SOCK_SRC_IP : off4 + _INET_SOCK_SRC_IP + 4] = b"\xc0\xa8\x01\x0a"
    buf[off4 + _INET_SOCK_DST_IP : off4 + _INET_SOCK_DST_IP + 4] = b"\x0a\x00\x00\x01"
    struct.pack_into(">H", buf, off4 + _INET_SOCK_SPORT, 22)
    struct.pack_into(">H", buf, off4 + _INET_SOCK_DPORT, 55555)

    fh = io.BytesIO(bytes(buf))
    res = ext.run(backend, fh, tmp_path)

    assert res["connections_total_count"] == 3
    assert res["connections_truncated_in_json"] is False
    assert res["connections_artifact"] == str(tmp_path / "linux_connections.jsonl")
    assert len(res["connections"]) == 3
    jsonl_lines = (tmp_path / "linux_connections.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 3
    states = {c["state"] for c in res["connections"]}
    assert states == {"ESTABLISHED", "LISTEN"}


def test_linux_network_hop_cap_truncation(caplog, tmp_path: Path) -> None:
    """P4A-01: Verify 500K-hop cap truncation branch logs warning and stops cleanly."""
    import logging

    caplog.set_level(logging.WARNING)
    ext = LinuxNetworkExtractor()
    ext.MAX_HOPS = 2
    ext.CHUNK_SIZE = 4096
    backend = FlatImageBackend()
    fh = io.BytesIO(b"\x00" * 16384)

    res = ext.run(backend, fh, tmp_path)
    assert res["connections"] == []
    assert ext._hop_tracker.truncated is True
    assert "500K hop cap reached" in caplog.text

