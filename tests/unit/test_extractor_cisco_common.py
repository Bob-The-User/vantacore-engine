"""Unit tests for shared Cisco extractors (CLI history and SNMP config)."""

import io
import logging
from pathlib import Path
from unittest.mock import MagicMock

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.cisco.common.cli_history import CLIHistoryExtractor
from vantacore_engine.extractors.cisco.common.snmp_config import (
    SNMPConfigExtractor,
    _extract_token,
)


def test_cli_history_no_patterns(tmp_path: Path) -> None:
    """Verify CLIHistoryExtractor returns NOT_FOUND when no sentinels are present."""
    ext = CLIHistoryExtractor()
    backend = FlatImageBackend()
    fh = io.BytesIO(b"\x00" * 1024)

    res = ext.run(backend, fh, tmp_path)
    assert res["cli_history"] == []
    assert res["cli_history_confidence"] == "NOT_FOUND"


def test_cli_history_basic_pattern(tmp_path: Path) -> None:
    """Verify CLIHistoryExtractor detects and clusters CLI commands."""
    ext = CLIHistoryExtractor()
    backend = FlatImageBackend()
    data = b"\x00" * 100 + b"show conn\x00" + b"\x00" * 50 + b"enable\x00" + b"\x00" * 500
    fh = io.BytesIO(data)

    res = ext.run(backend, fh, tmp_path)
    assert res["cli_history_confidence"] == "FOUND"
    assert len(res["cli_history"]) >= 1
    commands = res["cli_history"][0]["commands"]
    assert "show conn" in commands
    assert "enable" in commands


def test_cli_history_hop_cap(tmp_path: Path, caplog) -> None:
    """Verify CLIHistoryExtractor enforces 500k hop cap and logs warning."""
    caplog.set_level(logging.WARNING)
    ext = CLIHistoryExtractor()
    backend = FlatImageBackend()

    mock_fh = MagicMock()
    call_count = 0

    def mock_tell():
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return 100_000_000_000
        return 0

    mock_fh.tell.side_effect = mock_tell
    mock_fh.read.return_value = b"\x00" * 64

    from unittest.mock import patch
    with patch("vantacore_engine.extractors.cisco.common.cli_history._MAX_HOPS", 10):
        res = ext.run(backend, mock_fh, tmp_path)
    assert "hop cap reached" in caplog.text
    assert isinstance(res["cli_history"], list)


def test_snmp_config_no_patterns(tmp_path: Path) -> None:
    """Verify SNMPConfigExtractor returns empty list when no SNMP strings present."""
    ext = SNMPConfigExtractor()
    backend = FlatImageBackend()
    fh = io.BytesIO(b"\x00" * 1024)

    res = ext.run(backend, fh, tmp_path)
    assert res["snmp_community_strings"] == []


def test_snmp_config_public_found_no_secrets(tmp_path: Path) -> None:
    """Verify SNMPConfigExtractor redacts community strings by default."""
    ext = SNMPConfigExtractor(include_secrets=False)
    backend = FlatImageBackend()
    data = b"\x00" * 128 + b"snmp-server community public RO\x00" + b"\x00" * 128
    fh = io.BytesIO(data)

    res = ext.run(backend, fh, tmp_path)
    assert len(res["snmp_community_strings"]) >= 1
    entry = res["snmp_community_strings"][0]
    assert entry["redacted"] is True
    assert entry["value"] is None
    assert entry["physical_offset"] > 0


def test_snmp_config_public_found_include_secrets(tmp_path: Path) -> None:
    """Verify SNMPConfigExtractor reveals non-default secrets and flags filtered defaults."""
    ext = SNMPConfigExtractor(include_secrets=True)
    backend = FlatImageBackend()
    data = b"\x00" * 128 + b"snmp-server community corp_comm RO\x00" + b"\x00" * 128
    fh = io.BytesIO(data)

    res = ext.run(backend, fh, tmp_path)
    assert len(res["snmp_community_strings"]) >= 1
    entry = res["snmp_community_strings"][0]
    assert entry["redacted"] is False
    assert entry["value"] == "corp_comm"
    assert entry["filtered"] is False


def test_snmp_config_public_filtered_with_include_secrets(tmp_path: Path) -> None:
    """Verify default 'public' string sets filtered=True even when include_secrets=True."""
    ext = SNMPConfigExtractor(include_secrets=True)
    backend = FlatImageBackend()
    data = b"\x00" * 128 + b"snmp-server community public RO\x00" + b"\x00" * 128
    fh = io.BytesIO(data)

    res = ext.run(backend, fh, tmp_path)
    assert len(res["snmp_community_strings"]) >= 1
    entry = res["snmp_community_strings"][0]
    assert entry["value"] is None
    assert entry["redacted"] is False
    assert entry["filtered"] is True


def test_cli_history_filters_contaminated_commands_immutably(tmp_path: Path) -> None:
    """Verify CLIHistoryExtractor strips format-contaminated tokens via filter_record."""
    ext = CLIHistoryExtractor()
    backend = FlatImageBackend()
    data = b"\x00" * 64 + b"show run\x00%s\x00<key>\x00enable\x00" + b"\x00" * 256
    fh = io.BytesIO(data)

    res = ext.run(backend, fh, tmp_path)
    assert len(res["cli_history"]) >= 1
    cmds = res["cli_history"][0]["commands"]
    assert "show run" in cmds
    assert "enable" in cmds
    assert "%s" not in cmds
    assert "<key>" not in cmds


def test_snmp_config_standalone_tokens_dedup_and_hop_cap(
    tmp_path: Path, caplog
) -> None:
    """Trap 5 (P4B-03): Cover standalone public/private, _extract_token edges, dedup, and _MAX_HOPS."""
    from unittest.mock import patch

    caplog.set_level(logging.WARNING)
    backend = FlatImageBackend()

    # _extract_token boundary checks: empty, non-printable, whitespace termination
    assert _extract_token(b"\x00abc", 0) is None
    assert _extract_token(b"\xffabc", 0) is None
    assert _extract_token(b"comm_str\trest", 0) == "comm_str"

    # Empty & non-printable after snmp-server community prefix are skipped
    bad_buf = (
        b"snmp-server community \x00"
        + b"\x00" * 64
        + b"snmp-server community \xffbad\x00"
        + b"\x00" * 64
    )
    assert SNMPConfigExtractor().run(backend, io.BytesIO(bad_buf), tmp_path)["snmp_community_strings"] == []

    # Standalone public\x00 and private\x00 in separate 64-byte buckets (redacted vs include_secrets)
    standalone_buf = (
        b"\x00" * 64
        + b"public\x00"
        + b"\x00" * 64
        + b"private\x00"
        + b"\x00" * 64
    )
    res_redacted = SNMPConfigExtractor(include_secrets=False).run(
        backend, io.BytesIO(standalone_buf), tmp_path
    )
    assert len(res_redacted["snmp_community_strings"]) == 2
    assert all(r["redacted"] is True and r["value"] is None for r in res_redacted["snmp_community_strings"])

    res_secrets = SNMPConfigExtractor(include_secrets=True).run(
        backend, io.BytesIO(standalone_buf), tmp_path
    )
    assert len(res_secrets["snmp_community_strings"]) == 2
    assert all(
        r["redacted"] is False and r["filtered"] is True and r["value"] is None
        for r in res_secrets["snmp_community_strings"]
    )

    # 64-byte bucket deduplication: two hits in same 64-byte bucket collapse to 1 finding
    same_bucket_buf = b"\x00" * 64 + b"snmp-server community corp1 RO\x00public\x00"
    res_dedup = SNMPConfigExtractor(include_secrets=True).run(
        backend, io.BytesIO(same_bucket_buf), tmp_path
    )
    assert len(res_dedup["snmp_community_strings"]) == 1
    assert res_dedup["snmp_community_strings"][0]["value"] == "corp1"

    # _MAX_HOPS truncation branch
    caplog.clear()
    large_buf = io.BytesIO(b"\x00" * (3 * 65536))
    ext_cap = SNMPConfigExtractor()
    with patch("vantacore_engine.extractors.cisco.common.snmp_config._MAX_HOPS", 2):
        ext_cap.run(backend, large_buf, tmp_path)
    assert ext_cap._hop_tracker.truncated is True
    assert ext_cap._hop_tracker.truncation_offset == 2 * 65536
    assert "500K hop cap reached" in caplog.text
