"""End-to-end integration tests for Windows x64 DRAM, PAGEDU64 crashdumps, pagefile, and YARA CLI."""

import argparse
import hashlib
import hmac
import json
from pathlib import Path
from typing import Callable

import pytest

import vantacore_engine.cli as cli


def _verify_audit_hmac_chain(audit_path: Path, dump_sha256: str) -> list[dict]:
    """Verify HMAC-SHA256 chain integrity of vantacore_audit.jsonl and return parsed records."""
    lines = audit_path.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) >= 2
    hmac_key = hashlib.sha256(dump_sha256.encode("utf-8")).digest()
    prev_hmac = ""
    records = []
    for line in lines:
        rec = json.loads(line)
        recorded = rec.pop("hmac")
        payload = json.dumps(rec, sort_keys=True)
        expected = hmac.new(
            hmac_key,
            (payload + prev_hmac).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        assert recorded == expected
        prev_hmac = recorded
        records.append(rec)
    return records


def test_e2e_cli_detect_and_scan_windows_x64_with_pagefile_and_yara(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify cli._cmd_detect and cli._cmd_scan on mock_windows_x64.bin with pagefile and YARA."""
    win_dump = dump_path("mock_windows_x64.bin")
    pagefile = dump_path("mock_windows_pagefile.bin")
    yara_rule = tmp_path / "win_rules.yar"
    yara_rule.write_text(
        'rule WinKernelMarker { strings: $k = "WIN_HW_PTE_OK!" condition: $k }\n',
        encoding="utf-8",
    )

    # 1. detect
    detect_args = argparse.Namespace(dump=str(win_dump), json_output=True)
    with pytest.raises(SystemExit) as exc:
        cli._cmd_detect(detect_args)
    assert exc.value.code == 0
    det_out = json.loads(capsys.readouterr().out)
    assert det_out["platform_name"] == "windows"
    assert det_out["translation_backend"] == "windows_x86_64"

    # 2. scan with --pagefile-path and --yara-rules
    out_dir = tmp_path / "win_scan_out"
    scan_args = argparse.Namespace(
        dump=str(win_dump),
        output_dir=str(out_dir),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=str(pagefile),
        yara_rules=str(yara_rule),
        yara_timeout=15,
    )
    with pytest.raises(SystemExit) as exc2:
        cli._cmd_scan(scan_args)
    assert exc2.value.code == 0

    scan_res = json.loads(capsys.readouterr().out)
    assert scan_res["scan_status"]["overall"] == "COMPLETE"
    assert len(scan_res["windows_processes"]) >= 2
    assert len(scan_res["dkom_anomalies"]) == 1
    assert len(scan_res["windows_vads"]) >= 2
    assert len(scan_res["vad_anomalies"]) == 1
    assert len(scan_res["windows_modules"]) >= 1
    assert len(scan_res["module_anomalies"]) == 1
    assert len(scan_res["windows_connections"]) == 3
    assert len(scan_res["windows_registry_hives"]) == 1
    assert scan_res["yara_status"]["match_count"] == 1

    for rec in scan_res["scan_status"]["extractors_succeeded"]:
        if rec["name"] != "generic/strings":
            assert rec["hops_consumed"] > 0

    dump_sha = hashlib.sha256(win_dump.read_bytes()).hexdigest()
    audit_records = _verify_audit_hmac_chain(out_dir / "vantacore_audit.jsonl", dump_sha)
    assert audit_records[0]["platform"] == "windows"


def test_e2e_cli_detect_and_scan_windows_crashdump(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify cli._cmd_detect and cli._cmd_scan on mock_windows_crashdump.bin (PAGEDU64)."""
    crash_dump = dump_path("mock_windows_crashdump.bin")

    with pytest.raises(SystemExit) as exc:
        cli._cmd_detect(argparse.Namespace(dump=str(crash_dump), json_output=True))
    assert exc.value.code == 0
    det_out = json.loads(capsys.readouterr().out)
    assert det_out["platform_name"] == "windows"
    assert det_out["translation_backend"] == "windows_x86_64"

    out_dir = tmp_path / "crash_scan_out"
    scan_args = argparse.Namespace(
        dump=str(crash_dump),
        output_dir=str(out_dir),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=None,
        yara_rules=None,
        yara_timeout=30,
    )
    with pytest.raises(SystemExit) as exc2:
        cli._cmd_scan(scan_args)
    assert exc2.value.code == 0

    scan_res = json.loads(capsys.readouterr().out)
    assert scan_res["scan_status"]["overall"] == "COMPLETE"
    dump_sha = hashlib.sha256(crash_dump.read_bytes()).hexdigest()
    _verify_audit_hmac_chain(out_dir / "vantacore_audit.jsonl", dump_sha)
