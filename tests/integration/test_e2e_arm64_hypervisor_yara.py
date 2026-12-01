"""End-to-end integration tests for ARM64 DRAM, Hypervisor EPT/NPT, and CLI YARA error paths."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Callable

import pytest

import vantacore_engine.cli as cli
from tests.integration.test_e2e_windows import _verify_audit_hmac_chain


@pytest.mark.parametrize(
    "fixture_name,expected_arch",
    [
        ("mock_arm64_dram.bin", "arm64"),
        ("mock_hypervisor_ept.bin", "hypervisor_ept_x86_64"),
        ("mock_hypervisor_npt.bin", "hypervisor_npt_x86_64"),
    ],
)
def test_e2e_cli_detect_and_scan_arm64_and_hypervisor(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    fixture_name: str,
    expected_arch: str,
) -> None:
    """Verify cli._cmd_detect and cli._cmd_scan across ARM64, Intel EPT, and AMD NPT dumps."""
    dump_file = dump_path(fixture_name)

    with pytest.raises(SystemExit) as exc:
        cli._cmd_detect(argparse.Namespace(dump=str(dump_file), json_output=True))
    assert exc.value.code == 0
    det_out = json.loads(capsys.readouterr().out)
    assert det_out["translation_backend"] == expected_arch

    rule_file = tmp_path / "generic_rule.yar"
    rule_file.write_text(
        'rule AlwaysSmall { condition: filesize > 0 }\n',
        encoding="utf-8",
    )

    out_dir = tmp_path / fixture_name.replace(".bin", "")
    scan_args = argparse.Namespace(
        dump=str(dump_file),
        output_dir=str(out_dir),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=None,
        yara_rules=str(rule_file),
        yara_timeout=15,
    )
    with pytest.raises(SystemExit) as exc2:
        cli._cmd_scan(scan_args)
    assert exc2.value.code == 0

    scan_res = json.loads(capsys.readouterr().out)
    assert scan_res["scan_status"]["overall"] == "COMPLETE"
    assert "yara_matches" in scan_res
    assert scan_res["yara_status"]["rules_loaded"] == 1
    for rec in scan_res["scan_status"]["extractors_succeeded"]:
        if rec["name"] != "generic/strings":
            assert rec["hops_consumed"] > 0

    dump_sha = hashlib.sha256(dump_file.read_bytes()).hexdigest()
    _verify_audit_hmac_chain(out_dir / "vantacore_audit.jsonl", dump_sha)


def test_e2e_cli_invalid_yara_rules_exits_nonzero(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify cli._cmd_scan exits code 1 with clear stderr message on invalid --yara-rules."""
    bad_rule = tmp_path / "bad.yar"
    bad_rule.write_text('include "/etc/passwd"\nrule X { condition: true }\n', encoding="utf-8")

    scan_args = argparse.Namespace(
        dump=str(dump_path("mock_cisco_ios.bin")),
        output_dir=str(tmp_path / "out"),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=None,
        yara_rules=str(bad_rule),
        yara_timeout=15,
    )
    with pytest.raises(SystemExit) as exc:
        cli._cmd_scan(scan_args)
    assert exc.value.code == 1
    assert "Error loading YARA rules" in capsys.readouterr().err
