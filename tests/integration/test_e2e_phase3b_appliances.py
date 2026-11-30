"""End-to-end integration tests for Phase 3B appliances, struct walks, and CLI --swap-path."""

import argparse
import json
import os
from pathlib import Path
from typing import Callable

import pytest

import vantacore_engine.cli as cli
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.detector import ArchitectureDetector
from vantacore_engine.extractors.base import ExtractorDAGExecutor


def test_e2e_phase3b_all_appliance_fixtures(
    dump_path: Callable[[str], Path], tmp_path: Path
) -> None:
    """Verify full DAG execution across ASA structs, FTD, NX-OS, PAN-OS, and Ivanti fixtures."""
    cases = [
        ("mock_cisco_asa_lina_structs.bin", "cisco_asa", {"connections", "acl_rules", "vpn_sessions", "lina_threads"}),
        ("mock_cisco_ftd.bin", "cisco_ftd", {"ftd_snort_rules", "ftd_sessions"}),
        ("mock_cisco_nxos.bin", "cisco_nxos", {"cli_history", "snmp_community_strings"}),
        ("mock_paloalto_panos.bin", "paloalto_panos", {"panos_sessions", "panos_policies", "panos_threat_logs"}),
        ("mock_ivanti_pulsesecure.bin", "ivanti_pulsesecure", {"ivanti_sessions", "ivanti_secrets"}),
    ]

    registry = PlatformDetectorRegistry()
    arch_detector = ArchitectureDetector()

    for filename, expected_platform, expected_keys in cases:
        fixture = dump_path(filename)
        size = os.path.getsize(fixture)
        out_dir = tmp_path / filename.replace(".bin", "")
        out_dir.mkdir(parents=True, exist_ok=True)

        with open(fixture, "rb") as fh:
            det = registry.detect(fh, size)
            assert det is not None
            assert det.platform_name() == expected_platform

            fh.seek(0)
            backend = arch_detector.detect(fh, size)
            try:
                extractors = cli._discover_extractors(include_secrets=False)
                executor = ExtractorDAGExecutor(extractors, expected_platform)
                fh.seek(0)
                result = executor.execute(backend, fh, out_dir)
            finally:
                backend.close()

        assert result["scan_status"]["overall"] == "COMPLETE"
        for key in expected_keys:
            assert key in result
            assert len(result[key]) >= 1
        for rec in result["scan_status"]["extractors_succeeded"]:
            if rec["name"] != "generic/strings":
                assert rec["hops_consumed"] > 0


def test_e2e_cli_scan_with_swap_path(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify cli._cmd_scan executes cleanly with --swap-path and emits JSON output."""
    dram_file = str(dump_path("mock_zram_zswap_dram.bin"))
    swap_file = str(dump_path("mock_linux_swap.bin"))
    out_dir = tmp_path / "swap_scan"

    args = argparse.Namespace(
        dump=dram_file,
        output_dir=str(out_dir),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=swap_file,
    )
    with pytest.raises(SystemExit) as exc:
        cli._cmd_scan(args)
    assert exc.value.code == 0

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["scan_status"]["overall"] == "COMPLETE"
    assert (out_dir / "vantacore_output.json").exists()
