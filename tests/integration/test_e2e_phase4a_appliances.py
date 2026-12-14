"""End-to-end integration tests for Phase 4A appliances and generic Linux."""

import os
from pathlib import Path
from typing import Callable

import vantacore_engine.cli as cli
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.detector import ArchitectureDetector
from vantacore_engine.extractors.base import ExtractorDAGExecutor


def test_e2e_phase4a_all_new_appliance_and_linux_fixtures(
    dump_path: Callable[[str], Path], tmp_path: Path
) -> None:
    """Verify full platform detection, backend init, and DAG execution across all 6 new fixtures."""
    cases = [
        (
            "mock_sonicwall_sma.bin",
            "sonicwall_sma",
            {
                "sonicwall_sma_sessions",
                "sonicwall_sma_secrets",
                "sonicwall_sma_config",
                "sonicwall_sma_anomalies",
            },
        ),
        (
            "mock_fortinet_fortios.bin",
            "fortinet_fortios",
            {
                "fortios_sessions",
                "fortios_secrets",
                "fortios_policies",
                "fortios_admins",
            },
        ),
        (
            "mock_f5_bigip.bin",
            "f5_bigip",
            {"f5_sessions", "f5_secrets"},
        ),
        (
            "mock_juniper_junos.bin",
            "juniper_junos",
            {"junos_sessions", "junos_routes", "junos_secrets"},
        ),
        (
            "mock_citrix_netscaler.bin",
            "citrix_netscaler",
            {"citrix_sessions", "citrix_secrets"},
        ),
        (
            "mock_generic_linux.bin",
            "linux",
            set(),
        ),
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
