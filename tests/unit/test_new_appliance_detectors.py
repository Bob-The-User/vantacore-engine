"""Unit tests for Phase 3B appliance detectors (FTD, NX-OS, PAN-OS, Ivanti)."""

import io
import os
from pathlib import Path
from typing import Callable

from vantacore_engine.core.backends.appliances.cisco_ftd import CiscoFTDDetector
from vantacore_engine.core.backends.appliances.cisco_nxos import CiscoNXOSDetector
from vantacore_engine.core.backends.appliances.ivanti_pulsesecure import (
    IvantiPulseSecureDetector,
)
from vantacore_engine.core.backends.appliances.paloalto_panos import (
    PaloAltoPANOSDetector,
)
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend


def test_registry_lists_all_eight_platforms() -> None:
    """Verify PlatformDetectorRegistry auto-discovers all 8 platforms."""
    registry = PlatformDetectorRegistry()
    registered = set(registry.list_registered())
    expected = {
        "cisco_asa",
        "cisco_ios",
        "cisco_iosxe",
        "cisco_ftd",
        "cisco_nxos",
        "paloalto_panos",
        "ivanti_pulsesecure",
        "generic_flat",
    }
    assert expected.issubset(registered)


def test_new_detectors_route_exact_fixtures(dump_path: Callable[[str], Path]) -> None:
    """Verify each appliance fixture routes to its exact detector with score >= 0.65."""
    registry = PlatformDetectorRegistry()

    expected_routing = [
        ("mock_cisco_ftd.bin", "cisco_ftd"),
        ("mock_cisco_nxos.bin", "cisco_nxos"),
        ("mock_paloalto_panos.bin", "paloalto_panos"),
        ("mock_ivanti_pulsesecure.bin", "ivanti_pulsesecure"),
        ("mock_cisco_asa_lina.bin", "cisco_asa"),
        ("mock_cisco_asa_lina_structs.bin", "cisco_asa"),
        ("mock_cisco_ios.bin", "cisco_ios"),
        ("mock_cisco_iosxe.bin", "cisco_iosxe"),
    ]

    for filename, expected_platform in expected_routing:
        path = dump_path(filename)
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            det = registry.detect(fh, size)
            assert det is not None, f"{filename} returned None"
            assert det.platform_name() == expected_platform
            fh.seek(0)
            assert det.detect(fh, size) >= 0.65


def test_non_matching_and_generic_elf_score_below_threshold(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify ST-05: secondary tokens alone never trigger false positives (< 0.60)."""
    for filename in ("mock_raw_dram.bin", "mock_elf_core_x86_64.bin"):
        path = dump_path(filename)
        size = os.path.getsize(path)
        with open(path, "rb") as fh:
            for det in (
                CiscoFTDDetector(),
                CiscoNXOSDetector(),
                PaloAltoPANOSDetector(),
                IvantiPulseSecureDetector(),
            ):
                assert det.detect(fh, size) < 0.60

    # Generic ELF containing b"Snort" + b"FTD" (no primary anchor) must score 0.0
    adv_buf = bytearray(8192)
    adv_buf[0:8] = b"\x7fELF\x02\x01\x01\x00"
    adv_buf[0x100:0x105] = b"Snort"
    adv_buf[0x200:0x203] = b"FTD"
    adv_io = io.BytesIO(bytes(adv_buf))
    assert CiscoFTDDetector().detect(adv_io, len(adv_buf)) == 0.0

    # Cross-check mock_cisco_asa_lina.bin scores 0.0 on new detectors
    asa_path = dump_path("mock_cisco_asa_lina.bin")
    asa_size = os.path.getsize(asa_path)
    with open(asa_path, "rb") as fh:
        assert CiscoFTDDetector().detect(fh, asa_size) == 0.0
        assert CiscoNXOSDetector().detect(fh, asa_size) == 0.0
        assert PaloAltoPANOSDetector().detect(fh, asa_size) == 0.0
        assert IvantiPulseSecureDetector().detect(fh, asa_size) == 0.0


def test_new_detector_metadata_and_backend_classes() -> None:
    """Verify backend class and extractor paths for all 4 new detectors."""
    ftd = CiscoFTDDetector()
    assert ftd.get_translation_backend_class() is X86_64TranslationBackend
    assert ftd.get_compatible_extractor_paths() == ["generic", "linux", "cisco/common", "cisco/ftd"]

    nxos = CiscoNXOSDetector()
    assert nxos.get_translation_backend_class() is X86_64TranslationBackend
    assert nxos.get_compatible_extractor_paths() == ["generic", "linux", "cisco/common"]

    panos = PaloAltoPANOSDetector()
    assert panos.get_translation_backend_class() is X86_64TranslationBackend
    assert panos.get_compatible_extractor_paths() == ["generic", "linux", "paloalto"]

    ivanti = IvantiPulseSecureDetector()
    assert ivanti.get_translation_backend_class() is X86_64TranslationBackend
    assert ivanti.get_compatible_extractor_paths() == ["generic", "linux", "ivanti"]
