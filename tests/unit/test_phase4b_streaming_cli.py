"""Unit tests for Phase 4B Track C streaming extractors, DAG merge/timeout, and CLI controls."""

import argparse
import io
import json
from pathlib import Path
import time
from typing import BinaryIO, Callable
from unittest.mock import MagicMock, patch
import warnings

import pytest

import vantacore_engine.cli as cli
from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, ExtractorDAGExecutor
from vantacore_engine.extractors.generic.keys import KeysExtractor
from vantacore_engine.extractors.generic.strings import StringsExtractor


def test_strings_extractor_streaming_60k_zero_resource_warnings(tmp_path: Path) -> None:
    """Trap 8 & ST-01: 60K lines stream to strings.txt with 0 ResourceWarnings and 300s timeout."""
    discovered = cli._discover_extractors(yara_timeout=30)
    strings_ext = next(e for e in discovered if isinstance(e, StringsExtractor))
    assert strings_ext._strings_timeout == 300

    mock_stdout = "\n".join(f"str_line_{i}" for i in range(60_000)) + "\n"
    proc = MagicMock()
    proc.stdout = io.StringIO(mock_stdout)
    proc.stderr = io.StringIO("")
    proc.wait.return_value = 0

    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "dump.bin")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        with patch("subprocess.Popen", return_value=proc):
            res = strings_ext.run(FlatImageBackend(), dummy_fh, tmp_path)

    res_warns = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert res_warns == []
    assert len(res["strings"]) == 50_000
    assert res["strings_total_count"] == 60_000
    assert res["strings_truncated_in_json"] is True
    assert (tmp_path / "strings.txt").exists()
    assert len((tmp_path / "strings.txt").read_text(encoding="utf-8").splitlines()) == 60_000


def test_strings_extractor_timeout_marks_truncated(tmp_path: Path) -> None:
    """Verify StringsExtractor terminates subprocess cleanly when strings_timeout expires."""
    class _SlowStdout:
        def __init__(self) -> None:
            self._count = 0

        def __iter__(self) -> "_SlowStdout":
            return self

        def __next__(self) -> str:
            if self._count >= 5:
                raise StopIteration
            self._count += 1
            time.sleep(0.03)
            return f"slow_{self._count}\n"

        def close(self) -> None:
            pass

    proc = MagicMock()
    proc.stdout = _SlowStdout()
    proc.stderr = io.StringIO("")
    proc.wait.return_value = -15

    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "dump.bin")
    ext = StringsExtractor(max_preview=10, strings_timeout=0)  # Immediate timeout

    with patch("subprocess.Popen", return_value=proc):
        res = ext.run(FlatImageBackend(), dummy_fh, tmp_path)

    assert ext._hop_tracker.truncated is True
    assert res["strings_total_count"] <= 1


def test_keys_extractor_12k_windows_top100_and_jsonl_spill(tmp_path: Path) -> None:
    """Trap 9: 12,000 high-entropy windows spill to JSONL while inline keeps top 100."""
    # Build deterministic 256-byte high-entropy windows:
    # - 11,900 windows with 192 distinct bytes (~7.58 bits entropy)
    # - 100 windows with all 256 distinct bytes (8.0000 bits entropy)
    win_mid = bytes(i % 192 for i in range(256))
    win_max = bytes(range(256))
    payload = (win_mid * 6_000) + (win_max * 100) + (win_mid * 5_900)
    assert len(payload) == 12_000 * 256

    ext = KeysExtractor(max_preview=100)
    fh = io.BytesIO(payload)
    res = ext.run(FlatImageBackend(), fh, tmp_path)

    assert res["high_entropy_total_count"] == 12_000
    assert res["high_entropy_truncated_in_json"] is True
    assert len(res["high_entropy_regions"]) == 100
    assert all(r["entropy"] == 8.0 for r in res["high_entropy_regions"])
    artifact = Path(res["high_entropy_artifact"])
    assert artifact.exists()
    assert len(artifact.read_text(encoding="utf-8").splitlines()) == 12_000


def test_dag_list_merge_and_cooperative_timeout(tmp_path: Path) -> None:
    """Trap 11 (ST-02): List keys merge via .extend() and cooperative timeout yields PARTIAL."""
    class _ExtOne(BaseExtractor):
        name = "test/one"
        compatible_platforms = ["linux"]
        dependencies: list[str] = []

        def run(self, backend: TranslationBackend, dump_handle: BinaryIO, output_dir: Path) -> dict:
            time.sleep(0.02)
            return {"dkom_anomalies": [{"pid": 100}], "connections": [{"id": 1}]}

    class _ExtTwo(BaseExtractor):
        name = "test/two"
        compatible_platforms = ["linux"]
        dependencies: list[str] = []

        def run(self, backend: TranslationBackend, dump_handle: BinaryIO, output_dir: Path) -> dict:
            return {"dkom_anomalies": [], "connections": [{"id": 2}]}

    # Case 1: List merge preserves both without clobbering
    executor = ExtractorDAGExecutor([_ExtOne(), _ExtTwo()], "linux")
    merged = executor.execute(FlatImageBackend(), io.BytesIO(b"\x00" * 64), tmp_path)
    assert merged["dkom_anomalies"] == [{"pid": 100}]
    assert merged["connections"] == [{"id": 1}, {"id": 2}]
    assert merged["scan_status"]["timed_out"] is False

    # Case 2: Cooperative timeout skips second extractor
    events: list[tuple[str, int, int, str]] = []
    timed = executor.execute(
        FlatImageBackend(),
        io.BytesIO(b"\x00" * 64),
        tmp_path,
        timeout_seconds=0.005,
        progress_callback=lambda n, i, t, s: events.append((n, i, t, s)),
    )
    assert timed["scan_status"]["overall"] == "PARTIAL"
    assert timed["scan_status"]["timed_out"] is True
    assert timed["scan_status"]["extractors_skipped"] == ["test/two"]
    assert any(ev[3] == "skipped" and ev[0] == "test/two" for ev in events)


def test_cli_scan_platform_and_extractor_filters(
    dump_path: Callable[[str], Path],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Trap 11 (ST-05): CLI --platform, --extractors transitive deps, --skip-extractors, and errors."""
    linux_dump = str(dump_path("mock_generic_linux.bin"))

    # 1. --platform linux --extractors linux/network --skip-extractors generic/strings
    #    must auto-include linux/process as a transitive dependency!
    out1 = tmp_path / "scan1"
    args1 = argparse.Namespace(
        dump=linux_dump,
        output_dir=str(out1),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=None,
        yara_rules=None,
        yara_timeout=30,
        timeout=300,
        platform="linux",
        extractors="linux/network",
        skip_extractors="generic/strings",
    )
    with pytest.raises(SystemExit) as exc1:
        cli._cmd_scan(args1)
    assert exc1.value.code == 0
    res1 = json.loads(capsys.readouterr().out)
    succeeded1 = {r["name"] for r in res1["scan_status"]["extractors_succeeded"]}
    assert succeeded1 == {"linux/process", "linux/network"}

    # 2. --extractors linux/process runs ONLY linux/process
    out2 = tmp_path / "scan2"
    args2 = argparse.Namespace(
        dump=linux_dump,
        output_dir=str(out2),
        json_output=True,
        include_secrets=False,
        force_pml5=False,
        swap_path=None,
        pagefile_path=None,
        yara_rules=None,
        yara_timeout=30,
        timeout=300,
        platform="linux",
        extractors="linux/process",
        skip_extractors=None,
    )
    with pytest.raises(SystemExit) as exc2:
        cli._cmd_scan(args2)
    assert exc2.value.code == 0
    res2 = json.loads(capsys.readouterr().out)
    succeeded2 = [r["name"] for r in res2["scan_status"]["extractors_succeeded"]]
    assert succeeded2 == ["linux/process"]

    # 3. Invalid --platform bogus exits 1
    args_bad_plat = argparse.Namespace(
        dump=linux_dump,
        output_dir=str(tmp_path / "bad_plat"),
        json_output=True,
        platform="bogus",
        extractors=None,
        skip_extractors=None,
    )
    with pytest.raises(SystemExit) as exc_bp:
        cli._cmd_scan(args_bad_plat)
    assert exc_bp.value.code == 1
    assert "Unknown platform 'bogus'" in capsys.readouterr().err

    # 4. Invalid --extractors bogus exits 1
    args_bad_ext = argparse.Namespace(
        dump=linux_dump,
        output_dir=str(tmp_path / "bad_ext"),
        json_output=True,
        platform="linux",
        extractors="bogus/extractor",
        skip_extractors=None,
    )
    with pytest.raises(SystemExit) as exc_be:
        cli._cmd_scan(args_bad_ext)
    assert exc_be.value.code == 1
    assert "Unknown extractor(s): bogus/extractor" in capsys.readouterr().err


def test_unwritable_output_dir_graceful_fallback(tmp_path: Path) -> None:
    """Verify StringsExtractor, KeysExtractor, and LinuxNetworkExtractor handle unwritable output_dir."""
    from vantacore_engine.extractors.linux.network import LinuxNetworkExtractor

    not_a_dir = tmp_path / "regular_file"
    not_a_dir.write_bytes(b"x")

    # KeysExtractor
    k_res = KeysExtractor().run(FlatImageBackend(), io.BytesIO(b"\x00" * 512), not_a_dir)
    assert k_res["high_entropy_artifact"] is None

    # LinuxNetworkExtractor
    n_res = LinuxNetworkExtractor().run(FlatImageBackend(), io.BytesIO(b"\x00" * 512), not_a_dir)
    assert n_res["connections_artifact"] is None

    # StringsExtractor
    proc = MagicMock()
    proc.stdout = io.StringIO("alpha_str\n")
    proc.stderr = io.StringIO("")
    proc.wait.return_value = 0
    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "dump.bin")
    with patch("subprocess.Popen", return_value=proc):
        s_res = StringsExtractor().run(FlatImageBackend(), dummy_fh, not_a_dir)
    assert s_res["strings"] == ["alpha_str"]
    assert s_res["strings_artifact"] is None


def test_strings_extractor_timer_and_kill_fallback(tmp_path: Path) -> None:
    """Verify StringsExtractor timer callback and kill fallback when wait() raises TimeoutExpired."""
    import subprocess as sp

    class _InstantTriggerTimer:
        def __init__(self, _interval: float, fn) -> None:
            self._fn = fn
            self.daemon = True

        def start(self) -> None:
            self._fn()

        def cancel(self) -> None:
            pass

    proc = MagicMock()
    proc.stdout = io.StringIO("")
    proc.stderr = io.StringIO("")
    proc.wait.side_effect = [sp.TimeoutExpired("llvm-strings", 2), 0]

    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "dump.bin")
    ext = StringsExtractor(max_preview=10, strings_timeout=1)

    with patch("threading.Timer", _InstantTriggerTimer), patch("subprocess.Popen", return_value=proc):
        res = ext.run(FlatImageBackend(), dummy_fh, tmp_path)

    assert ext._hop_tracker.truncated is True
    assert proc.terminate.called
    assert proc.kill.called
    assert res["strings_total_count"] == 0
