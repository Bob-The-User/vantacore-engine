"""Unit tests for StringsExtractor."""

import io
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.extractors.generic.strings import StringsExtractor


def _make_mock_popen(lines_text: str, returncode: int = 0) -> MagicMock:
    """Create a Popen-compatible mock with real StringIO stdout/stderr."""
    proc = MagicMock()
    proc.stdout = io.StringIO(lines_text)
    proc.stderr = io.StringIO("")
    proc.wait.return_value = returncode
    return proc


def test_strings_extractor_basic(tmp_path: Path) -> None:
    """Verify StringsExtractor runs llvm-strings on file and captures output."""
    dump_file = tmp_path / "test_dump.bin"
    dump_file.write_bytes(b"Hello World\x00This is a test string pattern\x00")

    ext = StringsExtractor()
    backend = FlatImageBackend()
    with open(dump_file, "rb") as fh:
        res = ext.run(backend, fh, tmp_path)

    assert isinstance(res["strings"], list)
    assert any("Hello World" in s or "This is a test string" in s for s in res["strings"])
    assert (tmp_path / "strings.txt").exists()


def test_strings_extractor_missing_binary_raises_runtime_error() -> None:
    """Verify RuntimeError is raised when llvm-strings binary cannot be resolved."""
    ext = StringsExtractor()
    backend = FlatImageBackend()
    dummy_fh = MagicMock()
    dummy_fh.name = "/tmp/dummy.bin"

    with patch("pathlib.Path.exists", return_value=False), patch("shutil.which", return_value=None):
        with pytest.raises(RuntimeError, match="llvm-strings binary not found"):
            ext.run(backend, dummy_fh, Path("/tmp"))


def test_strings_extractor_truncates_at_50k_lines(tmp_path: Path) -> None:
    """Verify output strings list is truncated to 50,000 entries max while spilling all 60K."""
    ext = StringsExtractor()
    backend = FlatImageBackend()
    dummy_fh = MagicMock()
    dummy_fh.name = "/tmp/dummy.bin"

    mock_stdout = "\n".join([f"string_{i}" for i in range(60_000)]) + "\n"
    proc = _make_mock_popen(mock_stdout, returncode=0)

    with patch("subprocess.Popen", return_value=proc):
        res = ext.run(backend, dummy_fh, tmp_path)

    assert len(res["strings"]) == 50_000
    assert res["strings"][0] == "string_0"
    assert res["strings"][-1] == "string_49999"
    assert res["strings_total_count"] == 60_000
    assert res["strings_truncated_in_json"] is True
    assert res["strings_artifact"] == str(tmp_path / "strings.txt")
    assert len((tmp_path / "strings.txt").read_text(encoding="utf-8").splitlines()) == 60_000


def test_strings_extractor_invalid_dump_handle_raises_runtime_error() -> None:
    """Verify error when dump_handle does not have a valid string path name."""
    ext = StringsExtractor()
    backend = FlatImageBackend()
    bad_fh = MagicMock()
    bad_fh.name = 12345  # Not a str or Path

    with patch(
        "vantacore_engine.extractors.generic.strings._resolve_llvm_strings_binary",
        return_value=Path("/usr/bin/llvm-strings"),
    ):
        with pytest.raises(RuntimeError, match="dump_handle must be a file object"):
            ext.run(backend, bad_fh, Path("/tmp"))


def test_strings_extractor_nonzero_returncode_warning(
    caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    """Verify warning logged when llvm-strings exits non-zero."""
    caplog.set_level(logging.WARNING)
    ext = StringsExtractor()
    backend = FlatImageBackend()
    dummy_fh = MagicMock()
    dummy_fh.name = "/tmp/dummy.bin"

    proc = _make_mock_popen("some_string\n", returncode=1)

    with patch("subprocess.Popen", return_value=proc):
        res = ext.run(backend, dummy_fh, tmp_path)

    assert "llvm-strings exited with code 1" in caplog.text
    assert res["strings"] == ["some_string"]
    assert res["strings_total_count"] == 1
    assert res["strings_truncated_in_json"] is False


def test_missing_llvm_strings_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify _resolve_llvm_strings_binary raises RuntimeError when binary is absent."""
    import shutil
    import sys
    from vantacore_engine.extractors.generic.strings import _resolve_llvm_strings_binary

    monkeypatch.setattr(sys, "prefix", "/nonexistent")
    monkeypatch.setattr(shutil, "which", lambda *a, **kw: None)

    with pytest.raises(RuntimeError, match="llvm-strings binary not found"):
        _resolve_llvm_strings_binary()


def test_strings_extractor_unbroken_single_line_bomb(
    caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    """Trap 2 (P4B-06): 500 KB unbroken single-line stream is capped in O(1) RAM without logging content."""
    caplog.set_level(logging.WARNING)
    ext = StringsExtractor(max_preview=10, max_line_chars=1024)
    backend = FlatImageBackend()
    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "bomb.bin")

    bomb_payload = ("A" * 500_000) + "\nshort_after\n"
    proc = _make_mock_popen(bomb_payload, returncode=0)

    with patch("subprocess.Popen", return_value=proc):
        res = ext.run(backend, dummy_fh, tmp_path)

    assert res["strings_total_count"] == 2
    assert len(res["strings"][0]) == 1024
    assert res["strings"][0] == "A" * 1024
    assert res["strings"][1] == "short_after"
    assert ext._hop_tracker.truncated is True

    artifact_lines = (tmp_path / "strings.txt").read_text(encoding="utf-8").splitlines()
    assert len(artifact_lines) == 2
    assert len(artifact_lines[0]) == 1024
    assert len(artifact_lines[1]) == 11
    assert "truncated 1 overlong line(s)" in caplog.text
    assert "AAAA" not in caplog.text


def test_strings_extractor_chunk_boundary_crlf_and_bare_cr(tmp_path: Path) -> None:
    """Trap 3 (P4B-06): Cross-chunk CRLF preserves full line while bare CR + trailing char caps cleanly."""
    class _ChunkStdout:
        def __init__(self, chunks: list[str]) -> None:
            self._chunks = list(chunks)

        def read(self, size: int = -1) -> str:
            if not self._chunks:
                return ""
            return self._chunks.pop(0)

        def close(self) -> None:
            pass

    backend = FlatImageBackend()
    dummy_fh = MagicMock()
    dummy_fh.name = str(tmp_path / "crlf.bin")

    # (a) Split \r\n across chunk boundary at exact max_line_chars
    proc_a = MagicMock()
    proc_a.stdout = _ChunkStdout(["B" * 16 + "\r", "\nnext_line"])
    proc_a.stderr = io.StringIO("")
    proc_a.wait.return_value = 0

    ext_a = StringsExtractor(max_preview=10, max_line_chars=16)
    with patch("subprocess.Popen", return_value=proc_a):
        res_a = ext_a.run(backend, dummy_fh, tmp_path / "case_a")

    assert res_a["strings"] == ["B" * 16, "next_line"]
    assert res_a["strings_total_count"] == 2
    assert ext_a._hop_tracker.truncated is False

    # (b) Bare \r followed by "X\n" across chunk boundary exceeds 16-char cap
    proc_b = MagicMock()
    proc_b.stdout = _ChunkStdout(["B" * 16 + "\r", "X\n"])
    proc_b.stderr = io.StringIO("")
    proc_b.wait.return_value = 0

    ext_b = StringsExtractor(max_preview=10, max_line_chars=16)
    with patch("subprocess.Popen", return_value=proc_b):
        res_b = ext_b.run(backend, dummy_fh, tmp_path / "case_b")

    assert res_b["strings"] == ["B" * 16]
    assert ext_b._hop_tracker.truncated is True

    # (c) Unterminated overlong EOF tail emits capped line cleanly
    proc_c = MagicMock()
    proc_c.stdout = _ChunkStdout(["C" * 10, "C" * 20])
    proc_c.stderr = io.StringIO("")
    proc_c.wait.return_value = 0

    ext_c = StringsExtractor(max_preview=10, max_line_chars=16)
    with patch("subprocess.Popen", return_value=proc_c):
        res_c = ext_c.run(backend, dummy_fh, tmp_path / "case_c")

    assert res_c["strings"] == ["C" * 16]
    assert res_c["strings_total_count"] == 1
    assert ext_c._hop_tracker.truncated is True


