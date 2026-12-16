"""StringsExtractor running llvm-strings binary against memory dumps."""

import logging
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker

logger = logging.getLogger(__name__)

DEFAULT_MAX_LINE_CHARS: int = 65_536
READ_CHUNK_SIZE: int = 65_536


def _resolve_llvm_strings_binary() -> Path:
    """Resolve absolute path to llvm-strings executable.

    Returns:
        Path object pointing to llvm-strings binary.

    Raises:
        RuntimeError: If llvm-strings binary cannot be found.

    """
    candidate = Path(sys.prefix) / "bin" / "llvm-strings"
    if candidate.exists():
        return candidate

    which_path = shutil.which("llvm-strings")
    if which_path is not None:
        return Path(which_path)

    raise RuntimeError("llvm-strings binary not found. Install llvm-tools via pixi.")


class StringsExtractor(BaseExtractor):
    """Extractor executing llvm-strings to extract printable ASCII/UTF-8 strings."""

    name = "generic/strings"
    compatible_platforms = ["*"]
    dependencies: list[str] = []

    def __init__(
        self,
        max_preview: int = 50_000,
        strings_timeout: int = 300,
        max_line_chars: int = DEFAULT_MAX_LINE_CHARS,
    ) -> None:
        """Initialize StringsExtractor with bounded inline preview and subprocess timeout.

        Args:
            max_preview: Maximum string lines kept inline in JSON output.
            strings_timeout: Maximum wall-clock seconds for ``llvm-strings`` execution.
            max_line_chars: Maximum characters retained per extracted line.

        """
        super().__init__()
        self._max_preview = max_preview
        self._strings_timeout = strings_timeout
        self._max_line_chars = max(1, int(max_line_chars))
        self._read_chunk_size = READ_CHUNK_SIZE

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Stream llvm-strings subprocess output to disk and return bounded preview.

        Args:
            backend: TranslationBackend instance (unused).
            dump_handle: Open file handle for physical memory dump.
            output_dir: Output directory path.

        Returns:
            Dictionary containing preview list, total count, artifact path, and truncation flag.

        Raises:
            RuntimeError: If dump_handle lacks a valid file path name.

        """
        self._hop_tracker = HopTracker()
        binary = _resolve_llvm_strings_binary()

        file_path = getattr(dump_handle, "name", None)
        if not file_path or not isinstance(file_path, (str, Path)):
            raise RuntimeError("dump_handle must be a file object with a valid file path name attribute")

        artifact_path: Optional[Path] = Path(output_dir) / "strings.txt"
        artifact_fh = None
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            artifact_fh = open(artifact_path, "w", encoding="utf-8")
        except OSError as err:
            logger.warning("StringsExtractor: unable to open %s for writing: %s", artifact_path, err)
            artifact_path = None

        cmd = [str(binary), "-n", "6", str(file_path)]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
        )

        preview: list[str] = []
        total_count = 0
        timed_out = False
        overlong_truncated_count = 0
        start_ts = time.monotonic()

        def _emit_line(parts: list[str]) -> None:
            """Write a completed line to artifact/preview and increment total_count."""
            nonlocal total_count
            line = "".join(parts).rstrip("\r")
            if artifact_fh is not None:
                artifact_fh.write(line + "\n")
            if len(preview) < self._max_preview:
                preview.append(line)
            total_count += 1

        def _on_timeout() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                proc.terminate()
            except OSError:
                pass

        timer = threading.Timer(self._strings_timeout, _on_timeout)
        timer.daemon = True
        timer.start()

        try:
            if proc.stdout is not None:
                current_parts: list[str] = []
                current_len = 0
                dropping_overlong = False
                pending_cr = False

                while True:
                    if timed_out or (time.monotonic() - start_ts > self._strings_timeout):
                        timed_out = True
                        break
                    chunk = proc.stdout.read(self._read_chunk_size)
                    if timed_out or (time.monotonic() - start_ts > self._strings_timeout):
                        timed_out = True
                        break
                    if not chunk:
                        break

                    if pending_cr:
                        pending_cr = False
                        if not chunk.startswith("\n"):
                            chunk = "\r" + chunk

                    if chunk.endswith("\r"):
                        pending_cr = True
                        chunk = chunk[:-1]
                        if not chunk:
                            continue

                    segments = chunk.split("\n")
                    for seg in segments[:-1]:
                        seg_clean = seg[:-1] if seg.endswith("\r") else seg
                        if not dropping_overlong:
                            rem = self._max_line_chars - current_len
                            if len(seg_clean) > rem:
                                if rem > 0:
                                    current_parts.append(seg_clean[:rem])
                                overlong_truncated_count += 1
                                self._hop_tracker.truncated = True
                            elif seg_clean:
                                current_parts.append(seg_clean)
                        _emit_line(current_parts)
                        current_parts.clear()
                        current_len = 0
                        dropping_overlong = False

                    tail = segments[-1]
                    if tail and not dropping_overlong:
                        rem = self._max_line_chars - current_len
                        if len(tail) <= rem:
                            current_parts.append(tail)
                            current_len += len(tail)
                        else:
                            if rem > 0:
                                current_parts.append(tail[:rem])
                            current_len = self._max_line_chars
                            dropping_overlong = True
                            overlong_truncated_count += 1
                            self._hop_tracker.truncated = True

                if not timed_out and (current_parts or dropping_overlong):
                    _emit_line(current_parts)

            if overlong_truncated_count > 0:
                logger.warning(
                    "StringsExtractor: truncated %d overlong line(s) exceeding %d-character cap.",
                    overlong_truncated_count,
                    self._max_line_chars,
                )

            if timed_out:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except (subprocess.TimeoutExpired, OSError):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                logger.warning(
                    "StringsExtractor: llvm-strings timed out after %ds; partial strings retained.",
                    self._strings_timeout,
                )
                self._hop_tracker.truncated = True
            else:
                returncode = proc.wait()
                if returncode not in (0, None):
                    logger.warning("llvm-strings exited with code %d", returncode)
        finally:
            timer.cancel()
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            try:
                proc.wait(timeout=2)
            except (subprocess.TimeoutExpired, OSError):
                try:
                    proc.kill()
                    proc.wait(timeout=2)
                except (subprocess.TimeoutExpired, OSError):
                    pass
            if artifact_fh is not None:
                artifact_fh.close()

        return {
            "strings": preview,
            "strings_total_count": total_count,
            "strings_artifact": str(artifact_path) if artifact_path is not None else None,
            "strings_truncated_in_json": total_count > len(preview),
        }
