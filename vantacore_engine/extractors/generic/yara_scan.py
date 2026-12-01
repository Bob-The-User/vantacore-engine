"""Generic YARA rule scanning extractor."""

from pathlib import Path
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.core.yara_scanner import SafeYaraScanner, YaraResourceLimits
from vantacore_engine.extractors.base import BaseExtractor, HopTracker


class YaraExtractor(BaseExtractor):
    """Platform-agnostic extractor running resource-bounded YARA scans when rules are supplied."""

    name = "generic/yara"
    compatible_platforms = ["*"]
    dependencies: list[str] = []

    def __init__(
        self,
        rules_path: Optional[str] = None,
        timeout_seconds: int = 30,
    ) -> None:
        """Initialize YaraExtractor with optional YARA rules path and timeout.

        Args:
            rules_path: Optional path to YARA rule file or directory.
            timeout_seconds: Scan timeout in seconds (default ``30``).

        """
        super().__init__()
        self._rules_path = rules_path
        self._timeout_seconds = timeout_seconds

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Run SafeYaraScanner over the memory dump when ``rules_path`` is configured.

        Args:
            backend: Active ``TranslationBackend`` instance (unused for physical scan).
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            YARA match dictionary, or ``{}`` when no ``rules_path`` is configured.

        """
        del backend, output_dir
        self._hop_tracker = HopTracker()
        if self._rules_path is None:
            return {}

        dump_handle.seek(0, 2)
        file_size = dump_handle.tell()
        dump_handle.seek(0)

        limits = YaraResourceLimits(timeout_seconds=self._timeout_seconds)
        scanner = SafeYaraScanner(self._rules_path, limits=limits)
        result = scanner.scan_dump(dump_handle, file_size)
        self._hop_tracker.hops_consumed = scanner.last_chunks_scanned
        self._hop_tracker.truncated = bool(
            result.get("yara_status", {}).get("truncated", False)
        )
        return result
