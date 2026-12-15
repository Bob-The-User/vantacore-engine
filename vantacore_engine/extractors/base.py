"""Base abstract classes and DAG executor for extractor plugins."""

from abc import ABC, abstractmethod
from collections import deque
import dataclasses
import logging
from pathlib import Path
import time
from typing import BinaryIO, Callable, Optional

from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class HopTracker:
    """Per-extractor hop consumption tracking for traversal cap reporting."""

    hops_consumed: int = 0
    truncated: bool = False
    truncation_offset: int = 0


class ExtractorSuccessRecord(dict):
    """Dictionary representing a succeeded extractor with backwards-compatible string comparison."""

    def __eq__(self, other: object) -> bool:
        """Compare record against another record or string extractor name.

        Args:
            other: String name or dictionary to compare against.

        Returns:
            True if names match when compared to string, or standard dict equality.

        """
        if isinstance(other, str):
            return self.get("name") == other
        return super().__eq__(other)


class BaseExtractor(ABC):
    """Abstract base class for all memory artifact extractors."""

    name: str = ""
    compatible_platforms: list[str] = []
    dependencies: list[str] = []

    def __init__(self) -> None:
        """Initialize extractor with fresh HopTracker."""
        self._hop_tracker = HopTracker()

    @abstractmethod
    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Run the extractor on the memory dump.

        Args:
            backend: TranslationBackend instance for virtual memory reading.
            dump_handle: Open file handle for physical memory access.
            output_dir: Output directory path for writing extracted artifacts.

        Returns:
            Dictionary containing extracted data artifacts.

        """


class CycleError(Exception):
    """Raised when a cyclic dependency is detected among extractors."""


class ExtractorDAGExecutor:
    """Executes extractor plugins in topological dependency order."""

    def __init__(
        self,
        extractors: list[BaseExtractor],
        platform_name: str,
    ) -> None:
        """Initialize and resolve topological order for compatible extractors.

        Args:
            extractors: List of BaseExtractor instances available.
            platform_name: Detected platform name string.

        """
        self._extractors = [
            e
            for e in extractors
            if platform_name in e.compatible_platforms or "*" in e.compatible_platforms
        ]
        self._disabled: list[str] = []
        self._execution_order: list[BaseExtractor] = self._resolve_dag()

    def _resolve_dag(self) -> list[BaseExtractor]:
        """Resolve topological execution order using Kahn's algorithm.

        Returns:
            List of BaseExtractor instances in execution order.

        """
        name_map = {e.name: e for e in self._extractors}
        in_degree = {e.name: 0 for e in self._extractors}
        dependents: dict[str, list[str]] = {e.name: [] for e in self._extractors}

        for e in self._extractors:
            for dep_name in e.dependencies:
                if dep_name in in_degree:
                    in_degree[e.name] += 1
                    dependents[dep_name].append(e.name)

        queue: deque[str] = deque(
            [name for name, deg in in_degree.items() if deg == 0]
        )
        sorted_names: list[str] = []

        while queue:
            node = queue.popleft()
            sorted_names.append(node)
            for dep in dependents.get(node, []):
                in_degree[dep] -= 1
                if in_degree[dep] == 0:
                    queue.append(dep)

        if len(sorted_names) < len(self._extractors):
            cycle_names = [e.name for e in self._extractors if e.name not in sorted_names]
            logger.critical(
                "Cyclic dependency detected among: %s. Disabling all extractors in the cycle.",
                cycle_names,
            )
            self._disabled.extend(cycle_names)

        return [name_map[name] for name in sorted_names]

    def execute(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
        timeout_seconds: Optional[float] = None,
        progress_callback: Optional[Callable[[str, int, int, str], None]] = None,
    ) -> dict:
        """Execute all compatible extractors in topological order.

        Args:
            backend: TranslationBackend instance for memory resolution.
            dump_handle: Open file handle for physical memory read access.
            output_dir: Directory path for artifact writing.
            timeout_seconds: Optional cooperative wall-clock timeout in seconds.
            progress_callback: Optional callback ``(name, idx, total, status)``.

        Returns:
            Dictionary containing merged extractor results and scan status block.

        """
        succeeded_extractors: list[BaseExtractor] = []
        failed: list[str] = []
        skipped: list[str] = []
        merged_results: dict = {}
        timed_out = False
        start_ts = time.monotonic()

        succeeded_set: set[str] = set()
        total = len(self._execution_order)

        def _notify(name: str, idx: int, status: str) -> None:
            if progress_callback is not None:
                try:
                    progress_callback(name, idx, total, status)
                except Exception:
                    pass

        for idx, extractor in enumerate(self._execution_order, start=1):
            if timeout_seconds is not None and (time.monotonic() - start_ts) >= timeout_seconds:
                timed_out = True
                logger.warning(
                    "ExtractorDAGExecutor: timeout %.2fs reached; skipping remaining extractors.",
                    timeout_seconds,
                )
                for rem_idx, rem_ext in enumerate(self._execution_order[idx - 1 :], start=idx):
                    skipped.append(rem_ext.name)
                    _notify(rem_ext.name, rem_idx, "skipped")
                break

            missing_dep = None
            for dep in extractor.dependencies:
                if dep not in succeeded_set:
                    missing_dep = dep
                    break

            if missing_dep is not None:
                skipped.append(extractor.name)
                logger.warning(
                    "Extractor '%s' skipped because dependency '%s' failed or was skipped.",
                    extractor.name,
                    missing_dep,
                )
                _notify(extractor.name, idx, "skipped")
                continue

            _notify(extractor.name, idx, "starting")
            try:
                res = extractor.run(backend, dump_handle, output_dir)
                if isinstance(res, dict):
                    for key, value in res.items():
                        if (
                            key in merged_results
                            and isinstance(merged_results[key], list)
                            and isinstance(value, list)
                        ):
                            merged_results[key].extend(value)
                        else:
                            merged_results[key] = value
                succeeded_extractors.append(extractor)
                succeeded_set.add(extractor.name)
                _notify(extractor.name, idx, "completed")
            except Exception as exc:
                failed.append(extractor.name)
                logger.critical(
                    "Extractor '%s' failed with: %s. Skipping. Other extractors will continue.",
                    extractor.name,
                    exc,
                )
                _notify(extractor.name, idx, "failed")

        overall = "COMPLETE" if not failed and not skipped and not timed_out else "PARTIAL"

        extractors_succeeded = [
            ExtractorSuccessRecord(
                name=e.name,
                hops_consumed=getattr(e, "_hop_tracker", HopTracker()).hops_consumed,
                truncated=getattr(e, "_hop_tracker", HopTracker()).truncated,
                truncation_offset=getattr(e, "_hop_tracker", HopTracker()).truncation_offset,
            )
            for e in succeeded_extractors
        ]

        return {
            "scan_status": {
                "overall": overall,
                "timed_out": timed_out,
                "extractors_succeeded": extractors_succeeded,
                "extractors_failed": failed,
                "extractors_skipped": skipped,
            },
            **merged_results,
        }
