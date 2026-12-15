"""KeysExtractor scanning memory for high-entropy secret/key candidate regions."""

import heapq
import json
import logging
import math
from pathlib import Path
from typing import BinaryIO, Optional

import numpy as np

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker

logger = logging.getLogger(__name__)


def _calculate_shannon_entropy(data: bytes) -> float:
    """Calculate base-2 Shannon entropy for a byte sequence.

    Args:
        data: Input byte array.

    Returns:
        Entropy float value between 0.0 and 8.0.

    """
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    length = len(data)
    for count in counts:
        if count > 0:
            prob = count / length
            entropy -= prob * math.log2(prob)
    return entropy


def _compute_window_entropies(chunk: bytes, window_size: int = 256) -> list[float]:
    """Compute base-2 Shannon entropy across fixed-size windows using vectorized NumPy.

    Args:
        chunk: Raw byte buffer.
        window_size: Window size in bytes (default ``256``).

    Returns:
        List of float Shannon entropies for each complete window in ``chunk``.

    """
    n_windows = len(chunk) // window_size
    if n_windows <= 0:
        return []
    arr = np.frombuffer(chunk[: n_windows * window_size], dtype=np.uint8).reshape(
        n_windows, window_size
    )
    row_offsets = (np.arange(n_windows, dtype=np.int64) * 256)[:, None]
    flat_counts = np.bincount(
        (arr.astype(np.int64) + row_offsets).ravel(), minlength=n_windows * 256
    )
    counts = flat_counts.reshape(n_windows, 256)
    probs = counts / float(window_size)
    nonzero = probs > 0
    log_probs = np.zeros_like(probs, dtype=np.float64)
    log_probs[nonzero] = np.log2(probs[nonzero])
    entropies = -(probs * log_probs).sum(axis=1)
    return entropies.tolist()


class KeysExtractor(BaseExtractor):
    """Extractor that scans memory for high-entropy regions (cryptographic keys)."""

    name = "generic/keys"
    compatible_platforms = ["*"]
    dependencies: list[str] = []
    MAX_HOPS = 500_000
    CHUNK_SIZE = 1024 * 1024

    def __init__(self, max_preview: int = 10_000) -> None:
        """Initialize KeysExtractor with bounded top-K inline preview size.

        Args:
            max_preview: Maximum highest-entropy regions kept inline in JSON output.

        """
        super().__init__()
        self._max_preview = max_preview

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Scan physical memory in 1 MB chunks, spill all hits to JSONL, and return top-K preview.

        Args:
            backend: TranslationBackend instance (unused for physical scan).
            dump_handle: Open file handle for physical memory access.
            output_dir: Output directory path.

        Returns:
            Dictionary containing top high-entropy regions, total count, artifact path, and flag.

        """
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        artifact_path: Optional[Path] = Path(output_dir) / "high_entropy_regions.jsonl"
        artifact_fh = None
        try:
            Path(output_dir).mkdir(parents=True, exist_ok=True)
            artifact_fh = open(artifact_path, "w", encoding="utf-8")
        except OSError as err:
            logger.warning("KeysExtractor: unable to open %s for writing: %s", artifact_path, err)
            artifact_path = None

        top_heap: list[tuple[float, int, dict]] = []
        total_count = 0
        window_size = 256
        stride = 256

        try:
            while True:
                offset = dump_handle.tell()
                if offset >= total_size:
                    break
                if self._hop_tracker.hops_consumed >= self.MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = offset
                    logger.warning(
                        "KeysExtractor: 500,000-hop cap reached at offset %d. Truncating scan.",
                        offset,
                    )
                    break

                chunk = dump_handle.read(self.CHUNK_SIZE)
                if not chunk:
                    break
                self._hop_tracker.hops_consumed += 1

                entropies = _compute_window_entropies(chunk, window_size=window_size)
                for win_idx, entropy in enumerate(entropies):
                    if entropy >= 7.0:
                        win_abs_offset = offset + win_idx * stride
                        rounded_ent = round(float(entropy), 4)
                        rec = {
                            "offset": win_abs_offset,
                            "length": window_size,
                            "entropy": rounded_ent,
                        }
                        if artifact_fh is not None:
                            artifact_fh.write(json.dumps(rec) + "\n")
                        total_count += 1
                        if self._max_preview > 0:
                            item = (rounded_ent, -win_abs_offset, rec)
                            if len(top_heap) < self._max_preview:
                                heapq.heappush(top_heap, item)
                            elif (rounded_ent, -win_abs_offset) > (top_heap[0][0], top_heap[0][1]):
                                heapq.heapreplace(top_heap, item)
        finally:
            if artifact_fh is not None:
                artifact_fh.close()

        sorted_items = sorted(top_heap, key=lambda x: (-x[0], x[2]["offset"]))
        preview = [item[2] for item in sorted_items]

        return {
            "high_entropy_regions": preview,
            "high_entropy_total_count": total_count,
            "high_entropy_artifact": str(artifact_path) if artifact_path is not None else None,
            "high_entropy_truncated_in_json": total_count > len(preview),
        }
