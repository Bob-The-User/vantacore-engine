"""Windows x64 EPROCESS list-walk and pool-tag carving extractor with DKOM detection."""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.windows.layouts import (
    WindowsStructLayout,
    clean_ascii_name,
    is_valid_kernel_va,
    select_windows_layout,
)

logger = logging.getLogger(__name__)

_MAX_HOPS = 500_000
_EPROCESS_READ_SIZE = 0x800
_MAX_PID = 0xFFFFFC


def _parse_eprocess_buf(
    buf: bytes,
    layout: WindowsStructLayout,
    va: int,
    source: str,
) -> Optional[dict]:
    """Validate and decode a raw ``_EPROCESS`` byte buffer."""
    if len(buf) < layout.eprocess_name + 15:
        return None

    pid = struct.unpack_from("<Q", buf, layout.eprocess_pid)[0]
    if pid > _MAX_PID or (pid % 4) != 0:
        return None

    name = clean_ascii_name(buf[layout.eprocess_name : layout.eprocess_name + 15])
    if not name:
        return None

    raw_dtb = struct.unpack_from("<Q", buf, layout.kprocess_dtb)[0]
    dtb = raw_dtb & 0xFFFFFFFFFFFFF000
    if dtb == 0:
        return None

    ppid = struct.unpack_from("<Q", buf, layout.eprocess_ppid)[0]
    if ppid > _MAX_PID or (ppid % 4) != 0:
        ppid = 0

    peb_va = struct.unpack_from("<Q", buf, layout.eprocess_peb)[0]
    vad_root_va = (
        struct.unpack_from("<Q", buf, layout.eprocess_vad_root)[0]
        if len(buf) >= layout.eprocess_vad_root + 8
        else 0
    )
    exit_time = (
        struct.unpack_from("<Q", buf, layout.eprocess_exit_time)[0]
        if len(buf) >= layout.eprocess_exit_time + 8
        else 0
    )

    return {
        "pid": pid,
        "ppid": ppid,
        "name": name,
        "dtb": hex(dtb),
        "peb_va": peb_va,
        "vad_root_va": vad_root_va,
        "exit_time": exit_time,
        "exited": bool(exit_time != 0),
        "va": va,
        "source": source,
    }


class WindowsProcessExtractor(BaseExtractor):
    """Extractor for Windows processes via ``ActiveProcessLinks`` and ``Proc`` pool carving."""

    name = "windows/process"
    compatible_platforms = ["windows"]
    dependencies: list[str] = []

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Execute dual-path Windows process extraction and DKOM unlinking detection.

        Args:
            backend: Active ``WindowsTranslationBackend`` instance.
            dump_handle: Open binary dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``windows_processes`` and ``dkom_anomalies`` lists.

        """
        del dump_handle, output_dir
        self._hop_tracker = HopTracker()
        os_build = getattr(backend, "_os_build", 19045)
        layout = select_windows_layout(os_build)

        processes: list[dict] = []
        dkom_anomalies: list[dict] = []
        list_walk_pids: set[int] = set()
        seen_pids: set[int] = set()

        # Primary path: ActiveProcessLinks iterative walk
        head_va = getattr(backend, "ps_active_process_head", 0)
        if is_valid_kernel_va(head_va):
            queue: deque[int] = deque()
            visited: set[int] = set()

            try:
                head_flink_bytes = backend.read_virtual("GLOBAL_KERNEL", head_va, 8)
                first_flink = struct.unpack_from("<Q", head_flink_bytes, 0)[0]
                if is_valid_kernel_va(first_flink) and first_flink != head_va:
                    queue.append(first_flink - layout.eprocess_links)
            except Exception:
                pass

            while queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = queue[0]
                    logger.warning(
                        "WindowsProcessExtractor: 500K hop cap reached at 0x%x. List walk truncated.",
                        self._hop_tracker.truncation_offset,
                    )
                    break

                eproc_va = queue.popleft()
                if eproc_va in visited or not is_valid_kernel_va(eproc_va):
                    continue
                visited.add(eproc_va)
                self._hop_tracker.hops_consumed += 1

                try:
                    buf = backend.read_virtual("GLOBAL_KERNEL", eproc_va, _EPROCESS_READ_SIZE)
                except Exception:
                    continue

                parsed = _parse_eprocess_buf(buf, layout, eproc_va, "list_walk")
                if parsed is not None:
                    pid = parsed["pid"]
                    if pid not in seen_pids:
                        seen_pids.add(pid)
                        list_walk_pids.add(pid)
                        processes.append(parsed)

                if len(buf) >= layout.eprocess_links + 8:
                    flink = struct.unpack_from("<Q", buf, layout.eprocess_links)[0]
                    if is_valid_kernel_va(flink) and flink != head_va:
                        next_eproc = flink - layout.eprocess_links
                        if is_valid_kernel_va(next_eproc) and next_eproc not in visited:
                            queue.append(next_eproc)

        # Secondary path: Proc pool-tag carving (shares cumulative 500K hop budget)
        if hasattr(backend, "scan_pool_tags") and self._hop_tracker.hops_consumed < _MAX_HOPS:
            remaining_budget = _MAX_HOPS - self._hop_tracker.hops_consumed
            pool_hits = backend.scan_pool_tags({b"Proc"}, max_hops=remaining_budget)
            self._hop_tracker.hops_consumed = min(
                _MAX_HOPS, self._hop_tracker.hops_consumed + max(1, len(pool_hits))
            )

            for payload_gpa, _tag, body_size in pool_hits:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = payload_gpa
                    logger.warning(
                        "WindowsProcessExtractor: 500K hop cap reached at GPA 0x%x. Carve truncated.",
                        payload_gpa,
                    )
                    break

                for obj_off in (0x00, 0x30):
                    if body_size - obj_off < layout.eprocess_name + 15:
                        continue
                    eproc_gpa = payload_gpa + obj_off
                    buf = backend.read_phys(eproc_gpa, _EPROCESS_READ_SIZE)
                    if buf is None:
                        buf = backend.read_phys(eproc_gpa, body_size - obj_off)
                    if buf is None:
                        continue

                    parsed = _parse_eprocess_buf(buf, layout, eproc_gpa, "pool_carve")
                    if parsed is None:
                        continue

                    pid = parsed["pid"]
                    if pid not in seen_pids:
                        seen_pids.add(pid)
                        processes.append(parsed)

                    if pid not in list_walk_pids:
                        if parsed["exit_time"] != 0:
                            parsed["status"] = "exited_handle_retained"
                        else:
                            parsed["status"] = "dkom_unlinked"
                            dkom_anomalies.append(
                                {
                                    "pid": pid,
                                    "name": parsed["name"],
                                    "dtb": parsed["dtb"],
                                    "phys_offset": eproc_gpa,
                                    "technique": "eprocess_unlinking",
                                    "severity": "HIGH",
                                }
                            )
                    break

        if hasattr(backend, "cache_processes"):
            backend.cache_processes(processes)

        return {"windows_processes": processes, "dkom_anomalies": dkom_anomalies}
