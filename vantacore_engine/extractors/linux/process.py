"""LinuxProcessExtractor for process listing and DKOM anomaly detection."""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker

logger = logging.getLogger(__name__)

_TASK_PID_OFFSET = 0x558
_TASK_TGID_OFFSET = 0x55C
_TASK_COMM_OFFSET = 0x678
_TASK_STATE_OFFSET = 0x000
_TASK_TASKS_NEXT = 0x4A8
_TASK_TASKS_PREV = 0x4B0
_TASK_PARENT_OFFSET = 0x4B8

_VALID_PID_MIN = 0
_VALID_PID_MAX = 4194304
_KERNEL_VA_MIN = 0xFFFF800000000000
_KERNEL_VA_MAX = 0xFFFFFFFFFFFF0000
_VALID_STATES = {0, 1, 2, 4, 8, 16, 32, 64, 128}


def _is_valid_kernel_va(va: int, min_va: int = _KERNEL_VA_MIN) -> bool:
    return min_va <= va <= _KERNEL_VA_MAX


def _resolve_kernel_va_min(backend: TranslationBackend) -> int:
    try:
        kbase = backend.get_kernel_base()
        if isinstance(kbase, int) and kbase >= 0xFF00000000000000:
            return min(_KERNEL_VA_MIN, kbase)
    except Exception:
        pass
    return _KERNEL_VA_MIN


def _default_task_offsets() -> dict[str, int]:
    """Return default Linux x86_64/ARM64 ``task_struct`` field offsets."""
    return {
        "tasks_next": _TASK_TASKS_NEXT,
        "pid": _TASK_PID_OFFSET,
        "tgid": _TASK_TGID_OFFSET,
        "comm": _TASK_COMM_OFFSET,
        "parent": _TASK_PARENT_OFFSET,
        "init_task_va": 0,
    }


def _resolve_task_offsets(backend: TranslationBackend) -> dict[str, int]:
    """Resolve dynamic ``task_struct`` offsets and ``init_task`` from backend ``VMCOREINFO``.

    Args:
        backend: Active ``TranslationBackend`` instance.

    Returns:
        Dictionary with ``tasks_next``, ``pid``, ``tgid``, ``comm``, ``parent``,
        and ``init_task_va``.

    """
    offsets = _default_task_offsets()
    getter = getattr(backend, "get_vmcoreinfo", None)
    vmcore = getter() if callable(getter) else {}
    if not isinstance(vmcore, dict):
        return offsets

    def _valid_off(val: object) -> Optional[int]:
        if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= 0x3FE0:
            return val
        return None

    if (v := _valid_off(vmcore.get("OFFSET(task_struct.tasks)"))) is not None:
        offsets["tasks_next"] = v
    pid_val = _valid_off(vmcore.get("OFFSET(task_struct.pid)"))
    if pid_val is not None:
        offsets["pid"] = pid_val
        offsets["tgid"] = pid_val + 4
    if (v := _valid_off(vmcore.get("OFFSET(task_struct.tgid)"))) is not None:
        offsets["tgid"] = v
    if (v := _valid_off(vmcore.get("OFFSET(task_struct.comm)"))) is not None:
        offsets["comm"] = v
    if (v := _valid_off(vmcore.get("OFFSET(task_struct.real_parent)"))) is not None:
        offsets["parent"] = v

    init_sym = vmcore.get("SYMBOL(init_task)")
    if isinstance(init_sym, int) and not isinstance(init_sym, bool) and init_sym > 0:
        offsets["init_task_va"] = init_sym

    return offsets


def _struct_read_size(offsets: dict[str, int]) -> int:
    """Compute bounded ``task_struct`` read window size from active field offsets."""
    return min(
        0x4020,
        max(
            0x700,
            offsets["comm"] + 16,
            offsets["pid"] + 8,
            offsets["tgid"] + 8,
            offsets["tasks_next"] + 16,
            offsets["parent"] + 8,
        ),
    )


def _clean_comm(comm_bytes: bytes) -> Optional[str]:
    raw_name = comm_bytes.split(b"\x00")[0]
    if not raw_name:
        return None
    try:
        decoded = raw_name.decode("ascii")
        if all(32 <= ord(c) <= 126 for c in decoded):
            return decoded
    except UnicodeDecodeError:
        return None
    return None


class LinuxProcessExtractor(BaseExtractor):
    """Extractor for Linux processes via list walking and slab carving."""

    name = "linux/process"
    compatible_platforms = [
        "linux",
        "arm64_linux",
        "cisco_iosxe",
        "cisco_ftd",
        "cisco_nxos",
        "paloalto_panos",
        "ivanti_pulsesecure",
        "sonicwall_sma",
        "fortinet_fortios",
        "f5_bigip",
    ]
    dependencies: list[str] = []

    def _read_task_struct(
        self,
        backend: TranslationBackend,
        va: int,
        min_va: int = _KERNEL_VA_MIN,
        offsets: Optional[dict[str, int]] = None,
    ) -> Optional[dict]:
        """Read and decode task_struct fields at virtual address.

        Args:
            backend: TranslationBackend instance.
            va: Task struct virtual address.
            min_va: Minimum valid kernel virtual address.
            offsets: Optional resolved ``task_struct`` offset table.

        Returns:
            Dictionary with process details, or None if invalid.

        """
        offs = offsets if offsets is not None else _default_task_offsets()
        read_size = _struct_read_size(offs)
        pid_off = offs["pid"]
        tgid_off = offs["tgid"]
        comm_off = offs["comm"]
        parent_off = offs["parent"]

        try:
            buf = backend.read_virtual("GLOBAL_KERNEL", va, read_size)
        except Exception:
            return None

        min_req = max(pid_off + 4, tgid_off + 4, comm_off + 16, parent_off + 8)
        if len(buf) < min_req:
            return None

        pid = struct.unpack_from("<i", buf, pid_off)[0]
        if not (_VALID_PID_MIN <= pid < _VALID_PID_MAX):
            return None

        comm = _clean_comm(buf[comm_off : comm_off + 16])
        if comm is None:
            return None

        tgid = struct.unpack_from("<i", buf, tgid_off)[0]
        state = struct.unpack_from("<q", buf, _TASK_STATE_OFFSET)[0]

        ppid = 0
        parent_va = struct.unpack_from("<Q", buf, parent_off)[0]
        if _is_valid_kernel_va(parent_va, min_va) and parent_va != va:
            try:
                parent_read_sz = max(0x600, pid_off + 4)
                parent_buf = backend.read_virtual("GLOBAL_KERNEL", parent_va, parent_read_sz)
                if len(parent_buf) >= pid_off + 4:
                    parent_pid = struct.unpack_from("<i", parent_buf, pid_off)[0]
                    if _VALID_PID_MIN <= parent_pid < _VALID_PID_MAX:
                        ppid = parent_pid
            except Exception:
                pass

        return {
            "pid": pid,
            "tgid": tgid,
            "comm": comm,
            "state": state,
            "ppid": ppid,
            "va": va,
        }

    def _find_init_task_va(
        self,
        backend: TranslationBackend,
        min_va: int = _KERNEL_VA_MIN,
        offsets: Optional[dict[str, int]] = None,
    ) -> Optional[int]:
        """Find init_task virtual address using heuristic kernel scanning.

        Args:
            backend: TranslationBackend instance.
            min_va: Minimum valid kernel virtual address.
            offsets: Optional resolved ``task_struct`` offset table.

        Returns:
            Virtual address integer if found, else None.

        """
        offs = offsets if offsets is not None else _default_task_offsets()
        pid_off = offs["pid"]
        comm_off = offs["comm"]

        try:
            kernel_base = backend.get_kernel_base()
        except Exception:
            return None

        if not kernel_base or not _is_valid_kernel_va(kernel_base, min_va):
            return None

        stride = 256
        scan_range = 4 * 1024 * 1024
        for va in range(kernel_base, kernel_base + scan_range, stride):
            try:
                buf = backend.read_virtual("GLOBAL_KERNEL", va, 256)
            except Exception:
                continue

            if len(buf) < 256:
                continue

            # Check if PID == 1 at pid_off
            if comm_off + 16 <= len(buf) and pid_off + 4 <= len(buf):
                pid = struct.unpack_from("<i", buf, pid_off)[0]
                if pid == 1:
                    comm = _clean_comm(buf[comm_off : comm_off + 16])
                    if comm and (comm.startswith("systemd") or comm.startswith("init") or comm == "swapper"):
                        return va

            # Also check if init_task is around va
            task_info = self._read_task_struct(backend, va, min_va, offs)
            if task_info and task_info["pid"] == 1:
                comm = task_info["comm"]
                if comm.startswith("systemd") or comm.startswith("init") or comm == "swapper":
                    return va

        return None

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Execute dual-path Linux process extraction (list walk + slab carving).

        Args:
            backend: TranslationBackend for virtual memory access.
            dump_handle: Open binary dump file handle for physical memory scanning.
            output_dir: Output directory path.

        Returns:
            Dictionary containing processes and dkom_anomalies lists.

        """
        self._hop_tracker = HopTracker()
        processes = []
        list_walk_pids = set()
        seen_pids = set()
        max_hops = 500_000
        min_va = _resolve_kernel_va_min(backend)
        offsets = _resolve_task_offsets(backend)
        tasks_next_off = offsets["tasks_next"]
        pid_off = offsets["pid"]
        tgid_off = offsets["tgid"]
        comm_off = offsets["comm"]
        read_size = _struct_read_size(offsets)

        # Primary path: List walking
        init_task_va: Optional[int] = None
        cand_init = offsets.get("init_task_va", 0)
        if _is_valid_kernel_va(cand_init, min_va):
            if self._read_task_struct(backend, cand_init, min_va, offsets) is not None:
                init_task_va = cand_init
        if init_task_va is None:
            init_task_va = self._find_init_task_va(backend, min_va, offsets)
        if init_task_va is None:
            logger.warning(
                "LinuxProcessExtractor: init_task not found via heuristic. Primary path returning empty."
            )
        else:
            queue = deque([init_task_va])
            visited = set()

            while queue:
                if self._hop_tracker.hops_consumed >= max_hops:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = queue[0]
                    logger.warning(
                        "LinuxProcessExtractor: 500K hop cap reached at 0x%x. List walk truncated.",
                        self._hop_tracker.truncation_offset,
                    )
                    break

                va = queue.popleft()
                if va in visited or va == 0 or not _is_valid_kernel_va(va, min_va):
                    continue
                visited.add(va)
                self._hop_tracker.hops_consumed += 1

                task_info = self._read_task_struct(backend, va, min_va, offsets)
                if task_info:
                    pid = task_info["pid"]
                    if pid not in seen_pids:
                        seen_pids.add(pid)
                        list_walk_pids.add(pid)
                        processes.append(
                            {
                                "pid": pid,
                                "tgid": task_info["tgid"],
                                "comm": task_info["comm"],
                                "state": task_info["state"],
                                "ppid": task_info["ppid"],
                                "source": "list_walk",
                            }
                        )

                # Read tasks.next pointer
                try:
                    next_ptr_bytes = backend.read_virtual("GLOBAL_KERNEL", va + tasks_next_off, 8)
                    next_ptr = struct.unpack_from("<Q", next_ptr_bytes)[0]
                    if _is_valid_kernel_va(next_ptr, min_va):
                        next_task_va = next_ptr - tasks_next_off
                        if _is_valid_kernel_va(next_task_va, min_va):
                            queue.append(next_task_va)
                except Exception:
                    pass

        # Secondary path: Slab carving (shares cumulative 500K hop budget)
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        carve_results = []
        carve_pids = set()
        chunk_size = 65536

        while True:
            offset = dump_handle.tell()
            if offset >= total_size:
                break
            if self._hop_tracker.hops_consumed >= max_hops:
                self._hop_tracker.truncated = True
                self._hop_tracker.truncation_offset = offset
                logger.warning(
                    "LinuxProcessExtractor: 500K hop cap reached at 0x%x. Slab carve truncated.",
                    self._hop_tracker.truncation_offset,
                )
                break

            chunk = dump_handle.read(chunk_size)
            if not chunk:
                break
            self._hop_tracker.hops_consumed += 1

            req_slab = max(comm_off + 16, pid_off + 4, tgid_off + 4, _TASK_STATE_OFFSET + 8)
            for align_off in range(0, max(0, len(chunk) - read_size + 1), 8):
                if req_slab > len(chunk) - align_off:
                    continue

                pid = struct.unpack_from("<i", chunk, align_off + pid_off)[0]
                if not (1 <= pid < _VALID_PID_MAX):
                    continue

                state = struct.unpack_from("<q", chunk, align_off + _TASK_STATE_OFFSET)[0]
                if state not in _VALID_STATES:
                    continue

                comm = _clean_comm(chunk[align_off + comm_off : align_off + comm_off + 16])
                if not comm:
                    continue

                tgid = struct.unpack_from("<i", chunk, align_off + tgid_off)[0]
                carve_pids.add(pid)
                phys_off = offset + align_off

                if pid not in seen_pids:
                    seen_pids.add(pid)
                    processes.append(
                        {
                            "pid": pid,
                            "tgid": tgid,
                            "comm": comm,
                            "state": state,
                            "ppid": 0,
                            "source": "carve",
                        }
                    )

                carve_results.append(
                    {"pid": pid, "comm": comm, "phys_offset": phys_off}
                )

        dkom_anomalies = []
        for item in carve_results:
            if item["pid"] not in list_walk_pids:
                dkom_anomalies.append(
                    {
                        "pid": item["pid"],
                        "comm": item["comm"],
                        "phys_offset": item["phys_offset"],
                        "severity": "HIGH",
                    }
                )

        return {"processes": processes, "dkom_anomalies": dkom_anomalies}
