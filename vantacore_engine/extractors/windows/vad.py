"""Windows x64 Virtual Address Descriptor (VAD) tree extractor and injection detector."""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.windows.layouts import (
    is_valid_kernel_va,
    read_unicode_string,
)
from vantacore_engine.extractors.windows.process import WindowsProcessExtractor

logger = logging.getLogger(__name__)

_MAX_HOPS = 500_000
_MAX_VADS_PER_PROCESS = 65536
_MMVAD_READ_SIZE = 0x58
_MMVAD_SHORT_SIZE = 0x40

_PROT_MAP: dict[int, str] = {
    1: "PAGE_READONLY",
    2: "PAGE_EXECUTE",
    3: "PAGE_EXECUTE_READ",
    4: "PAGE_READWRITE",
    6: "PAGE_EXECUTE_READWRITE",
    7: "PAGE_EXECUTE_WRITECOPY",
}


def _decode_vad_entry(
    buf: bytes,
    pid: int,
    proc_name: str,
    backing_file: Optional[str],
    source: str,
) -> Optional[tuple[dict, int, int]]:
    """Decode an ``_MMVAD_SHORT`` buffer into ``(vad_record, left_va, right_va)``."""
    if len(buf) < _MMVAD_SHORT_SIZE:
        return None

    left_va, right_va = struct.unpack_from("<QQ", buf, 0x00)
    starting_vpn, ending_vpn = struct.unpack_from("<II", buf, 0x18)
    starting_vpn_high, ending_vpn_high = struct.unpack_from("<BB", buf, 0x20)
    u_flags = struct.unpack_from("<I", buf, 0x30)[0]

    start_vpn = (starting_vpn_high << 32) | starting_vpn
    end_vpn = (ending_vpn_high << 32) | ending_vpn
    if end_vpn < start_vpn:
        return None

    start_va = start_vpn << 12
    end_va = (end_vpn << 12) + 0xFFF

    prot_code = (u_flags >> 3) & 0x1F
    protection = _PROT_MAP.get(prot_code, "PAGE_NOACCESS")
    private_mem = bool((u_flags >> 15) & 1)
    vad_type = u_flags & 0x7

    suspicious = (protection == "PAGE_EXECUTE_READWRITE") or (
        "EXECUTE" in protection and private_mem and not backing_file
    )

    rec = {
        "pid": pid,
        "process_name": proc_name,
        "start_va": hex(start_va),
        "end_va": hex(end_va),
        "protection": protection,
        "private_mem": private_mem,
        "vad_type": vad_type,
        "backing_file": backing_file,
        "suspicious_injection": suspicious,
        "source": source,
    }
    return rec, left_va, right_va


class WindowsVADExtractor(BaseExtractor):
    """Extractor for Windows ``_MMVAD`` trees and RWX / unbacked executable anomalies."""

    name = "windows/vad"
    compatible_platforms = ["windows"]
    dependencies = ["windows/process"]

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Walk each process's ``_MMVAD`` tree iteratively and flag injection anomalies.

        Args:
            backend: Active ``WindowsTranslationBackend`` instance.
            dump_handle: Open binary dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``windows_vads`` and ``vad_anomalies`` lists.

        """
        self._hop_tracker = HopTracker()
        processes: list[dict] = []
        if hasattr(backend, "get_cached_processes"):
            processes = backend.get_cached_processes()

        if not processes:
            proc_res = WindowsProcessExtractor().run(backend, dump_handle, output_dir)
            processes = proc_res.get("windows_processes", [])

        vads: list[dict] = []
        vad_anomalies: list[dict] = []
        tree_nodes_resolved = 0

        for proc in processes:
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                break

            pid = int(proc.get("pid", 0))
            proc_name = str(proc.get("name", "unknown"))
            vad_root_va = int(proc.get("vad_root_va", 0))
            if not is_valid_kernel_va(vad_root_va):
                continue

            stack: deque[int] = deque([vad_root_va])
            visited_vads: set[int] = set()
            proc_nodes = 0

            while stack:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = stack[-1]
                    logger.warning(
                        "WindowsVADExtractor: 500K hop cap reached at 0x%x.",
                        self._hop_tracker.truncation_offset,
                    )
                    break
                if proc_nodes >= _MAX_VADS_PER_PROCESS:
                    logger.warning(
                        "WindowsVADExtractor: per-process 65,536 VAD cap reached for PID %d.",
                        pid,
                    )
                    break

                vad_va = stack.pop()
                if vad_va in visited_vads or not is_valid_kernel_va(vad_va):
                    continue
                visited_vads.add(vad_va)
                self._hop_tracker.hops_consumed += 1
                proc_nodes += 1

                try:
                    buf = backend.read_virtual("GLOBAL_KERNEL", vad_va, _MMVAD_READ_SIZE)
                except Exception:
                    continue

                backing_file: Optional[str] = None
                if len(buf) >= _MMVAD_READ_SIZE:
                    backing_file = read_unicode_string(backend, "GLOBAL_KERNEL", vad_va + 0x48)
                    if backing_file is None:
                        file_ustr_ptr = struct.unpack_from("<Q", buf, 0x48)[0]
                        if is_valid_kernel_va(file_ustr_ptr):
                            backing_file = read_unicode_string(
                                backend, "GLOBAL_KERNEL", file_ustr_ptr
                            )

                decoded = _decode_vad_entry(buf, pid, proc_name, backing_file, "vad_tree")
                if decoded is None:
                    continue

                rec, left_va, right_va = decoded
                tree_nodes_resolved += 1
                vads.append(rec)
                if rec["suspicious_injection"]:
                    vad_anomalies.append(
                        {
                            "pid": pid,
                            "process_name": proc_name,
                            "start_va": rec["start_va"],
                            "end_va": rec["end_va"],
                            "protection": rec["protection"],
                            "private_mem": rec["private_mem"],
                            "backing_file": rec["backing_file"],
                            "severity": "HIGH",
                            "reason": "rwx_or_unbacked_executable_vad",
                        }
                    )

                for child_va in (right_va, left_va):
                    if is_valid_kernel_va(child_va) and child_va not in visited_vads:
                        stack.append(child_va)

        # Pool-tag fallback when 0 VAD tree nodes resolved
        if tree_nodes_resolved == 0 and not self._hop_tracker.truncated and hasattr(backend, "scan_pool_tags"):
            hits = backend.scan_pool_tags(
                {b"VadS", b"Vad ", b"Vadl"},
                max_hops=max(1, _MAX_HOPS - self._hop_tracker.hops_consumed),
            )
            self._hop_tracker.hops_consumed = min(
                _MAX_HOPS, self._hop_tracker.hops_consumed + max(1, len(hits))
            )
            for payload_gpa, _tag, body_size in hits:
                if body_size < _MMVAD_SHORT_SIZE:
                    continue
                buf = backend.read_phys(payload_gpa, min(body_size, _MMVAD_READ_SIZE))
                if buf is None:
                    continue
                decoded = _decode_vad_entry(buf, 0, "unknown", None, "pool_carve")
                if decoded is None:
                    continue
                rec, _left, _right = decoded
                vads.append(rec)
                if rec["suspicious_injection"]:
                    vad_anomalies.append(
                        {
                            "pid": 0,
                            "process_name": "unknown",
                            "start_va": rec["start_va"],
                            "end_va": rec["end_va"],
                            "protection": rec["protection"],
                            "private_mem": rec["private_mem"],
                            "backing_file": None,
                            "severity": "HIGH",
                            "reason": "rwx_or_unbacked_executable_vad",
                        }
                    )

        if hasattr(backend, "cache_vads"):
            backend.cache_vads(vads)

        return {"windows_vads": vads, "vad_anomalies": vad_anomalies}
