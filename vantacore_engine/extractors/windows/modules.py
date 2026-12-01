"""Windows x64 PEB_LDR_DATA DLL module extractor with PEB-unlinking cross-reference."""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.windows.layouts import (
    is_valid_user_va,
    read_unicode_string,
)

logger = logging.getLogger(__name__)

_MAX_HOPS = 500_000
_PEB_READ_SIZE = 0x30
_LDR_READ_SIZE = 0x30
_LDR_ENTRY_READ_SIZE = 0x68


class WindowsModulesExtractor(BaseExtractor):
    """Extractor walking user-mode ``PEB_LDR_DATA`` lists and detecting PEB-unlinked DLLs."""

    name = "windows/modules"
    compatible_platforms = ["windows"]
    dependencies = ["windows/process", "windows/vad"]

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract loaded DLL modules per process and cross-reference against VAD image maps.

        Args:
            backend: Active ``WindowsTranslationBackend`` instance.
            dump_handle: Open binary dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``windows_modules`` and ``module_anomalies`` lists.

        """
        del dump_handle, output_dir
        self._hop_tracker = HopTracker()
        processes = (
            backend.get_cached_processes() if hasattr(backend, "get_cached_processes") else []
        )
        cached_vads = (
            backend.get_cached_vads() if hasattr(backend, "get_cached_vads") else []
        )

        modules: list[dict] = []
        module_anomalies: list[dict] = []

        for proc in processes:
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                break

            pid = int(proc.get("pid", 0))
            proc_name = str(proc.get("name", "unknown"))
            dtb_raw = proc.get("dtb", "0x0")
            dtb_str = dtb_raw if isinstance(dtb_raw, str) else hex(int(dtb_raw))
            peb_va = int(proc.get("peb_va", 0))

            if dtb_str in ("0x0", "0") or not is_valid_user_va(peb_va):
                continue

            try:
                peb_buf = backend.read_virtual(dtb_str, peb_va, _PEB_READ_SIZE)
                ldr_va = struct.unpack_from("<Q", peb_buf, 0x18)[0]
                if not is_valid_user_va(ldr_va):
                    continue
                ldr_buf = backend.read_virtual(dtb_str, ldr_va, _LDR_READ_SIZE)
            except Exception:
                continue

            in_load_head = ldr_va + 0x10
            in_mem_head = ldr_va + 0x20
            in_load_first = struct.unpack_from("<Q", ldr_buf, 0x10)[0]
            in_mem_first = struct.unpack_from("<Q", ldr_buf, 0x20)[0]

            in_load_bases: set[int] = set()
            flagged_bases: set[int] = set()

            # 1. Walk InLoadOrderModuleList (link offset +0x00)
            load_queue: deque[int] = deque()
            if is_valid_user_va(in_load_first) and in_load_first != in_load_head:
                load_queue.append(in_load_first)
            visited_load: set[int] = set()

            while load_queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = load_queue[0]
                    logger.warning(
                        "WindowsModulesExtractor: 500K hop cap reached at 0x%x.",
                        self._hop_tracker.truncation_offset,
                    )
                    break

                entry_va = load_queue.popleft()
                if (
                    entry_va in visited_load
                    or entry_va == in_load_head
                    or not is_valid_user_va(entry_va)
                ):
                    continue
                visited_load.add(entry_va)
                self._hop_tracker.hops_consumed += 1

                try:
                    ebuf = backend.read_virtual(dtb_str, entry_va, _LDR_ENTRY_READ_SIZE)
                except Exception:
                    continue

                next_flink = struct.unpack_from("<Q", ebuf, 0x00)[0]
                dll_base = struct.unpack_from("<Q", ebuf, 0x30)[0]
                size_of_image = struct.unpack_from("<I", ebuf, 0x40)[0]
                full_name = read_unicode_string(backend, dtb_str, entry_va + 0x48) or ""
                base_name = read_unicode_string(backend, dtb_str, entry_va + 0x58) or ""

                if dll_base != 0:
                    in_load_bases.add(dll_base)
                    modules.append(
                        {
                            "pid": pid,
                            "process_name": proc_name,
                            "dll_base": hex(dll_base),
                            "size_of_image": size_of_image,
                            "base_dll_name": base_name,
                            "full_dll_name": full_name,
                            "source": "in_load_order",
                        }
                    )

                if (
                    is_valid_user_va(next_flink)
                    and next_flink != in_load_head
                    and next_flink not in visited_load
                ):
                    load_queue.append(next_flink)

            # 2. Walk InMemoryOrderModuleList (link offset +0x10 inside _LDR_DATA_TABLE_ENTRY)
            mem_queue: deque[int] = deque()
            if is_valid_user_va(in_mem_first) and in_mem_first != in_mem_head:
                mem_queue.append(in_mem_first)
            visited_mem: set[int] = set()

            while mem_queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = mem_queue[0]
                    logger.warning(
                        "WindowsModulesExtractor: 500K hop cap reached at 0x%x.",
                        self._hop_tracker.truncation_offset,
                    )
                    break

                link_va = mem_queue.popleft()
                if (
                    link_va in visited_mem
                    or link_va == in_mem_head
                    or not is_valid_user_va(link_va)
                ):
                    continue
                visited_mem.add(link_va)
                self._hop_tracker.hops_consumed += 1

                entry_va = link_va - 0x10
                if not is_valid_user_va(entry_va):
                    continue
                try:
                    ebuf = backend.read_virtual(dtb_str, entry_va, _LDR_ENTRY_READ_SIZE)
                except Exception:
                    continue

                next_link = struct.unpack_from("<Q", ebuf, 0x10)[0]
                dll_base = struct.unpack_from("<Q", ebuf, 0x30)[0]
                full_name = read_unicode_string(backend, dtb_str, entry_va + 0x48) or ""
                base_name = read_unicode_string(backend, dtb_str, entry_va + 0x58) or ""

                if dll_base != 0 and dll_base not in in_load_bases and dll_base not in flagged_bases:
                    flagged_bases.add(dll_base)
                    module_anomalies.append(
                        {
                            "pid": pid,
                            "dll_base": hex(dll_base),
                            "dll_name": base_name or full_name or "unknown",
                            "technique": "peb_unlinking",
                            "severity": "HIGH",
                        }
                    )

                if (
                    is_valid_user_va(next_link)
                    and next_link != in_mem_head
                    and next_link not in visited_mem
                ):
                    mem_queue.append(next_link)

            # 3. Cross-reference cached VadImageMap (vad_type == 2) entries for this PID
            for vad in cached_vads:
                if int(vad.get("pid", -1)) != pid or int(vad.get("vad_type", 0)) != 2:
                    continue
                raw_base = vad.get("start_va", 0)
                try:
                    vad_base = (
                        int(raw_base, 16) if isinstance(raw_base, str) else int(raw_base)
                    )
                except ValueError:
                    continue
                if vad_base != 0 and vad_base not in in_load_bases and vad_base not in flagged_bases:
                    flagged_bases.add(vad_base)
                    module_anomalies.append(
                        {
                            "pid": pid,
                            "dll_base": hex(vad_base),
                            "dll_name": vad.get("backing_file") or "unknown",
                            "technique": "peb_unlinking",
                            "severity": "HIGH",
                        }
                    )

        return {"windows_modules": modules, "module_anomalies": module_anomalies}
