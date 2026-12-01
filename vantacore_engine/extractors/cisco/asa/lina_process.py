"""Lina process and thread table extractor for Cisco ASA appliances.

Validated against Cisco ASA 9.14.1.6 ``lina`` ELF64 coredump layouts (9.12-9.16),
with version-tagged layouts for 8.x and 9.17+ derived from Volatility ASA research.
"""

from collections import deque
import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from elftools.elf.elffile import ELFFile

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import (
    _LINA_MAGIC,
    ASAStructLayout,
    ELFVAMapper,
    decode_cstr,
    detect_asa_firmware_version,
    iter_sentinel_structs,
    read_memory,
    select_layout,
)
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_STATE_MAP = {0: "RUNNING", 1: "SLEEPING", 2: "BLOCKED", 3: "STOPPED"}
_MAX_NOTES = 256
_CHUNK_SIZE = 65536
_MAX_HOPS = 500_000


def _extract_printable(b: bytes) -> str:
    """Extract clean printable ASCII string from byte buffer up to first null.

    Args:
        b: Byte sequence.

    Returns:
        Clean ASCII string or empty string.

    """
    raw = b.split(b"\x00")[0]
    try:
        decoded = raw.decode("ascii", errors="ignore")
        return "".join(c for c in decoded if 32 <= ord(c) <= 126).strip()
    except Exception:
        return ""


def _parse_prpsinfo_note(desc: object) -> Optional[dict]:
    """Parse an ELF NT_PRPSINFO note payload for process and thread metadata.

    Args:
        desc: Note description byte buffer or pyelftools Container.

    Returns:
        Dictionary with pid, ppid, fname, and args if valid, else None.

    """
    if isinstance(desc, (bytes, bytearray)):
        if len(desc) < 136:
            return None
        try:
            pr_pid = struct.unpack_from("<i", desc, 24)[0]
            pr_ppid = struct.unpack_from("<i", desc, 28)[0]
            pr_fname = _extract_printable(bytes(desc[40:56]))
            pr_psargs = _extract_printable(bytes(desc[56:136]))
            name = pr_fname if pr_fname else "lina"
            return {
                "pid": pr_pid,
                "ppid": pr_ppid,
                "name": name,
                "args": pr_psargs,
            }
        except Exception:
            return None

    if hasattr(desc, "__getitem__"):
        try:
            pr_pid = int(desc["pr_pid"])  # type: ignore[index]
            pr_ppid = int(desc["pr_ppid"])  # type: ignore[index]
            raw_fname = desc["pr_fname"]  # type: ignore[index]
            raw_psargs = desc["pr_psargs"]  # type: ignore[index]
            pr_fname = _extract_printable(bytes(raw_fname)) if isinstance(raw_fname, (bytes, bytearray)) else str(raw_fname).strip()
            pr_psargs = _extract_printable(bytes(raw_psargs)) if isinstance(raw_psargs, (bytes, bytearray)) else str(raw_psargs).strip()
            name = pr_fname if pr_fname else "lina"
            return {
                "pid": pr_pid,
                "ppid": pr_ppid,
                "name": name,
                "args": pr_psargs,
            }
        except Exception:
            return None

    return None


def _parse_thread_struct(
    buf: bytes,
    va: int,
    layout: ASAStructLayout,
    fw_version: str,
) -> Optional[tuple[dict, int]]:
    """Parse a single ``lina_thread_t`` struct buffer into a thread record and ``next_va``."""
    name = decode_cstr(
        buf[layout.thread_name_off : layout.thread_name_off + layout.thread_name_len]
    )
    if not name:
        return None

    tid = struct.unpack_from("<I", buf, layout.thread_tid_off)[0]
    pid = struct.unpack_from("<I", buf, layout.thread_pid_off)[0]
    ppid = struct.unpack_from("<I", buf, layout.thread_ppid_off)[0]
    state_id = struct.unpack_from("<B", buf, layout.thread_state_off)[0]
    stack_base = struct.unpack_from("<Q", buf, layout.thread_stack_base_off)[0]
    stack_size = struct.unpack_from("<Q", buf, layout.thread_stack_size_off)[0]
    next_va = struct.unpack_from("<Q", buf, layout.thread_next_va_off)[0]

    rec = filter_record(
        {
            "tid": tid,
            "pid": pid,
            "ppid": ppid,
            "state": _STATE_MAP.get(state_id, "UNKNOWN"),
            "name": name,
            "stack_base": hex(stack_base),
            "stack_size": stack_size,
            "source": "struct_walk",
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": layout.version,
        }
    )
    return rec, next_va


class LinaProcessExtractor(BaseExtractor):
    """Extractor recovering Cisco ASA lina process and thread tables."""

    name = "cisco/asa/lina_process"
    compatible_platforms = ["cisco_asa"]
    dependencies: list[str] = []

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract lina threads from ``lina_thread_t`` structs, ELF notes, or text fallback.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``lina_threads`` list.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_asa_firmware_version(dump_handle)
        layout = select_layout(fw_version)
        mapper = ELFVAMapper(dump_handle, total_size)

        threads: list[dict] = []
        seen_keys: set[tuple[int, str]] = set()
        visited: set[int] = set()
        chain_queue: deque[int] = deque()
        sentinel_bytes = struct.pack("<I", _LINA_MAGIC)

        # 1. lina_thread_t struct walk
        for phys_off, struct_bytes in iter_sentinel_structs(
            dump_handle,
            total_size,
            _LINA_MAGIC,
            layout.thread_size,
            self._hop_tracker,
            self.__class__.__name__,
        ):
            mapped_va = mapper.phys_to_va(phys_off)
            node_va = mapped_va if mapped_va is not None else phys_off
            if node_va in visited:
                continue
            parsed = _parse_thread_struct(struct_bytes, node_va, layout, fw_version)
            if parsed is None:
                continue
            visited.add(node_va)
            rec, next_va = parsed
            dedup_key = (int(rec.get("tid") or rec.get("pid") or 0), str(rec["name"]))
            if dedup_key not in seen_keys:
                seen_keys.add(dedup_key)
                threads.append(rec)
            if next_va != 0 and next_va not in visited:
                chain_queue.append(next_va)

            while chain_queue:
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = chain_queue[0]
                    logger.warning(
                        "%s: 500K hop cap reached at 0x%x. Consumed %d hops. Results are truncated.",
                        self.__class__.__name__,
                        self._hop_tracker.truncation_offset,
                        self._hop_tracker.hops_consumed,
                    )
                    chain_queue.clear()
                    break

                va = chain_queue.popleft()
                if va == 0 or va in visited:
                    continue
                visited.add(va)
                self._hop_tracker.hops_consumed += 1

                buf = read_memory(mapper, backend, va, layout.thread_size)
                if buf is None or buf[:4] != sentinel_bytes:
                    continue
                chained = _parse_thread_struct(buf, va, layout, fw_version)
                if chained is None:
                    continue
                c_rec, c_next = chained
                c_key = (int(c_rec.get("tid") or c_rec.get("pid") or 0), str(c_rec["name"]))
                if c_key not in seen_keys:
                    seen_keys.add(c_key)
                    threads.append(c_rec)
                if c_next != 0 and c_next not in visited:
                    chain_queue.append(c_next)

            if self._hop_tracker.truncated:
                break

        # 2. ELF PT_NOTE extraction (deduplicated against struct walk)
        dump_handle.seek(0)
        try:
            elf = ELFFile(dump_handle)
            note_queue: deque[dict] = deque(maxlen=_MAX_NOTES)

            for segment in elf.iter_segments():
                if segment["p_type"] == "PT_NOTE" or segment.header.get("p_type") == 4:
                    for note in segment.iter_notes():
                        if note.n_type in (1, 3, "NT_PRSTATUS", "NT_PRPSINFO"):
                            parsed_note = _parse_prpsinfo_note(note.n_desc)
                            if parsed_note:
                                note_queue.append(parsed_note)

            if not note_queue:
                for section in elf.iter_sections():
                    if hasattr(section, "iter_notes"):
                        for note in section.iter_notes():
                            if note.n_type in (1, 3, "NT_PRSTATUS", "NT_PRPSINFO"):
                                parsed_note = _parse_prpsinfo_note(note.n_desc)
                                if parsed_note:
                                    note_queue.append(parsed_note)

            for item in note_queue:
                note_key = (int(item["pid"]), str(item["name"]))
                if note_key in seen_keys:
                    continue
                seen_keys.add(note_key)
                threads.append(
                    filter_record(
                        {
                            "pid": item["pid"],
                            "ppid": item["ppid"],
                            "name": item["name"],
                            "args": item["args"],
                            "source": "elf_note",
                            "extraction_method": "elf_note",
                            "firmware_version": fw_version,
                            "struct_layout_version": "N/A",
                        }
                    )
                )
        except Exception as exc:
            logger.warning(
                "LinaProcessExtractor: ELF note parse failed (%s). Using text-pattern fallback.",
                exc,
            )

        # 3. Level 3 text-pattern fallback only if neither struct_walk nor elf_note produced records
        if not threads:
            logger.warning(
                "LinaProcessExtractor: 0 lina_thread_t/ELF note entries; executing text_pattern fallback."
            )
            dump_handle.seek(0)
            seen_offsets: set[int] = set()

            while True:
                offset = dump_handle.tell()
                if offset >= total_size:
                    break
                if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                    self._hop_tracker.truncated = True
                    self._hop_tracker.truncation_offset = offset
                    logger.warning(
                        "%s: 500K hop cap reached at 0x%x. Consumed %d hops. Results are truncated.",
                        self.__class__.__name__,
                        self._hop_tracker.truncation_offset,
                        self._hop_tracker.hops_consumed,
                    )
                    break

                chunk = dump_handle.read(_CHUNK_SIZE)
                if not chunk:
                    break
                self._hop_tracker.hops_consumed += 1

                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(b"lina\x00", pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    if phys_off not in seen_offsets:
                        seen_offsets.add(phys_off)
                        threads.append(
                            filter_record(
                                {
                                    "pid": 0,
                                    "ppid": 0,
                                    "name": "lina",
                                    "args": "",
                                    "source": "pattern_scan",
                                    "extraction_method": "text_pattern",
                                    "firmware_version": fw_version,
                                    "struct_layout_version": "N/A",
                                }
                            )
                        )
                        if len(threads) >= _MAX_NOTES:
                            break
                    pos = idx + 5
                if len(threads) >= _MAX_NOTES:
                    break

        return {"lina_threads": threads}
