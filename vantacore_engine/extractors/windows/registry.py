"""Windows Registry hive (regf/hbin) and key/value (nk/vk) extractor."""

import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.utils.format_filter import _is_contaminated, filter_record

logger = logging.getLogger(__name__)

_CHUNK_SIZE = 65536
_OVERLAP = 64
_MAX_HOPS = 500_000
_MIN_HBIN_SIZE = 0x1000
_MAX_HBIN_SIZE = 0x100000
_INT32_MIN = -0x80000000
_SENSITIVE_NAMES = ("defaultpassword", "nl$km", "lsa_secret", "sam_hash")


def _is_sensitive_value_name(name: str) -> bool:
    """Return True if a registry value name holds sensitive credentials."""
    lowered = name.lower()
    return any(tok in lowered for tok in _SENSITIVE_NAMES)


def _decode_vk_data(raw: bytes, val_type: int) -> str:
    """Decode registry value payload into a clean string without control characters."""
    if not raw:
        return ""
    if val_type in (1, 2) and len(raw) >= 2 and (len(raw) % 2) == 0 and b"\x00" in raw:
        text = raw.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
    else:
        text = raw.decode("utf-8", errors="ignore").split("\x00", 1)[0]
    return "".join(ch for ch in text if ord(ch) >= 32).strip()


class WindowsRegistryExtractor(BaseExtractor):
    """Extractor recovering Windows Registry hives (``regf``) and ``nk``/``vk`` cells."""

    name = "windows/registry"
    compatible_platforms = ["windows"]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize WindowsRegistryExtractor with secret redaction control.

        Args:
            include_secrets: If True, output plaintext sensitive registry values.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Scan dump for ``regf`` hives and ``hbin`` bins, parsing ``nk``/``vk`` cells safely.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``windows_registry_hives`` and ``windows_registry_keys``.

        """
        del backend, output_dir
        self._hop_tracker = HopTracker()

        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        hives: list[dict] = []
        keys: list[dict] = []
        seen_hives: set[int] = set()
        seen_hbins: set[int] = set()
        visited_cells: set[int] = set()
        last_hive_base: Optional[int] = None

        offset = 0
        while offset < total_size:
            if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                self._hop_tracker.truncated = True
                self._hop_tracker.truncation_offset = offset
                logger.warning(
                    "WindowsRegistryExtractor: 500K hop cap reached at 0x%x.",
                    self._hop_tracker.truncation_offset,
                )
                break

            dump_handle.seek(offset)
            chunk = dump_handle.read(_CHUNK_SIZE)
            if not chunk:
                break
            self._hop_tracker.hops_consumed += 1

            next_offset = (
                offset + len(chunk) - _OVERLAP
                if len(chunk) == _CHUNK_SIZE and offset + len(chunk) < total_size
                else offset + len(chunk)
            )

            # 1. Discover regf hive headers (4KB-aligned)
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"regf", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                pos = idx + 4
                if (phys_off & 0xFFF) != 0 or phys_off in seen_hives:
                    continue
                if phys_off + 0x100 > total_size:
                    continue

                dump_handle.seek(phys_off)
                hdr = dump_handle.read(0x100)
                if len(hdr) < 0x100:
                    continue

                root_cell_off = struct.unpack_from("<I", hdr, 0x24)[0]
                hive_name = (
                    hdr[0x30:0x70]
                    .decode("utf-16-le", errors="ignore")
                    .split("\x00", 1)[0]
                    .strip()
                )
                seen_hives.add(phys_off)
                last_hive_base = phys_off
                hives.append(
                    {
                        "hive_name": hive_name or "unknown",
                        "root_cell_offset": root_cell_off,
                        "physical_offset": phys_off,
                    }
                )

            # 2. Discover hbin hive bins (4KB-aligned) and walk cells iteratively
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(b"hbin", pos)
                if idx == -1:
                    break
                phys_off = offset + idx
                pos = idx + 4
                if (phys_off & 0xFFF) != 0 or phys_off in seen_hbins:
                    continue
                if phys_off + 0x20 > total_size:
                    continue

                dump_handle.seek(phys_off)
                hbin_hdr = dump_handle.read(0x20)
                if len(hbin_hdr) < 0x20:
                    continue

                hbin_offset = struct.unpack_from("<I", hbin_hdr, 0x04)[0]
                hbin_size = struct.unpack_from("<I", hbin_hdr, 0x08)[0]
                if (
                    hbin_size < _MIN_HBIN_SIZE
                    or hbin_size > _MAX_HBIN_SIZE
                    or (hbin_size & 0xFFF) != 0
                    or phys_off + hbin_size > total_size
                ):
                    continue

                seen_hbins.add(phys_off)
                dump_handle.seek(phys_off)
                hbin_buf = dump_handle.read(hbin_size)
                if len(hbin_buf) < hbin_size:
                    continue

                cell_pos = 0x20
                while cell_pos + 4 <= len(hbin_buf):
                    if self._hop_tracker.hops_consumed >= _MAX_HOPS:
                        self._hop_tracker.truncated = True
                        self._hop_tracker.truncation_offset = phys_off + cell_pos
                        logger.warning(
                            "WindowsRegistryExtractor: 500K hop cap reached at 0x%x.",
                            self._hop_tracker.truncation_offset,
                        )
                        break

                    cell_size = struct.unpack_from("<i", hbin_buf, cell_pos)[0]
                    if cell_size == 0 or cell_size == _INT32_MIN or abs(cell_size) < 8:
                        break
                    actual = -cell_size if cell_size < 0 else cell_size
                    if cell_pos + actual > len(hbin_buf):
                        break

                    cell_phys = phys_off + cell_pos
                    cell_pos += actual
                    if cell_phys in visited_cells:
                        continue
                    visited_cells.add(cell_phys)
                    self._hop_tracker.hops_consumed += 1

                    if cell_size > 0:
                        continue

                    payload = hbin_buf[cell_pos - actual + 4 : cell_pos]
                    if len(payload) < 2:
                        continue
                    sig = payload[:2]

                    if sig == b"nk" and len(payload) >= 0x50:
                        num_values = struct.unpack_from("<I", payload, 0x24)[0]
                        val_list_off = struct.unpack_from("<I", payload, 0x28)[0]
                        name_len = struct.unpack_from("<H", payload, 0x4C)[0]
                        raw_name = payload[0x50 : 0x50 + min(name_len, len(payload) - 0x50)]
                        key_name = raw_name.decode("latin-1", errors="ignore").strip("\x00")
                        if key_name:
                            keys.append(
                                filter_record(
                                    {
                                        "record_type": "nk",
                                        "key_name": key_name,
                                        "num_values": num_values,
                                        "val_list_off": val_list_off,
                                        "physical_offset": cell_phys,
                                    }
                                )
                            )
                    elif sig == b"vk" and len(payload) >= 0x14:
                        name_len = struct.unpack_from("<H", payload, 0x02)[0]
                        data_len = struct.unpack_from("<I", payload, 0x04)[0]
                        data_off = struct.unpack_from("<I", payload, 0x08)[0]
                        val_type = struct.unpack_from("<I", payload, 0x0C)[0]
                        raw_vname = payload[0x14 : 0x14 + min(name_len, len(payload) - 0x14)]
                        val_name = raw_vname.decode("latin-1", errors="ignore").strip("\x00")

                        raw_data = b""
                        if data_len & 0x80000000:
                            inline_len = min(data_len & 0x7FFFFFFF, 4)
                            raw_data = struct.pack("<I", data_off)[:inline_len]
                        elif 0 < data_len <= 4096:
                            rel_in_hbin = data_off - hbin_offset
                            if 0 <= rel_in_hbin and rel_in_hbin + 4 + data_len <= len(hbin_buf):
                                raw_data = hbin_buf[rel_in_hbin + 4 : rel_in_hbin + 4 + data_len]
                            elif 0 <= data_off and data_off + 4 + data_len <= len(hbin_buf):
                                raw_data = hbin_buf[data_off + 4 : data_off + 4 + data_len]
                            elif last_hive_base is not None:
                                abs_off = last_hive_base + 0x1000 + data_off + 4
                                if 0 <= abs_off and abs_off + data_len <= total_size:
                                    dump_handle.seek(abs_off)
                                    raw_data = dump_handle.read(data_len)

                        val_str = _decode_vk_data(raw_data, val_type)
                        if _is_sensitive_value_name(val_name) and val_str and not _is_contaminated(val_str):
                            logger.warning(
                                "Windows sensitive registry value '%s' at physical offset 0x%x. Handle with care.",
                                val_name,
                                cell_phys,
                            )
                            rec_val = val_str if self._include_secrets else None
                            redacted = not self._include_secrets
                        else:
                            rec_val = val_str
                            redacted = False

                        keys.append(
                            filter_record(
                                {
                                    "record_type": "vk",
                                    "value_name": val_name,
                                    "value_type": val_type,
                                    "value": rec_val,
                                    "redacted": redacted,
                                    "physical_offset": cell_phys,
                                }
                            )
                        )

            offset = next_offset

        return {"windows_registry_hives": hives, "windows_registry_keys": keys}
