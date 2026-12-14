"""SonicWall SMA EasyAccess configuration and persistence-tampering anomaly extractor.

Validated against SonicWall SMA 100 (10.2.1) EasyAccess configuration entries and
OVERSTEP / preload rootkit indicators.
"""

import logging
from pathlib import Path
import struct
from typing import BinaryIO, Optional

import re2

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors._appliance_utils import (
    detect_version_from_prefix,
    iter_text_chunks,
    read_text_line_at,
    walk_sentinel_chains,
)
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.extractors.cisco.asa.layouts import ELFVAMapper, decode_cstr
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_SMAC_MAGIC = 0x534D4143  # "SMAC"
_STRUCT_SIZE = 128
_STRUCT_VERSION = "10.2.1"
_VERSION_RE = re2.compile(
    rb"(?:SonicWall SMA|SonicWALL SSL-VPN|SonicWall Secure Mobile Access|Aventail WorkPlace)[^0-9\r\n]{0,16}([0-9]+(?:\.[0-9]+)*)"
)
_ENTRY_TYPE_MAP = {
    1: "auth_domain",
    2: "bookmark",
    3: "admin_user",
    4: "portal",
}
_TAMPER_INDICATORS: tuple[tuple[bytes, str], ...] = (
    (b"/etc/ld.so.preload", "preload_hijack"),
    (b"rc.local", "startup_persistence"),
    (b"/etc/EasyAccess/var/conf/persist.db.bak", "config_backup_tampering"),
    (b"authorized_keys", "ssh_backdoor"),
    (b"/cgi-bin/handleSql", "sql_injection_webshell"),
    (b"OVERSTEP", "overstep_rootkit"),
)


def _parse_sma_config_struct(
    buf: bytes, va: int, fw_version: str
) -> Optional[tuple[dict, int]]:
    """Parse a 128-byte SonicWall SMA configuration struct."""
    entry_type_id = struct.unpack_from("<B", buf, 0x04)[0]
    entry_type = _ENTRY_TYPE_MAP.get(entry_type_id)
    if entry_type is None:
        return None
    flags = struct.unpack_from("<B", buf, 0x05)[0]
    name = decode_cstr(buf[0x08:0x28])
    if not name:
        return None
    target_or_detail = decode_cstr(buf[0x28:0x58])
    domain_or_role = decode_cstr(buf[0x58:0x78])
    next_va = struct.unpack_from("<Q", buf, 0x78)[0]

    rec = filter_record(
        {
            "entry_type": entry_type,
            "flags": flags,
            "name": name,
            "target_or_detail": target_or_detail,
            "domain_or_role": domain_or_role,
            "virtual_address": hex(va),
            "extraction_method": "struct_walk",
            "firmware_version": fw_version,
            "struct_layout_version": _STRUCT_VERSION,
        }
    )
    return rec, next_va


class SonicWallSMAConfigExtractor(BaseExtractor):
    """Extractor recovering SonicWall SMA config entries and rootkit persistence anomalies."""

    name = "sonicwall/sma_config"
    compatible_platforms = ["sonicwall_sma"]
    dependencies: list[str] = []

    def _scan_text_config(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Level 3 text fallback scanning for ``sma-bookmark``, ``sma-domain``, and ``sma-admin``."""
        configs: list[dict] = []
        seen: set[tuple[str, str]] = set()
        prefixes = (
            (b"sma-bookmark ", "bookmark"),
            (b"sma-domain ", "auth_domain"),
            (b"sma-admin ", "admin_user"),
        )

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            for prefix, entry_type in prefixes:
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(prefix, pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    line = read_text_line_at(dump_handle, chunk, idx, offset, total_size)
                    pos = idx + len(prefix)
                    tokens = line.split()
                    if len(tokens) < 3:
                        continue
                    name = tokens[1]
                    key = (entry_type, name)
                    if key in seen:
                        continue
                    seen.add(key)
                    configs.append(
                        filter_record(
                            {
                                "entry_type": entry_type,
                                "flags": 0,
                                "name": name,
                                "target_or_detail": tokens[2],
                                "domain_or_role": tokens[3] if len(tokens) > 3 else "",
                                "physical_offset": phys_off,
                                "extraction_method": "text_pattern",
                                "firmware_version": fw_version,
                                "struct_layout_version": "N/A",
                            }
                        )
                    )
        return configs

    def _scan_anomalies(
        self, dump_handle: BinaryIO, total_size: int, fw_version: str
    ) -> list[dict]:
        """Scan memory dump for SMA rootkit and persistence tampering indicators."""
        anomalies: list[dict] = []
        seen: set[tuple[str, int]] = set()

        for offset, chunk, _next_offset in iter_text_chunks(
            dump_handle, total_size, self._hop_tracker, self.__class__.__name__
        ):
            for pattern, category in _TAMPER_INDICATORS:
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(pattern, pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    pos = idx + len(pattern)
                    indicator = pattern.decode("ascii", errors="ignore")
                    dedup_key = (indicator, phys_off // 64)
                    if dedup_key in seen:
                        continue
                    seen.add(dedup_key)
                    anomalies.append(
                        filter_record(
                            {
                                "indicator": indicator,
                                "category": category,
                                "severity": "HIGH",
                                "physical_offset": phys_off,
                                "extraction_method": "text_pattern",
                                "firmware_version": fw_version,
                                "struct_layout_version": _STRUCT_VERSION,
                            }
                        )
                    )
        return anomalies

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Extract SonicWall SMA config entries and tampering indicators.

        Args:
            backend: Active ``TranslationBackend`` instance.
            dump_handle: Open binary memory dump handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing ``sonicwall_sma_config`` and ``sonicwall_sma_anomalies``.

        """
        del output_dir
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        fw_version = detect_version_from_prefix(dump_handle, _VERSION_RE)
        mapper = ELFVAMapper(dump_handle, total_size)

        configs = walk_sentinel_chains(
            dump_handle,
            total_size,
            _SMAC_MAGIC,
            _STRUCT_SIZE,
            self._hop_tracker,
            self.__class__.__name__,
            mapper,
            backend,
            lambda buf, va: _parse_sma_config_struct(buf, va, fw_version),
        )

        if not configs:
            logger.warning(
                "SonicWallSMAConfigExtractor: 0 SMAC structs matched; falling back to text_pattern scan."
            )
            configs = self._scan_text_config(dump_handle, total_size, fw_version)

        anomalies = self._scan_anomalies(dump_handle, total_size, fw_version)
        return {"sonicwall_sma_config": configs, "sonicwall_sma_anomalies": anomalies}
