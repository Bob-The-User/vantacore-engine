"""SNMP configuration extractor for Cisco appliances."""

import logging
from pathlib import Path
from typing import BinaryIO, Optional

from vantacore_engine.core.translation_base import TranslationBackend
from vantacore_engine.extractors.base import BaseExtractor, HopTracker
from vantacore_engine.utils.format_filter import filter_record

logger = logging.getLogger(__name__)

_SNMP_PREFIX = b"snmp-server community "
_CHUNK_SIZE = 65536
_MAX_HOPS = 500_000


def _extract_token(chunk: bytes, offset: int, max_len: int = 64) -> Optional[str]:
    """Extract a printable ASCII token up to first whitespace, null, or non-printable character.

    Args:
        chunk: Byte buffer.
        offset: Starting offset in buffer.
        max_len: Maximum length to scan.

    Returns:
        String token if valid printable ASCII, else None.

    """
    end = offset
    limit = min(len(chunk), offset + max_len)
    while end < limit:
        b = chunk[end]
        if b in (0, 9, 10, 13, 32):  # null, \t, \n, \r, space
            break
        if b < 32 or b > 126:  # non-printable ASCII
            break
        end += 1

    if end == offset:
        return None

    try:
        token = chunk[offset:end].decode("ascii").strip()
        return token if token else None
    except UnicodeDecodeError:
        return None


class SNMPConfigExtractor(BaseExtractor):
    """Extractor recovering SNMP community strings from memory."""

    name = "cisco/common/snmp_config"
    compatible_platforms = [
        "cisco_asa",
        "cisco_ios",
        "cisco_iosxe",
        "cisco_nxos",
        "cisco_ftd",
    ]
    dependencies: list[str] = []

    def __init__(self, include_secrets: bool = False) -> None:
        """Initialize SNMPConfigExtractor with secret redaction control.

        Args:
            include_secrets: If True, include plaintext community strings in output.

        """
        super().__init__()
        self._include_secrets = include_secrets

    def run(
        self,
        backend: TranslationBackend,
        dump_handle: BinaryIO,
        output_dir: Path,
    ) -> dict:
        """Scan physical memory for SNMP community strings with secrets gating.

        Args:
            backend: TranslationBackend instance.
            dump_handle: Open binary memory dump file handle.
            output_dir: Output directory path.

        Returns:
            Dictionary containing snmp_community_strings list.

        """
        self._hop_tracker = HopTracker()
        dump_handle.seek(0, 2)
        total_size = dump_handle.tell()
        dump_handle.seek(0)

        seen_buckets: set[int] = set()
        findings: list[dict] = []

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

            # 1. Scan for snmp-server community prefix
            pos = 0
            while pos < len(chunk):
                idx = chunk.find(_SNMP_PREFIX, pos)
                if idx == -1:
                    break
                val_start = idx + len(_SNMP_PREFIX)
                token = _extract_token(chunk, val_start)
                if token:
                    phys_off = offset + val_start
                    bucket = phys_off // 64
                    if bucket not in seen_buckets:
                        seen_buckets.add(bucket)
                        logger.warning(
                            "SNMP community string found at physical offset 0x%x. Handle with care.",
                            phys_off,
                        )
                        raw_rec = {
                            "value": token if self._include_secrets else None,
                            "redacted": not self._include_secrets,
                            "physical_offset": phys_off,
                        }
                        clean_rec = filter_record(raw_rec)
                        clean_rec["filtered"] = bool(
                            self._include_secrets
                            and raw_rec["value"] is not None
                            and clean_rec["value"] is None
                        )
                        findings.append(clean_rec)
                pos = idx + len(_SNMP_PREFIX)

            # 2. Standalone public\x00 and private\x00 scan
            for standalone in (b"public\x00", b"private\x00"):
                pos = 0
                while pos < len(chunk):
                    idx = chunk.find(standalone, pos)
                    if idx == -1:
                        break
                    phys_off = offset + idx
                    bucket = phys_off // 64
                    if bucket not in seen_buckets:
                        seen_buckets.add(bucket)
                        name_str = standalone[:-1].decode("ascii")
                        logger.warning(
                            "SNMP community string found at physical offset 0x%x. Handle with care.",
                            phys_off,
                        )
                        raw_rec = {
                            "value": name_str if self._include_secrets else None,
                            "redacted": not self._include_secrets,
                            "physical_offset": phys_off,
                        }
                        clean_rec = filter_record(raw_rec)
                        clean_rec["filtered"] = bool(
                            self._include_secrets
                            and raw_rec["value"] is not None
                            and clean_rec["value"] is None
                        )
                        findings.append(clean_rec)
                    pos = idx + len(standalone)

        return {"snmp_community_strings": findings}
