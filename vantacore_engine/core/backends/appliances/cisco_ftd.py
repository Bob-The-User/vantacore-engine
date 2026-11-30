"""Cisco Firepower Threat Defense (FTD) memory image detector."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class CiscoFTDDetector(BaseApplianceDetector):
    """Detector for Cisco Firepower Threat Defense (FTD) memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for Cisco FTD.

        Returns:
            String ``'cisco_ftd'``.

        """
        return "cisco_ftd"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Cisco FTD platform.

        Args:
            dump_handle: Open file-like handle to binary dump.
            file_size: Size of memory dump in bytes.

        Returns:
            Confidence score float between ``0.0`` and ``1.0``.

        """
        dump_handle.seek(0)
        hdr = dump_handle.read(18)
        dump_handle.seek(0)
        is_elf64 = len(hdr) >= 5 and hdr[0:4] == b"\x7fELF" and hdr[4] == 2

        max_bytes = min(file_size, _SCAN_LIMIT)
        pos_offset = 0
        found_banner = False
        found_ngfw = False
        found_snort = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_banner and chunk.find(b"Cisco Firepower Threat Defense") != -1:
                found_banner = True
            if not found_ngfw and (
                chunk.find(b"SFDataCorrelator") != -1
                or chunk.find(b"ngfwManager") != -1
                or chunk.find(b"/ngfw/var/sf/") != -1
            ):
                found_ngfw = True
            if not found_snort and (
                chunk.find(b"Snort") != -1 or chunk.find(b"snort.conf") != -1
            ):
                found_snort = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        primary_hit = found_banner or found_ngfw
        if not primary_hit:
            return 0.0

        score = 0.0
        if found_banner:
            score += 0.80
        if found_ngfw:
            score += 0.65
        if found_snort:
            score += 0.15
        if is_elf64:
            score += 0.10

        return min(score, 1.0)

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for Cisco FTD.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Cisco FTD.

        Returns:
            List of extractor path strings.

        """
        return ["generic", "linux", "cisco/common", "cisco/ftd"]
