"""Ivanti Pulse Secure / Connect Secure platform detector."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class IvantiPulseSecureDetector(BaseApplianceDetector):
    """Detector for Ivanti Pulse Secure / Connect Secure memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for Ivanti Pulse Secure.

        Returns:
            String ``'ivanti_pulsesecure'``.

        """
        return "ivanti_pulsesecure"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Ivanti Pulse Secure platform.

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
        found_cgi = False
        found_paths = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_banner and (
                chunk.find(b"Pulse Secure") != -1
                or chunk.find(b"Ivanti Connect Secure") != -1
                or chunk.find(b"Juniper Networks, Inc. IVE OS") != -1
            ):
                found_banner = True
            if not found_cgi and (
                chunk.find(b"DSConfig.pm") != -1 or chunk.find(b"dsconfig.pl") != -1
            ):
                found_cgi = True
            if not found_paths and (
                chunk.find(b"/data/runtime/") != -1 or chunk.find(b"/home/webserver/") != -1
            ):
                found_paths = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        primary_hit = found_banner or found_cgi or found_paths
        if not primary_hit:
            return 0.0

        score = 0.0
        if found_banner:
            score += 0.70
        if found_cgi:
            score += 0.40
        if found_paths:
            score += 0.30
        if is_elf64:
            score += 0.10

        return min(score, 1.0)

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for Ivanti Pulse Secure.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Ivanti Pulse Secure.

        Returns:
            List of extractor path strings.

        """
        return ["generic", "linux", "ivanti"]
