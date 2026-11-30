"""Cisco NX-OS platform detector."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class CiscoNXOSDetector(BaseApplianceDetector):
    """Detector for Cisco Nexus Operating System (NX-OS) memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for Cisco NX-OS.

        Returns:
            String ``'cisco_nxos'``.

        """
        return "cisco_nxos"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Cisco NX-OS platform.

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
        found_isan = False
        found_windriver = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_banner and chunk.find(b"Cisco Nexus Operating System") != -1:
                found_banner = True
            if not found_isan and (
                chunk.find(b"NX-OS(tm)") != -1
                or chunk.find(b"/isan/bin/") != -1
                or chunk.find(b"/isan/plugin/") != -1
            ):
                found_isan = True
            if not found_windriver and chunk.find(b"Wind River Linux") != -1:
                found_windriver = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        primary_hit = found_banner or found_isan
        if not primary_hit:
            return 0.0

        score = 0.0
        if found_banner:
            score += 0.85
        if found_isan:
            score += 0.65
        if found_windriver:
            score += 0.15
        if is_elf64:
            score += 0.10

        return min(score, 1.0)

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for Cisco NX-OS.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Cisco NX-OS.

        Returns:
            List of extractor path strings.

        """
        return ["generic", "linux", "cisco/common"]
