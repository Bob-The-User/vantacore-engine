"""Generic Linux OS platform detector (conservative fallback below appliances)."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class LinuxOSDetector(BaseApplianceDetector):
    """Conservative generic Linux OS detector capped at confidence ``0.62``.

    Every specific Linux-based network appliance detector scores at least
    ``0.65`` when matched, ensuring appliance detectors always take priority
    over generic Linux detection.
    """

    def platform_name(self) -> str:
        """Get the unique string identifier for generic Linux.

        Returns:
            String ``'linux'``.

        """
        return "linux"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate conservative confidence score for generic Linux dumps.

        Args:
            dump_handle: Open file-like handle to binary dump.
            file_size: Size of memory dump in bytes.

        Returns:
            ``0.62`` when a Linux kernel banner or ``VMCOREINFO`` + ``OSRELEASE=``
            pair is found, else ``0.0``.

        """
        dump_handle.seek(0)
        hdr = dump_handle.read(8)
        dump_handle.seek(0)
        if hdr[:8] == b"PAGEDU64":
            return 0.0

        max_bytes = min(file_size, _SCAN_LIMIT)
        pos_offset = 0
        has_banner = False
        has_vmcoreinfo = False
        has_osrelease = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not has_banner and b"Linux version " in chunk:
                has_banner = True
            if not has_vmcoreinfo and b"VMCOREINFO" in chunk:
                has_vmcoreinfo = True
            if not has_osrelease and b"OSRELEASE=" in chunk:
                has_osrelease = True

            if has_banner or (has_vmcoreinfo and has_osrelease):
                dump_handle.seek(0)
                return 0.62

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)
        return 0.0

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for generic Linux x86_64.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for generic Linux.

        Returns:
            List containing ``'generic'`` and ``'linux'``.

        """
        return ["generic", "linux"]
