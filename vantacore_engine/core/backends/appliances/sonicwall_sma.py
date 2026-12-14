"""SonicWall SMA (SMA 100 / SMA 1000) platform detector."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class SonicWallSMADetector(BaseApplianceDetector):
    """Detector for SonicWall Secure Mobile Access (SMA 100 / SMA 1000) memory dumps."""

    def __init__(self) -> None:
        """Initialize SonicWall SMA detector with unknown series metadata."""
        self._series: str = "unknown"

    def platform_name(self) -> str:
        """Get the unique string identifier for SonicWall SMA.

        Returns:
            String ``'sonicwall_sma'``.

        """
        return "sonicwall_sma"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for SonicWall SMA platform.

        Args:
            dump_handle: Open file-like handle to binary dump.
            file_size: Size of memory dump in bytes.

        Returns:
            Confidence score float between ``0.0`` and ``1.0``.

        """
        self._series = "unknown"
        dump_handle.seek(0)
        hdr = dump_handle.read(18)
        dump_handle.seek(0)
        is_elf64 = len(hdr) >= 5 and hdr[0:4] == b"\x7fELF" and hdr[4] == 2

        max_bytes = min(file_size, _SCAN_LIMIT)
        pos_offset = 0
        found_banner = False
        found_paths = False
        found_daemons = False
        found_sma1000 = False
        found_sma100 = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_banner and (
                b"SonicWall SMA" in chunk
                or b"SonicWALL SSL-VPN" in chunk
                or b"SonicWall Secure Mobile Access" in chunk
                or b"Aventail WorkPlace" in chunk
            ):
                found_banner = True

            if not found_paths and (
                b"/etc/EasyAccess/" in chunk
                or b"/usr/src/EasyAccess/" in chunk
                or b"sw_sma_" in chunk
            ):
                found_paths = True

            if not found_daemons and (
                b"NetExtender" in chunk
                or b"persist.db" in chunk
                or b"extraweb" in chunk
                or b"wpcgi" in chunk
            ):
                found_daemons = True

            if not found_sma1000 and (
                b"Aventail WorkPlace" in chunk or b"SMA 1000" in chunk or b"wpcgi" in chunk
            ):
                found_sma1000 = True

            if not found_sma100 and (
                b"/etc/EasyAccess/" in chunk or b"NetExtender" in chunk or b"SMA 100" in chunk
            ):
                found_sma100 = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        if found_sma1000:
            self._series = "sma1000"
        elif found_sma100:
            self._series = "sma100"

        if not (found_banner or found_paths):
            return 0.0

        score = 0.0
        if found_banner:
            score += 0.70
        if found_paths:
            score += 0.45
        if found_daemons:
            score += 0.25
        if is_elf64:
            score += 0.10

        return min(score, 1.0)

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for SonicWall SMA.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for SonicWall SMA.

        Returns:
            List containing ``'generic'``, ``'linux'``, and ``'sonicwall'``.

        """
        return ["generic", "linux", "sonicwall"]

    def get_platform_metadata(self) -> dict:
        """Get detected SonicWall SMA series metadata.

        Returns:
            Dictionary ``{'series': 'sma100' | 'sma1000' | 'unknown'}``.

        """
        return {"series": self._series}
