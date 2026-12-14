"""Citrix NetScaler / Citrix ADC platform detector (FreeBSD-derived)."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class CitrixNetScalerDetector(BaseApplianceDetector):
    """Detector for FreeBSD-derived Citrix NetScaler / Citrix ADC memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for Citrix NetScaler.

        Returns:
            String ``'citrix_netscaler'``.

        """
        return "citrix_netscaler"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Citrix NetScaler platform.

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
        found_paths = False
        found_daemons = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_banner and (
                b"NetScaler NS" in chunk or b"Citrix ADC" in chunk or b"NetScaler ADC" in chunk
            ):
                found_banner = True

            if not found_paths and (
                b"/nsconfig/ns.conf" in chunk
                or b"/var/netscaler/" in chunk
                or b"nsppe" in chunk
                or b"NSC_AAAC" in chunk
            ):
                found_paths = True

            if not found_daemons and (
                b"aaad" in chunk or b"NSC_TMAS" in chunk or b"add lb vserver" in chunk
            ):
                found_daemons = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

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
        """Get translation backend class for Citrix NetScaler.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Citrix NetScaler (FreeBSD-derived).

        Returns:
            List containing ``'generic'`` and ``'citrix'``.

        """
        return ["generic", "citrix"]
