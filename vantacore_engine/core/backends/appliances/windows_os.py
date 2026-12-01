"""Microsoft Windows x64 platform detector."""

import logging
import struct
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.windows import WindowsTranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 16 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64


class WindowsDetector(BaseApplianceDetector):
    """Detector for Windows x64 raw DRAM dumps and PAGEDU64 crash dumps."""

    def platform_name(self) -> str:
        """Get the unique platform identifier for Windows.

        Returns:
            String ``'windows'``.

        """
        return "windows"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Windows x64 memory images.

        Args:
            dump_handle: Open file-like handle to binary dump.
            file_size: Size of memory dump in bytes.

        Returns:
            Confidence score float between ``0.0`` and ``1.0``.

        """
        dump_handle.seek(0)
        hdr = dump_handle.read(8)
        dump_handle.seek(0)

        if len(hdr) >= 4 and hdr[:4] == b"\x7fELF":
            return 0.0
        if hdr == b"PAGEDU64":
            return 1.0

        max_bytes = min(file_size, _SCAN_LIMIT)
        pos_offset = 0
        found_kdbg = False
        found_ntoskrnl = False
        found_win_marker = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not found_kdbg:
                idx = 0
                while idx < len(chunk):
                    hit = chunk.find(b"KDBG", idx)
                    if hit == -1:
                        break
                    if hit >= 0x10 and (hit - 0x10) + 0x20 <= len(chunk):
                        kdbg_size = struct.unpack_from("<I", chunk, hit - 0x10 + 0x14)[0]
                        kern_base = struct.unpack_from("<Q", chunk, hit - 0x10 + 0x18)[0]
                        if 0x290 <= kdbg_size <= 0x600 and kern_base >= 0xFFFFF80000000000:
                            found_kdbg = True
                            break
                    idx = hit + 4

            if not found_ntoskrnl and chunk.find(b"ntoskrnl.exe") != -1:
                found_ntoskrnl = True

            if not found_win_marker and (
                chunk.find(b"PsActiveProcessHead") != -1
                or chunk.find(b"Windows NT") != -1
                or chunk.find(b"KPCR_WIN64") != -1
            ):
                found_win_marker = True

            if found_kdbg:
                break

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        if found_kdbg:
            return 0.85
        if found_ntoskrnl and found_win_marker:
            return 0.75
        return 0.0

    def get_translation_backend_class(self) -> Type[TranslationBackend]:
        """Get translation backend class for Windows x64.

        Returns:
            ``WindowsTranslationBackend`` class.

        """
        return WindowsTranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Windows.

        Returns:
            List containing ``'generic'`` and ``'windows'``.

        """
        return ["generic", "windows"]
