"""F5 BIG-IP TMOS platform detector."""

import logging
from typing import BinaryIO, Type

from vantacore_engine.core.backends.appliances.base_appliance import BaseApplianceDetector
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import TranslationBackend

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 64 * 1024 * 1024
_CHUNK_SIZE = 4 * 1024 * 1024
_OVERLAP = 64
_PRE_DELIMS = frozenset((0x00, 0x2F, 0x20, 0x09, 0x0A, 0x0D, 0x3A))
_POST_DELIMS = frozenset((0x00, 0x2F, 0x20, 0x09, 0x0A, 0x0D, 0x3A, 0x2E, 0x2D))


def _has_delimited_token(buf: bytes, token: bytes) -> bool:
    """Return True if ``token`` appears in ``buf`` delimited by path/whitespace/NUL boundaries."""
    pos = 0
    tlen = len(token)
    blen = len(buf)
    while pos < blen:
        idx = buf.find(token, pos)
        if idx == -1:
            return False
        pre_ok = idx == 0 or buf[idx - 1] in _PRE_DELIMS
        post_ok = idx + tlen == blen or buf[idx + tlen] in _POST_DELIMS
        if pre_ok and post_ok:
            return True
        pos = idx + 1
    return False


class F5BIGIPDetector(BaseApplianceDetector):
    """Detector for F5 BIG-IP / TMOS memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for F5 BIG-IP.

        Returns:
            String ``'f5_bigip'``.

        """
        return "f5_bigip"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for F5 BIG-IP platform.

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
                b"BIG-IP" in chunk or b"F5 Networks" in chunk or b"TMOS " in chunk
            ):
                found_banner = True

            if not found_paths and (
                b"/config/bigip.conf" in chunk
                or b"MRHSession" in chunk
                or _has_delimited_token(chunk, b"mcpd")
                or _has_delimited_token(chunk, b"apmd")
            ):
                found_paths = True

            if not found_daemons and (
                _has_delimited_token(chunk, b"tmm")
                or b"restjavad" in chunk
                or b"LastMRH_Session" in chunk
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
        """Get translation backend class for F5 BIG-IP.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for F5 BIG-IP.

        Returns:
            List containing ``'generic'``, ``'linux'``, and ``'f5'``.

        """
        return ["generic", "linux", "f5"]
