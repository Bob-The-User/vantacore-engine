"""Juniper Junos OS platform detector (FreeBSD-derived)."""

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


class JuniperJunosDetector(BaseApplianceDetector):
    """Detector for FreeBSD-derived Juniper Junos OS memory dumps."""

    def platform_name(self) -> str:
        """Get the unique string identifier for Juniper Junos.

        Returns:
            String ``'juniper_junos'``.

        """
        return "juniper_junos"

    def detect(self, dump_handle: BinaryIO, file_size: int) -> float:
        """Calculate confidence score for Juniper Junos platform.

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
        has_junos_banner = False
        has_juniper_corp = False
        has_ive_os = False
        found_paths = False
        found_daemons = False

        while pos_offset < max_bytes:
            to_read = min(_CHUNK_SIZE, max_bytes - pos_offset)
            dump_handle.seek(pos_offset)
            chunk = dump_handle.read(to_read)
            if not chunk:
                break

            if not has_junos_banner and b"JUNOS " in chunk:
                has_junos_banner = True
            if not has_juniper_corp and b"Juniper Networks" in chunk:
                has_juniper_corp = True
            if not has_ive_os and b"IVE OS" in chunk:
                has_ive_os = True

            if not found_paths and (
                b"/config/juniper.conf" in chunk
                or b"junos-defaults" in chunk
                or _has_delimited_token(chunk, b"flowd")
            ):
                found_paths = True

            if not found_daemons and (
                _has_delimited_token(chunk, b"rpd")
                or _has_delimited_token(chunk, b"mgd")
                or _has_delimited_token(chunk, b"kmd")
            ):
                found_daemons = True

            if len(chunk) == _CHUNK_SIZE and pos_offset + len(chunk) < max_bytes:
                pos_offset += len(chunk) - _OVERLAP
            else:
                pos_offset += len(chunk)

        dump_handle.seek(0)

        found_banner = has_junos_banner or (has_juniper_corp and not has_ive_os)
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
        """Get translation backend class for Juniper Junos.

        Returns:
            ``X86_64TranslationBackend`` class.

        """
        return X86_64TranslationBackend

    def get_compatible_extractor_paths(self) -> list[str]:
        """Get compatible extractor paths for Juniper Junos (FreeBSD-derived).

        Returns:
            List containing ``'generic'`` and ``'juniper'``.

        """
        return ["generic", "juniper"]
