"""Version-tagged Windows kernel struct layouts and safe string readers."""

import dataclasses
import struct
from typing import Optional

from vantacore_engine.core.translation_base import TranslationBackend

_MAX_UNICODE_BYTES = 512


@dataclasses.dataclass(frozen=True)
class WindowsStructLayout:
    """Version-tagged field offset table for Windows x64 ``_EPROCESS`` / ``_KPROCESS``."""

    version_tag: str
    eprocess_pid: int
    eprocess_links: int
    eprocess_ppid: int
    eprocess_name: int
    eprocess_peb: int
    eprocess_vad_root: int
    kprocess_dtb: int
    kprocess_user_dtb: int
    eprocess_exit_time: int


_WIN10_1903_22H2 = WindowsStructLayout(
    version_tag="Win10_1903_22H2",
    eprocess_pid=0x440,
    eprocess_links=0x448,
    eprocess_ppid=0x540,
    eprocess_name=0x5A8,
    eprocess_peb=0x550,
    eprocess_vad_root=0x7D8,
    kprocess_dtb=0x28,
    kprocess_user_dtb=0x280,
    eprocess_exit_time=0x780,
)

_WIN11_22H2_24H2 = WindowsStructLayout(
    version_tag="Win11_22H2_24H2",
    eprocess_pid=0x440,
    eprocess_links=0x448,
    eprocess_ppid=0x540,
    eprocess_name=0x5A8,
    eprocess_peb=0x550,
    eprocess_vad_root=0x7D8,
    kprocess_dtb=0x28,
    kprocess_user_dtb=0x388,
    eprocess_exit_time=0x780,
)

_WINSERVER_2019_2022 = WindowsStructLayout(
    version_tag="WinServer2019_2022",
    eprocess_pid=0x2E0,
    eprocess_links=0x2E8,
    eprocess_ppid=0x3E0,
    eprocess_name=0x450,
    eprocess_peb=0x3F8,
    eprocess_vad_root=0x658,
    kprocess_dtb=0x28,
    kprocess_user_dtb=0x280,
    eprocess_exit_time=0x600,
)


def select_windows_layout(os_build: int = 19045) -> WindowsStructLayout:
    """Select version-tagged ``WindowsStructLayout`` by Windows build number.

    Args:
        os_build: Windows kernel build number (default ``19045`` / Win10 22H2).

    Returns:
        Matching ``WindowsStructLayout`` dataclass instance.

    """
    if os_build >= 22000:
        return _WIN11_22H2_24H2
    if os_build == 17763:
        return _WINSERVER_2019_2022
    return _WIN10_1903_22H2


def is_valid_kernel_va(va: int) -> bool:
    """Check whether ``va`` is a canonical 64-bit Windows kernel virtual address."""
    return 0xFFFF800000000000 <= va <= 0xFFFFFFFFFFFFF000


def is_valid_user_va(va: int) -> bool:
    """Check whether ``va`` is a valid 64-bit Windows user-mode virtual address."""
    return 0x1000 <= va < 0x00007FFFFFFFFFFF


def clean_ascii_name(raw: bytes) -> Optional[str]:
    """Decode a fixed-width NUL-terminated ASCII process name safely."""
    prefix = raw.split(b"\x00", 1)[0]
    if not prefix:
        return None
    try:
        decoded = prefix.decode("ascii")
    except UnicodeDecodeError:
        return None
    if all(32 <= ord(c) <= 126 for c in decoded):
        stripped = decoded.strip()
        return stripped if stripped else None
    return None


def read_unicode_string(
    backend: TranslationBackend,
    namespace: str,
    ustr_va: int,
    max_bytes: int = _MAX_UNICODE_BYTES,
) -> Optional[str]:
    """Read and decode a Windows ``_UNICODE_STRING`` structure safely.

    Args:
        backend: Active ``TranslationBackend`` instance.
        namespace: Address space identifier (DTB hex string or ``'GLOBAL_KERNEL'``).
        ustr_va: Virtual address of the 16-byte ``_UNICODE_STRING`` header.
        max_bytes: Maximum UTF-16LE byte length to read (capped at ``512``).

    Returns:
        Decoded string stripped of NUL and control characters, or ``None``.

    """
    if not (is_valid_user_va(ustr_va) or is_valid_kernel_va(ustr_va)):
        return None

    try:
        hdr = backend.read_virtual(namespace, ustr_va, 16)
    except Exception:
        return None

    if len(hdr) < 16:
        return None

    length, _max_len = struct.unpack_from("<HH", hdr, 0)
    buf_ptr = struct.unpack_from("<Q", hdr, 8)[0]
    if length == 0 or buf_ptr == 0:
        return None

    if not (is_valid_user_va(buf_ptr) or is_valid_kernel_va(buf_ptr)):
        return None

    cap = min(max_bytes, _MAX_UNICODE_BYTES)
    read_len = min(length, cap) & ~1
    if read_len <= 0:
        return None

    try:
        raw = backend.read_virtual(namespace, buf_ptr, read_len)
    except Exception:
        return None

    if not raw:
        return None

    text = raw.decode("utf-16-le", errors="ignore").split("\x00", 1)[0]
    cleaned = "".join(ch for ch in text if ord(ch) >= 32).strip()
    return cleaned if cleaned else None
