"""Version-tagged Cisco ASA lina struct layouts and safe ELF64 VA mapper."""

import dataclasses
import logging
import struct
from typing import BinaryIO, Iterator, Optional

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
import re2

from vantacore_engine.core.translation_base import PageFaultError, TranslationBackend
from vantacore_engine.extractors.base import HopTracker

logger = logging.getLogger(__name__)

MAX_PT_LOAD_SEGMENTS = 4096
MAX_VA_READ_LENGTH = 65536
_CHUNK_SIZE = 65536
_CHUNK_OVERLAP = 16
_MAX_HOPS = 500_000

_CONN_MAGIC = 0x434F4E4E  # "CONN"
_ACE_MAGIC = 0x41434554   # "ACET"
_VPN_MAGIC = 0x56504E53   # "VPNS"
_LINA_MAGIC = 0x4C494E41  # "LINA"

_ASA_VERSION_RE = re2.compile(
    rb"Cisco Adaptive Security Appliance Software Version\s+([0-9]+(?:\.[0-9]+)+)"
)
_ASA_ALT_VERSION_RE = re2.compile(
    rb"Cisco ASA[^0-9\r\n]{0,24}([0-9]+\.[0-9]+(?:\.[0-9]+)*)"
)
_MAJOR_MINOR_RE = re2.compile(r"^(\d+)\.(\d+)")


@dataclasses.dataclass(frozen=True)
class ASAStructLayout:
    """Version-tagged field offset table for Cisco ASA lina structures."""

    version: str

    # conn_t
    conn_size: int
    conn_id_off: int
    conn_proto_off: int
    conn_src_ip_off: int
    conn_src_port_off: int
    conn_dst_ip_off: int
    conn_dst_port_off: int
    conn_flags_off: int
    conn_bytes_in_off: int
    conn_bytes_out_off: int
    conn_last_used_off: int
    conn_ifc_in_off: int
    conn_ifc_out_off: int
    conn_next_va_off: int
    conn_ifc_in_ptr_off: Optional[int]
    conn_ifc_out_ptr_off: Optional[int]

    # ace_t
    ace_size: int
    ace_action_off: int
    ace_proto_off: int
    ace_name_off: int
    ace_name_len: int
    ace_src_ip_off: int
    ace_src_mask_off: int
    ace_dst_ip_off: int
    ace_dst_mask_off: int
    ace_src_port_off: int
    ace_dst_port_off: int
    ace_hit_count_off: int
    ace_remark_ptr_off: Optional[int]
    ace_next_va_off: int

    # vpn_session_t
    vpn_size: int
    vpn_type_off: int
    vpn_auth_off: int
    vpn_enc_off: int
    vpn_integ_off: int
    vpn_peer_ip_off: int
    vpn_local_ip_off: int
    vpn_established_off: int
    vpn_psk_ptr_off: int
    vpn_cert_dn_ptr_off: Optional[int]
    vpn_next_va_off: int

    # lina_thread_t
    thread_size: int
    thread_tid_off: int
    thread_pid_off: int
    thread_ppid_off: int
    thread_state_off: int
    thread_name_off: int
    thread_name_len: int
    thread_stack_base_off: int
    thread_stack_size_off: int
    thread_next_va_off: int


_LAYOUT_9_12_TO_9_16 = ASAStructLayout(
    version="9.12-9.16",
    conn_size=96,
    conn_id_off=0x04,
    conn_proto_off=0x08,
    conn_src_ip_off=0x10,
    conn_src_port_off=0x14,
    conn_dst_ip_off=0x16,
    conn_dst_port_off=0x1A,
    conn_flags_off=0x1C,
    conn_bytes_in_off=0x20,
    conn_bytes_out_off=0x28,
    conn_last_used_off=0x30,
    conn_ifc_in_off=0x38,
    conn_ifc_out_off=0x39,
    conn_next_va_off=0x40,
    conn_ifc_in_ptr_off=0x48,
    conn_ifc_out_ptr_off=0x50,
    ace_size=80,
    ace_action_off=0x04,
    ace_proto_off=0x05,
    ace_name_off=0x08,
    ace_name_len=24,
    ace_src_ip_off=0x20,
    ace_src_mask_off=0x24,
    ace_dst_ip_off=0x28,
    ace_dst_mask_off=0x2C,
    ace_src_port_off=0x30,
    ace_dst_port_off=0x32,
    ace_hit_count_off=0x34,
    ace_remark_ptr_off=0x38,
    ace_next_va_off=0x40,
    vpn_size=64,
    vpn_type_off=0x04,
    vpn_auth_off=0x05,
    vpn_enc_off=0x06,
    vpn_integ_off=0x07,
    vpn_peer_ip_off=0x08,
    vpn_local_ip_off=0x0C,
    vpn_established_off=0x10,
    vpn_psk_ptr_off=0x18,
    vpn_cert_dn_ptr_off=0x20,
    vpn_next_va_off=0x28,
    thread_size=64,
    thread_tid_off=0x04,
    thread_pid_off=0x08,
    thread_ppid_off=0x0C,
    thread_state_off=0x10,
    thread_name_off=0x14,
    thread_name_len=20,
    thread_stack_base_off=0x28,
    thread_stack_size_off=0x30,
    thread_next_va_off=0x38,
)

_LAYOUT_9_17_PLUS = ASAStructLayout(
    version="9.17+",
    conn_size=104,
    conn_id_off=0x04,
    conn_proto_off=0x08,
    conn_src_ip_off=0x10,
    conn_src_port_off=0x14,
    conn_dst_ip_off=0x16,
    conn_dst_port_off=0x1A,
    conn_flags_off=0x1C,
    conn_bytes_in_off=0x28,
    conn_bytes_out_off=0x30,
    conn_last_used_off=0x38,
    conn_ifc_in_off=0x40,
    conn_ifc_out_off=0x41,
    conn_next_va_off=0x48,
    conn_ifc_in_ptr_off=0x50,
    conn_ifc_out_ptr_off=0x58,
    ace_size=88,
    ace_action_off=0x04,
    ace_proto_off=0x05,
    ace_name_off=0x08,
    ace_name_len=32,
    ace_src_ip_off=0x28,
    ace_src_mask_off=0x2C,
    ace_dst_ip_off=0x30,
    ace_dst_mask_off=0x34,
    ace_src_port_off=0x38,
    ace_dst_port_off=0x3A,
    ace_hit_count_off=0x3C,
    ace_remark_ptr_off=0x40,
    ace_next_va_off=0x48,
    vpn_size=72,
    vpn_type_off=0x04,
    vpn_auth_off=0x05,
    vpn_enc_off=0x06,
    vpn_integ_off=0x07,
    vpn_peer_ip_off=0x08,
    vpn_local_ip_off=0x0C,
    vpn_established_off=0x10,
    vpn_psk_ptr_off=0x18,
    vpn_cert_dn_ptr_off=0x20,
    vpn_next_va_off=0x30,
    thread_size=72,
    thread_tid_off=0x04,
    thread_pid_off=0x08,
    thread_ppid_off=0x0C,
    thread_state_off=0x10,
    thread_name_off=0x14,
    thread_name_len=28,
    thread_stack_base_off=0x30,
    thread_stack_size_off=0x38,
    thread_next_va_off=0x40,
)

_LAYOUT_8_X = ASAStructLayout(
    version="8.x",
    conn_size=88,
    conn_id_off=0x04,
    conn_proto_off=0x08,
    conn_src_ip_off=0x10,
    conn_src_port_off=0x14,
    conn_dst_ip_off=0x16,
    conn_dst_port_off=0x1A,
    conn_flags_off=0x1C,
    conn_bytes_in_off=0x20,
    conn_bytes_out_off=0x28,
    conn_last_used_off=0x30,
    conn_ifc_in_off=0x38,
    conn_ifc_out_off=0x39,
    conn_next_va_off=0x40,
    conn_ifc_in_ptr_off=None,
    conn_ifc_out_ptr_off=None,
    ace_size=72,
    ace_action_off=0x04,
    ace_proto_off=0x05,
    ace_name_off=0x08,
    ace_name_len=24,
    ace_src_ip_off=0x20,
    ace_src_mask_off=0x24,
    ace_dst_ip_off=0x28,
    ace_dst_mask_off=0x2C,
    ace_src_port_off=0x30,
    ace_dst_port_off=0x32,
    ace_hit_count_off=0x34,
    ace_remark_ptr_off=None,
    ace_next_va_off=0x38,
    vpn_size=56,
    vpn_type_off=0x04,
    vpn_auth_off=0x05,
    vpn_enc_off=0x06,
    vpn_integ_off=0x07,
    vpn_peer_ip_off=0x08,
    vpn_local_ip_off=0x0C,
    vpn_established_off=0x10,
    vpn_psk_ptr_off=0x18,
    vpn_cert_dn_ptr_off=None,
    vpn_next_va_off=0x20,
    thread_size=64,
    thread_tid_off=0x04,
    thread_pid_off=0x08,
    thread_ppid_off=0x0C,
    thread_state_off=0x10,
    thread_name_off=0x14,
    thread_name_len=20,
    thread_stack_base_off=0x28,
    thread_stack_size_off=0x30,
    thread_next_va_off=0x38,
)


def detect_asa_firmware_version(dump_handle: BinaryIO) -> str:
    """Detect Cisco ASA firmware version string from dump prefix using google-re2.

    Args:
        dump_handle: Open binary memory dump file handle.

    Returns:
        Detected firmware version string (e.g. ``"9.14.1.6"``) or ``"unknown"``.

    """
    dump_handle.seek(0)
    prefix = dump_handle.read(256 * 1024)
    dump_handle.seek(0)

    for pattern in (_ASA_VERSION_RE, _ASA_ALT_VERSION_RE):
        match = pattern.search(prefix)
        if match is not None:
            return match.group(1).decode("ascii", errors="ignore")
    return "unknown"


def select_layout(firmware_version: str) -> ASAStructLayout:
    """Select version-tagged ``ASAStructLayout`` for a detected ASA firmware version.

    Args:
        firmware_version: Firmware version string or ``"unknown"``.

    Returns:
        Matching ``ASAStructLayout`` instance. Defaults to ``"9.12-9.16"`` with
        a ``WARNING`` log when the version is unknown or unrecognized.

    """
    match = _MAJOR_MINOR_RE.match(firmware_version.strip())
    if match is None:
        logger.warning(
            "ASA firmware version '%s' unrecognized; defaulting to 9.12-9.16 struct layout",
            firmware_version,
        )
        return _LAYOUT_9_12_TO_9_16

    major = int(match.group(1))
    minor = int(match.group(2))

    if major == 8:
        return _LAYOUT_8_X
    if major == 9 and 12 <= minor <= 16:
        return _LAYOUT_9_12_TO_9_16
    if (major == 9 and minor >= 17) or major >= 10:
        return _LAYOUT_9_17_PLUS

    logger.warning(
        "ASA firmware version '%s' outside mapped ranges; defaulting to 9.12-9.16 struct layout",
        firmware_version,
    )
    return _LAYOUT_9_12_TO_9_16


class ELFVAMapper:
    """Bounds-checked ELF64 ``PT_LOAD`` virtual-to-file mapper with ``.bss`` support."""

    def __init__(self, dump_handle: BinaryIO, file_size: int) -> None:
        """Parse and validate ELF64 ``PT_LOAD`` segments from ``dump_handle``.

        Args:
            dump_handle: Open binary dump file handle.
            file_size: Total dump file size in bytes.

        """
        self._dump_handle = dump_handle
        self._file_size = file_size
        self._segments: list[tuple[int, int, int, int]] = []
        self.is_elf: bool = False

        dump_handle.seek(0)
        ident = dump_handle.read(18)
        dump_handle.seek(0)
        if len(ident) < 18 or ident[0:4] != b"\x7fELF" or ident[4] != 2:
            return

        try:
            elf = ELFFile(dump_handle)
            inspected = 0
            collected = 0
            for seg in elf.iter_segments():
                if inspected >= MAX_PT_LOAD_SEGMENTS:
                    break
                inspected += 1
                if seg["p_type"] != "PT_LOAD" and seg.header.get("p_type") != 1:
                    continue
                if collected >= MAX_PT_LOAD_SEGMENTS:
                    break

                p_offset = int(seg["p_offset"])
                p_filesz = int(seg["p_filesz"])
                p_memsz = int(seg["p_memsz"])
                p_vaddr = int(seg["p_vaddr"])

                if (
                    0 <= p_offset <= file_size
                    and 0 <= p_filesz <= file_size - p_offset
                    and p_memsz >= p_filesz
                    and p_vaddr >= 0
                    and p_vaddr + p_memsz < (1 << 64)
                ):
                    self._segments.append((p_vaddr, p_memsz, p_offset, p_filesz))
                    collected += 1

            self.is_elf = True
        except (ELFError, struct.error, OSError, ValueError) as exc:
            logger.debug("ELFVAMapper failed to parse ELF segments: %s", exc)
            self._segments = []
            self.is_elf = False
        finally:
            dump_handle.seek(0)

    def phys_to_va(self, phys_offset: int) -> Optional[int]:
        """Map a physical file offset inside a ``PT_LOAD`` segment back to its VA.

        Args:
            phys_offset: Physical byte offset in dump file.

        Returns:
            Virtual address integer if covered by a ``PT_LOAD`` segment, else ``None``.

        """
        for p_vaddr, _p_memsz, p_offset, p_filesz in self._segments:
            if p_offset <= phys_offset < p_offset + p_filesz:
                return p_vaddr + (phys_offset - p_offset)
        return None

    def read_va(self, va: int, length: int) -> Optional[bytes]:
        """Read ``length`` bytes starting at ``va`` across ``PT_LOAD`` segments.

        Zero-fills ``.bss`` ranges ``[p_filesz, p_memsz)`` and caps ``length <= 65536``.

        Args:
            va: Virtual address to read.
            length: Byte count to read (``1..65536``).

        Returns:
            Read bytes of exact length ``length``, or ``None`` if unmapped/invalid.

        """
        if not self.is_elf or va <= 0 or length <= 0 or length > MAX_VA_READ_LENGTH:
            return None

        for p_vaddr, p_memsz, p_offset, p_filesz in self._segments:
            if p_vaddr <= va and va + length <= p_vaddr + p_memsz:
                rel_start = va - p_vaddr
                rel_end = rel_start + length
                out = bytearray()

                if rel_start < p_filesz:
                    file_end = min(rel_end, p_filesz)
                    to_read = file_end - rel_start
                    self._dump_handle.seek(p_offset + rel_start)
                    chunk = self._dump_handle.read(to_read)
                    if len(chunk) != to_read:
                        return None
                    out.extend(chunk)

                if rel_end > p_filesz:
                    bss_start = max(rel_start, p_filesz)
                    out.extend(b"\x00" * (rel_end - bss_start))

                return bytes(out)

        return None


def read_memory(
    mapper: ELFVAMapper,
    backend: TranslationBackend,
    va: int,
    length: int,
) -> Optional[bytes]:
    """Read virtual memory using ``ELFVAMapper`` first, falling back to ``backend``.

    Args:
        mapper: Initialized ``ELFVAMapper`` instance.
        backend: Active ``TranslationBackend`` instance.
        va: Virtual address to read.
        length: Byte count to read.

    Returns:
        Bytes of exact length ``length``, or ``None`` if unresolvable.

    """
    if va <= 0 or length <= 0 or length > MAX_VA_READ_LENGTH:
        return None

    data = mapper.read_va(va, length)
    if data is not None:
        return data

    try:
        raw = backend.read_virtual("GLOBAL_KERNEL", va, length)
        if len(raw) == length:
            return raw
    except (PageFaultError, Exception):
        return None
    return None


def read_ascii_at_va(
    mapper: ELFVAMapper,
    backend: TranslationBackend,
    va: int,
    max_len: int = 128,
) -> Optional[str]:
    """Resolve a null-terminated printable ASCII string at virtual address ``va``.

    Args:
        mapper: Initialized ``ELFVAMapper`` instance.
        backend: Active ``TranslationBackend`` instance.
        va: Virtual address of string pointer.
        max_len: Maximum bytes to inspect.

    Returns:
        Clean printable ASCII string if non-empty and valid, else ``None``.

    """
    if va <= 0:
        return None
    buf = read_memory(mapper, backend, va, max_len)
    if buf is None:
        return None
    raw = buf.split(b"\x00", 1)[0]
    if not raw:
        return None
    try:
        decoded = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    if all(32 <= ord(c) <= 126 for c in decoded):
        cleaned = decoded.strip()
        return cleaned if cleaned else None
    return None


def decode_cstr(raw: bytes) -> str:
    """Decode a fixed-width null-terminated printable ASCII field safely.

    Args:
        raw: Raw byte slice from a struct field.

    Returns:
        Decoded printable ASCII string (may be empty).

    """
    prefix = raw.split(b"\x00", 1)[0]
    try:
        text = prefix.decode("ascii", errors="ignore")
    except Exception:
        return ""
    return "".join(c for c in text if 32 <= ord(c) <= 126).strip()


def iter_sentinel_structs(
    dump_handle: BinaryIO,
    total_size: int,
    sentinel: int,
    struct_size: int,
    hop_tracker: HopTracker,
    extractor_name: str,
) -> Iterator[tuple[int, bytes]]:
    """Scan dump chunks for a 4-byte little-endian sentinel with overlap & straddle reads.

    Args:
        dump_handle: Open binary memory dump handle.
        total_size: Total size of dump file in bytes.
        sentinel: 32-bit unsigned magic sentinel at struct offset ``+0x00``.
        struct_size: Total byte size of the target struct.
        hop_tracker: Shared ``HopTracker`` enforcing the 500K hop cap.
        extractor_name: Name used in truncation warnings.

    Yields:
        Tuples ``(phys_offset, struct_bytes)`` for every candidate struct within file bounds.

    """
    needle = struct.pack("<I", sentinel)
    offset = 0

    while offset < total_size:
        if hop_tracker.hops_consumed >= _MAX_HOPS:
            hop_tracker.truncated = True
            hop_tracker.truncation_offset = offset
            logger.warning(
                "%s: 500K hop cap reached at 0x%x. Consumed %d hops. Results are truncated.",
                extractor_name,
                hop_tracker.truncation_offset,
                hop_tracker.hops_consumed,
            )
            break

        dump_handle.seek(offset)
        chunk = dump_handle.read(_CHUNK_SIZE)
        if not chunk:
            break
        hop_tracker.hops_consumed += 1

        if len(chunk) == _CHUNK_SIZE and _CHUNK_OVERLAP > 0 and offset + len(chunk) < total_size:
            next_offset = offset + len(chunk) - _CHUNK_OVERLAP
        else:
            next_offset = offset + len(chunk)

        pos = 0
        while pos < len(chunk):
            idx = chunk.find(needle, pos)
            if idx == -1:
                break
            phys_off = offset + idx
            if phys_off + struct_size <= total_size:
                if idx + struct_size <= len(chunk):
                    struct_bytes = chunk[idx : idx + struct_size]
                else:
                    dump_handle.seek(phys_off)
                    struct_bytes = dump_handle.read(struct_size)
                if len(struct_bytes) == struct_size:
                    yield phys_off, struct_bytes
            pos = idx + 4

        offset = next_offset
