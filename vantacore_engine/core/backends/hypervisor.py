"""Hypervisor two-stage EPT (Intel VT-x) and NPT (AMD-V) memory translation backend."""

import io
import logging
import struct
from typing import BinaryIO, Optional

from vantacore_engine.core.backends.arm64 import ARM64TranslationBackend
from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.core.backends.windows import WindowsTranslationBackend
from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.translation_base import (
    PageFaultError,
    TranslationBackend,
    TranslationError,
)

logger = logging.getLogger(__name__)

_SCAN_LIMIT = 16 * 1024 * 1024
_FALLBACK_WARNING = (
    "Hypervisor EPT structures detected but could not be fully resolved. "
    "Falling back to host-physical interpretation. Guest VM analysis may produce incorrect results."
)


class _GuestPhysicalMemoryView:
    """Read-only BinaryIO-compatible stream translating Guest Physical Addresses to Host Physical Addresses."""

    def __init__(
        self,
        host_handle: BinaryIO,
        hv_backend: "HypervisorTranslationBackend",
        virtual_size: int,
    ) -> None:
        """Initialize a GPA-to-HPA stream wrapper around a host dump handle."""
        self._host_handle = host_handle
        self._hv_backend = hv_backend
        self._virtual_size = virtual_size
        self._pos = 0

    def readable(self) -> bool:
        """Return True indicating stream supports reading."""
        return True

    def seekable(self) -> bool:
        """Return True indicating stream supports seeking."""
        return True

    def tell(self) -> int:
        """Return current guest physical byte offset."""
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        """Move current guest physical cursor."""
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._virtual_size + offset
        else:
            raise ValueError(f"Invalid whence value: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = target
        return self._pos

    def read(self, size: int = -1) -> bytes:
        """Read ``size`` bytes from guest physical memory, zero-filling unmapped GPAs."""
        if self._pos >= self._virtual_size:
            return b""
        if size is None or size < 0:
            to_read = self._virtual_size - self._pos
        else:
            to_read = min(size, self._virtual_size - self._pos)
        if to_read <= 0:
            return b""

        out = bytearray()
        remaining = to_read
        while remaining > 0:
            page_off = self._pos & 0xFFF
            slice_len = min(remaining, 0x1000 - page_off)
            hpa = self._hv_backend.translate_gpa_to_hpa(self._pos)
            if hpa is None:
                out.extend(b"\x00" * slice_len)
            else:
                self._host_handle.seek(hpa)
                chunk = self._host_handle.read(slice_len)
                out.extend(chunk)
                if len(chunk) < slice_len:
                    out.extend(b"\x00" * (slice_len - len(chunk)))
            self._pos += slice_len
            remaining -= slice_len

        return bytes(out)


class HypervisorTranslationBackend(TranslationBackend):
    """Two-stage GVA -> GPA -> HPA translation backend for Intel EPT and AMD NPT dumps."""

    def __init__(self) -> None:
        """Initialize an uninitialized hypervisor translation backend."""
        self._host_handle: Optional[BinaryIO] = None
        self._host_file_size: int = 0
        self._mode: str = "fallback"
        self._eptp: int = 0
        self._n_cr3: int = 0
        self._guest_cr3: int = 0
        self._fallback_host_physical: bool = False
        self._inner_backend: Optional[TranslationBackend] = None
        self._gpa_page_cache: dict[int, Optional[int]] = {}

    def _find_vmcs_or_vmcb(
        self, dump_handle: BinaryIO, file_size: int
    ) -> Optional[tuple[str, int, int, int]]:
        """Scan 4KB-aligned pages in dump prefix for Intel VMCS or AMD VMCB header."""
        scan_limit = min(_SCAN_LIMIT, file_size)
        dump_handle.seek(0)
        buf = dump_handle.read(scan_limit)
        dump_handle.seek(0)

        if len(buf) >= 8 and (buf[:4] == b"\x7fELF" or buf[:8] == b"PAGEDU64"):
            return None

        for page_off in range(0, len(buf), 0x1000):
            if page_off + 0x20 <= len(buf):
                rev_id, abort_id = struct.unpack_from("<II", buf, page_off)
                if (
                    0 < rev_id <= 0x7FFFFFFF
                    and abort_id == 0
                    and buf[page_off + 0x08 : page_off + 0x0C] == b"VMCS"
                ):
                    eptp = struct.unpack_from("<Q", buf, page_off + 0x10)[0]
                    guest_cr3 = struct.unpack_from("<Q", buf, page_off + 0x18)[0]
                    return ("ept", page_off, eptp, guest_cr3)

            if page_off + 0x560 <= len(buf) and buf[page_off : page_off + 4] == b"VMCB":
                np_enable = struct.unpack_from("<Q", buf, page_off + 0x90)[0]
                if (np_enable & 0x1) == 1:
                    n_cr3 = struct.unpack_from("<Q", buf, page_off + 0xB0)[0]
                    guest_cr3 = struct.unpack_from("<Q", buf, page_off + 0x558)[0]
                    return ("npt", page_off, n_cr3, guest_cr3)

        return None

    def detect(self, dump_handle: BinaryIO) -> bool:
        """Detect whether dump contains valid Intel VMCS (EPT) or AMD VMCB (NPT) metadata.

        Args:
            dump_handle: Open file-like handle to binary memory dump.

        Returns:
            True if VMCS/VMCB hypervisor structures are found, False otherwise.

        """
        dump_handle.seek(0, 2)
        file_size = dump_handle.tell()
        dump_handle.seek(0)
        found = self._find_vmcs_or_vmcb(dump_handle, file_size)
        dump_handle.seek(0)
        return found is not None

    def _read_host_u64(self, hpa: int) -> int:
        """Read 8-byte unsigned little-endian integer from host physical address."""
        if self._host_handle is None or hpa < 0 or hpa + 8 > self._host_file_size:
            return 0
        self._host_handle.seek(hpa)
        buf = self._host_handle.read(8)
        if len(buf) < 8:
            return 0
        return struct.unpack("<Q", buf)[0]

    def _validate_stage2_root(self, root_phys: int, present_mask: int) -> bool:
        """Verify stage-2 PML4 root table is in bounds and has at least one valid entry."""
        if root_phys <= 0 or root_phys > self._host_file_size - 4096:
            return False
        if self._host_handle is None:
            return False

        self._host_handle.seek(root_phys)
        table = self._host_handle.read(4096)
        if len(table) < 4096:
            return False

        for idx in range(512):
            entry = struct.unpack_from("<Q", table, idx * 8)[0]
            if (entry & present_mask) != 0:
                target = entry & 0x000FFFFFFFFFF000
                if target < self._host_file_size:
                    return True
        return False

    def _walk_ept(self, gpa: int) -> Optional[int]:
        """Walk 4-level Intel EPT tables (supports execute-only pages and 1GB/2MB large pages)."""
        if (self._eptp & 0x38) != (3 << 3) or (self._eptp & 0x7) not in (0, 6):
            return None

        pml4_hpa = self._eptp & 0x000FFFFFFFFFF000
        pml4i = (gpa >> 39) & 0x1FF
        pdpti = (gpa >> 30) & 0x1FF
        pdi = (gpa >> 21) & 0x1FF
        pti = (gpa >> 12) & 0x1FF
        page_off = gpa & 0xFFF

        # EPT PML4 (present iff any of R/W/X bits [2:0] is non-zero)
        entry = self._read_host_u64(pml4_hpa + pml4i * 8)
        if (entry & 0x7) == 0:
            return None
        pdpt_hpa = entry & 0x000FFFFFFFFFF000

        # EPT PDPT (1 GB large page)
        entry = self._read_host_u64(pdpt_hpa + pdpti * 8)
        if (entry & 0x7) == 0:
            return None
        if entry & 0x80:
            hpa = (entry & 0x000FFFFFC0000000) + (gpa & 0x3FFFFFFF)
            return hpa if 0 <= hpa < self._host_file_size else None
        pd_hpa = entry & 0x000FFFFFFFFFF000

        # EPT PD (2 MB large page)
        entry = self._read_host_u64(pd_hpa + pdi * 8)
        if (entry & 0x7) == 0:
            return None
        if entry & 0x80:
            hpa = (entry & 0x000FFFFFFFE00000) + (gpa & 0x1FFFFF)
            return hpa if 0 <= hpa < self._host_file_size else None
        pt_hpa = entry & 0x000FFFFFFFFFF000

        # EPT PT leaf (execute-only 0x4 is valid!)
        entry = self._read_host_u64(pt_hpa + pti * 8)
        if (entry & 0x7) == 0:
            return None
        hpa = (entry & 0x000FFFFFFFFFF000) + page_off
        return hpa if 0 <= hpa < self._host_file_size else None

    def _walk_npt(self, gpa: int) -> Optional[int]:
        """Walk 4-level AMD NPT tables (present iff bit 0 is set, supports 1GB/2MB large pages)."""
        pml4_hpa = self._n_cr3 & 0x000FFFFFFFFFF000
        pml4i = (gpa >> 39) & 0x1FF
        pdpti = (gpa >> 30) & 0x1FF
        pdi = (gpa >> 21) & 0x1FF
        pti = (gpa >> 12) & 0x1FF
        page_off = gpa & 0xFFF

        entry = self._read_host_u64(pml4_hpa + pml4i * 8)
        if (entry & 0x1) == 0:
            return None
        pdpt_hpa = entry & 0x000FFFFFFFFFF000

        entry = self._read_host_u64(pdpt_hpa + pdpti * 8)
        if (entry & 0x1) == 0:
            return None
        if entry & 0x80:
            hpa = (entry & 0x000FFFFFC0000000) + (gpa & 0x3FFFFFFF)
            return hpa if 0 <= hpa < self._host_file_size else None
        pd_hpa = entry & 0x000FFFFFFFFFF000

        entry = self._read_host_u64(pd_hpa + pdi * 8)
        if (entry & 0x1) == 0:
            return None
        if entry & 0x80:
            hpa = (entry & 0x000FFFFFFFE00000) + (gpa & 0x1FFFFF)
            return hpa if 0 <= hpa < self._host_file_size else None
        pt_hpa = entry & 0x000FFFFFFFFFF000

        entry = self._read_host_u64(pt_hpa + pti * 8)
        if (entry & 0x1) == 0:
            return None
        hpa = (entry & 0x000FFFFFFFFFF000) + page_off
        return hpa if 0 <= hpa < self._host_file_size else None

    def translate_gpa_to_hpa(self, gpa: int) -> Optional[int]:
        """Translate a guest physical address (GPA) to a host physical address (HPA).

        Args:
            gpa: Guest physical byte address.

        Returns:
            Host physical byte offset, or ``None`` if unmapped or out of bounds.

        """
        if gpa < 0:
            return None
        if self._fallback_host_physical:
            return gpa if gpa < self._host_file_size else None

        gpa_page = gpa & ~0xFFF
        if gpa_page in self._gpa_page_cache:
            base_hpa = self._gpa_page_cache[gpa_page]
            if base_hpa is None:
                return None
            hpa = base_hpa + (gpa & 0xFFF)
            return hpa if hpa < self._host_file_size else None

        if self._mode == "ept":
            base_hpa = self._walk_ept(gpa_page)
        elif self._mode == "npt":
            base_hpa = self._walk_npt(gpa_page)
        else:
            base_hpa = None

        self._gpa_page_cache[gpa_page] = base_hpa
        if base_hpa is None:
            return None
        hpa = base_hpa + (gpa & 0xFFF)
        return hpa if hpa < self._host_file_size else None

    def initialize(
        self,
        dump_handle: BinaryIO,
        swap_path: Optional[str] = None,
        force_pml5: bool = False,
    ) -> None:
        """Initialize stage-2 EPT/NPT translation and wrap the inner guest backend.

        Args:
            dump_handle: Open file-like handle to host memory dump.
            swap_path: Optional path to swap/pagefile passed to inner guest backend.
            force_pml5: If True, force PML5 on x86_64 guest backend.

        Raises:
            TranslationError: If no inner guest backend can be initialized.

        """
        self.close()
        self._host_handle = dump_handle
        dump_handle.seek(0, 2)
        self._host_file_size = dump_handle.tell()
        dump_handle.seek(0)

        self._gpa_page_cache = {}
        self._eptp = 0
        self._n_cr3 = 0
        self._guest_cr3 = 0
        self._fallback_host_physical = False
        self._mode = "fallback"

        detected = self._find_vmcs_or_vmcb(dump_handle, self._host_file_size)
        if detected is not None:
            mode, _hdr_off, stage2_ptr, guest_cr3 = detected
            self._guest_cr3 = guest_cr3
            root_phys = stage2_ptr & 0x000FFFFFFFFFF000

            if mode == "ept":
                self._eptp = stage2_ptr
                eptp_valid = (stage2_ptr & 0x38) == (3 << 3) and (stage2_ptr & 0x7) in (0, 6)
                if eptp_valid and self._validate_stage2_root(root_phys, 0x7):
                    self._mode = "ept"
                else:
                    self._fallback_host_physical = True
                    self._mode = "fallback"
                    logger.warning(_FALLBACK_WARNING)
            else:
                self._n_cr3 = stage2_ptr
                if self._validate_stage2_root(root_phys, 0x1):
                    self._mode = "npt"
                else:
                    self._fallback_host_physical = True
                    self._mode = "fallback"
                    logger.warning(_FALLBACK_WARNING)
        else:
            self._fallback_host_physical = True
            self._mode = "fallback"
            logger.warning(_FALLBACK_WARNING)

        if self._fallback_host_physical:
            guest_stream: BinaryIO = dump_handle
        else:
            virtual_gpa_size = min(
                max(self._host_file_size * 2, 64 * 1024 * 1024),
                64 * 1024**3,
            )
            guest_stream = _GuestPhysicalMemoryView(  # type: ignore[assignment]
                dump_handle, self, virtual_gpa_size
            )

        # Single-wrap rule: NEVER include HypervisorTranslationBackend in inner candidates
        inner_candidates = [
            ARM64TranslationBackend,
            WindowsTranslationBackend,
            X86_64TranslationBackend,
            FlatImageBackend,
        ]
        selected_inner: Optional[TranslationBackend] = None
        for backend_cls in inner_candidates:
            guest_stream.seek(0)
            candidate = backend_cls()
            if candidate.detect(guest_stream):
                guest_stream.seek(0)
                if backend_cls is X86_64TranslationBackend:
                    candidate.initialize(guest_stream, swap_path=swap_path, force_pml5=force_pml5)
                else:
                    candidate.initialize(guest_stream, swap_path=swap_path)
                selected_inner = candidate
                break

        if selected_inner is None:
            raise TranslationError("HypervisorTranslationBackend: unable to initialize guest backend")

        if (
            isinstance(selected_inner, X86_64TranslationBackend)
            and selected_inner._detected_cr3_phys == 0
            and self._guest_cr3 != 0
        ):
            selected_inner._detected_cr3_phys = self._guest_cr3 & 0xFFFFFFFFFFFFF000
        elif (
            isinstance(selected_inner, WindowsTranslationBackend)
            and selected_inner._system_dtb == 0
            and self._guest_cr3 != 0
        ):
            selected_inner._system_dtb = self._guest_cr3 & 0xFFFFFFFFFFFFF000
        elif (
            isinstance(selected_inner, ARM64TranslationBackend)
            and selected_inner._ttbr0_phys == 0
            and self._guest_cr3 != 0
        ):
            selected_inner._ttbr0_phys = self._guest_cr3 & 0xFFFFFFFFFFFFF000

        self._inner_backend = selected_inner
        logger.info(
            "Initialized HypervisorTranslationBackend (mode=%s, inner=%s)",
            self._mode,
            self._inner_backend.get_architecture_name(),
        )

    def read_virtual(self, namespace_id: str, virtual_address: int, length: int) -> bytes:
        """Translate guest virtual address through stage-1 guest tables and stage-2 EPT/NPT.

        Args:
            namespace_id: Guest address space identifier (CR3/TTBR/DTB hex or ``'GLOBAL_KERNEL'``).
            virtual_address: Guest virtual address.
            length: Number of bytes to read.

        Returns:
            Bytes read from translated host physical memory.

        Raises:
            PageFaultError: If backend is uninitialized or inner backend faults.

        """
        if self._inner_backend is None:
            raise PageFaultError("HypervisorTranslationBackend is not initialized")
        return self._inner_backend.read_virtual(namespace_id, virtual_address, length)

    def enumerate_processes(self) -> list[tuple[str, str, int]]:
        """Delegate process enumeration to the inner guest translation backend."""
        if self._inner_backend is None:
            return [("GLOBAL_KERNEL", "unknown", 0)]
        return self._inner_backend.enumerate_processes()

    def get_kernel_base(self) -> int:
        """Return guest kernel virtual base address from the inner backend."""
        if self._inner_backend is None:
            return 0
        return self._inner_backend.get_kernel_base()

    def get_architecture_name(self) -> str:
        """Return composite hypervisor and guest architecture identifier."""
        inner_arch = (
            self._inner_backend.get_architecture_name()
            if self._inner_backend is not None
            else "unknown"
        )
        return f"hypervisor_{self._mode}_{inner_arch}"

    def close(self) -> None:
        """Close the inner guest translation backend if initialized."""
        if self._inner_backend is not None:
            self._inner_backend.close()
            self._inner_backend = None
