"""Unit tests for GPL-safe decompression, LinuxSwapReader, and zram/zswap swap resolution."""

import ctypes
import io
from pathlib import Path
import struct
from typing import Callable

import lz4.block
import lz4.frame
import pytest
import zstandard as zstd

from vantacore_engine.core.backends.x86_64 import X86_64TranslationBackend
from vantacore_engine.core.swap import CompressedSwapResolver, LinuxSwapReader
from vantacore_engine.core.translation_base import PageFaultError
import vantacore_engine.utils.decompression as decomp_mod
from vantacore_engine.utils.decompression import (
    DecompressionError,
    LZOUnavailableError,
    decompress_lz4,
    decompress_lz4_block,
    decompress_lzo,
    decompress_page,
    decompress_zstd,
)

_LZO_61_VECTOR = bytes.fromhex(
    "0d4c5a4f5f5a52414d5f504147455f4f4b20000000000000000000000000000000"
    "ca3c000002455f4f4b4c5a4f5f5a52414d5f504147455f4f4b110000"
)


def test_decompression_bomb_protection() -> None:
    """Verify 1 MB compressed zero buffers raise DecompressionError when capped at 4096 bytes."""
    raw_1mb = b"\x00" * (1024 * 1024)

    lz4_frame_bomb = lz4.frame.compress(raw_1mb)
    with pytest.raises(DecompressionError):
        decompress_lz4(lz4_frame_bomb, max_output_size=4096)

    lz4_block_bomb = lz4.block.compress(raw_1mb, store_size=False)
    with pytest.raises(DecompressionError):
        decompress_lz4_block(lz4_block_bomb, uncompressed_size=4096, max_output_size=4096)

    zstd_bomb = zstd.ZstdCompressor().compress(raw_1mb)
    with pytest.raises(DecompressionError):
        decompress_zstd(zstd_bomb, max_output_size=4096)


def test_decompress_lzo_valid_corrupt_overrun_and_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify LP64 decompress_lzo behavior on valid, corrupt, overrun, and missing liblzo2."""
    try:
        out = decompress_lzo(_LZO_61_VECTOR, max_output_size=4096)
        assert len(out) == 4096
        assert out == b"LZO_ZRAM_PAGE_OK" * 256

        with pytest.raises(DecompressionError):
            decompress_lzo(b"\x00" * 8, max_output_size=4096)

        with pytest.raises(DecompressionError):
            decompress_lzo(_LZO_61_VECTOR, max_output_size=16)
    except LZOUnavailableError:
        pass

    monkeypatch.setattr(decomp_mod, "_lzo_fn_cache", None)
    monkeypatch.setattr(ctypes.util, "find_library", lambda _name: None)

    def _raise_oserror(_name: str) -> None:
        raise OSError("missing liblzo2")

    monkeypatch.setattr(ctypes, "CDLL", _raise_oserror)
    with pytest.raises(LZOUnavailableError):
        decompress_lzo(b"\x01ABCD\x11\x00\x00", max_output_size=4096)


def test_decompress_page_auto_fallback_and_errors(caplog: pytest.LogCaptureFixture) -> None:
    """Verify decompress_page auto fallback order, padding, and failure handling."""
    caplog.set_level("WARNING")
    payload = b"SWAP_PAGE_CONTENT_" * 10
    comp = zstd.ZstdCompressor().compress(payload)
    out = decompress_page(comp, algorithm="auto", page_size=4096)
    assert len(out) == 4096
    assert out.startswith(payload)
    assert out.endswith(b"\x00" * (4096 - len(payload)))
    assert "Compressed swap algorithm unknown" in caplog.text

    with pytest.raises(DecompressionError):
        decompress_page(b"\xff\xfe\xfd\xfc", algorithm="auto", page_size=4096)

    with pytest.raises(DecompressionError):
        decompress_page(comp, algorithm="unknown_algo", page_size=4096)


def test_linux_swap_reader_validation_and_decode(
    tmp_path: Path, dump_path: Callable[[str], Path], caplog: pytest.LogCaptureFixture
) -> None:
    """Verify LinuxSwapReader bounds checks, magic validation, and PTE decoding."""
    caplog.set_level("WARNING")

    missing = LinuxSwapReader(tmp_path / "does_not_exist.swap")
    assert missing._available is False
    assert missing.read_swap_page(0, 1) is None
    missing.close()

    too_small = tmp_path / "tiny.swap"
    too_small.write_bytes(b"\x00" * 1024)
    small_reader = LinuxSwapReader(too_small)
    assert small_reader._available is False
    small_reader.close()

    bad_magic = tmp_path / "bad_magic.swap"
    bad_magic.write_bytes(b"\x00" * 4096)
    bad_reader = LinuxSwapReader(bad_magic)
    assert bad_reader._available is False
    assert "invalid swap signature" in caplog.text
    bad_reader.close()

    # Decode swap PTE invariants
    assert LinuxSwapReader.decode_x86_64_swap_pte(0) is None
    assert LinuxSwapReader.decode_x86_64_swap_pte(0x41) is None  # present bit set
    assert LinuxSwapReader.decode_x86_64_swap_pte(0x02) is None  # swp_offset == 0
    assert LinuxSwapReader.decode_x86_64_swap_pte((3 << 6) | (2 << 1)) == (2, 3)

    real_swap = LinuxSwapReader(dump_path("mock_linux_swap.bin"))
    assert real_swap._available is True
    assert real_swap.read_swap_page(0, 0) is None
    assert real_swap.read_swap_page(0, 999) is None
    page3 = real_swap.read_swap_page(0, 3)
    assert page3 is not None and page3.startswith(b"SWAP_DISK_PAGE_3_OK!")
    real_swap.close()


@pytest.mark.parametrize("force_pml5,cr3_ns", [(False, "0x1000"), (True, "0x6000")])
def test_x86_64_swap_zram_zswap_e2e(
    dump_path: Callable[[str], Path],
    force_pml5: bool,
    cr3_ns: str,
) -> None:
    """Verify PML4 and PML5 swap resolution across zram, zswap, and swap file."""
    dram_path = dump_path("mock_zram_zswap_dram.bin")
    swap_path = dump_path("mock_linux_swap.bin")

    backend = X86_64TranslationBackend()
    with open(dram_path, "rb") as fh:
        backend.initialize(fh, swap_path=str(swap_path), force_pml5=force_pml5)
        try:
            p1 = backend.read_virtual(cr3_ns, 0xFFFF888000001000, 16)
            assert p1 == b"LZ4_ZRAM_PAGE_OK"

            try:
                p2 = backend.read_virtual(cr3_ns, 0xFFFF888000002000, 16)
                assert p2 == b"LZO_ZRAM_PAGE_OK"
            except PageFaultError:
                # Only permissible if liblzo2 is absent in host environment
                with pytest.raises(LZOUnavailableError):
                    decompress_lzo(_LZO_61_VECTOR, max_output_size=4096)

            p3 = backend.read_virtual(cr3_ns, 0xFFFF888000003000, 20)
            assert p3 == b"SWAP_DISK_PAGE_3_OK!"

            p4 = backend.read_virtual(cr3_ns, 0xFFFF888000004000, 16)
            assert p4 == b"ZSTD_ZSWAP_OK!!!"
        finally:
            backend.close()
            assert backend._swap_reader is None


def test_adversarial_zswap_cycle_and_oob_and_zram_same() -> None:
    """Verify cyclic zswap RB-tree + OOB data_phys returns None and ZRAM_SAME resolves."""
    buf = bytearray(65536)

    # 2-node cyclic zswap RB-tree at 0x1000 <-> 0x1100 with OOB data_phys=0xFFFFFFFF
    struct.pack_into("<4sBBHQQQQ", buf, 0x1000, b"ZSWP", 0, 3, 128, 7, 0x1100, 0, 0xFFFFFFFF)
    struct.pack_into("<4sBBHQQQQ", buf, 0x1100, b"ZSWP", 0, 3, 128, 8, 0, 0x1000, 0xFFFFFFFF)

    # ZRAMTBL with ZRAM_SAME flag (0x01) fill byte 0xAA at swp_offset=9 and uncompressed algo=4 at offset=10
    buf[0x2000:0x2008] = b"ZRAMTBL\x00"
    struct.pack_into("<II", buf, 0x2008, 2, 0)
    struct.pack_into("<IIQBBH", buf, 0x2010, 9, 0xAA, 0, 0, 0x01, 0)
    struct.pack_into("<IIQBBH", buf, 0x2024, 10, 4096, 0x3000, 4, 0, 0)
    buf[0x3000:0x3008] = b"RAW_SWAP"

    resolver = CompressedSwapResolver(io.BytesIO(bytes(buf)), len(buf))
    assert resolver.resolve_page(0, 7) is None
    assert resolver.resolve_page(0, 8) is None
    assert resolver.resolve_page(0, 9) == b"\xaa" * 4096
    raw_page = resolver.resolve_page(0, 10)
    assert raw_page is not None and raw_page.startswith(b"RAW_SWAP")


def test_upper_directory_non_present_never_decoded_as_swap(tmp_path: Path) -> None:
    """Verify non-present PML4/PDPT/PD entries never trigger swap resolution."""
    buf = bytearray(65536)
    # Put non-present non-zero swap-looking value in PML4 entry 0 (NOT PT!)
    struct.pack_into("<Q", buf, 0x1000, (3 << 6) | (0 << 1))
    swap_file = tmp_path / "swap.bin"
    swap_file.write_bytes(b"\x00" * 4096 * 4)

    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(buf), swap_path=str(swap_file))
    try:
        phys, raw_pte = backend._resolve_leaf_pte(0x1000, 0x0)
        assert phys is None
        assert raw_pte == 0
    finally:
        backend.close()


def test_compressed_swap_algorithm_banners_and_lz4_frame_page() -> None:
    """Verify zram/zswap algorithm banner detection and lz4_frame decompression."""
    comp_frame = lz4.frame.compress(b"FRAME_OK" * 512)
    assert decompress_page(comp_frame, algorithm="lz4_frame", page_size=4096).startswith(b"FRAME_OK")

    buf = bytearray(16384)
    buf[0x100:0x118] = b"zswap.compressor=zstd\x00\x00\x00"
    resolver = CompressedSwapResolver(io.BytesIO(bytes(buf)), len(buf))
    assert resolver.resolve_page(0, 99) is None
    assert resolver._detected_algo == "zstd"

    buf2 = bytearray(16384)
    buf2[0x100:0x109] = b"[lzo-rle]"
    resolver2 = CompressedSwapResolver(io.BytesIO(bytes(buf2)), len(buf2))
    assert resolver2.resolve_page(0, 1) is None
    assert resolver2._detected_algo == "lzo"


def test_l1tf_inverted_swap_pte_candidates_and_resolution(
    dump_path: Callable[[str], Path],
) -> None:
    """Verify P3B-07/ST-07: L1TF-inverted swap PTE resolves page from mock_linux_swap.bin."""
    assert LinuxSwapReader.decode_x86_64_swap_pte_candidates(0) == []
    assert LinuxSwapReader.decode_x86_64_swap_pte_candidates(0x101) == []

    # Uninverted swap PTE for page 3, type 0
    uninv = (3 << 6) | (0 << 1)
    assert (0, 3) in LinuxSwapReader.decode_x86_64_swap_pte_candidates(uninv)

    # L1TF bit-inverted PTE across 46-bit physical address mask (bit 0 remains 0)
    l1tf_pte_46 = ((~uninv) & ((1 << 46) - 1)) & ~1
    cands = LinuxSwapReader.decode_x86_64_swap_pte_candidates(l1tf_pte_46)
    assert (0, 3) in cands

    # End-to-end resolution via X86_64TranslationBackend using L1TF-inverted PTE
    buf = bytearray(64 * 1024)
    struct.pack_into("<Q", buf, 0x1000 + 0x111 * 8, 0x2000 | 1)
    struct.pack_into("<Q", buf, 0x2000, 0x3000 | 1)
    struct.pack_into("<Q", buf, 0x3000, 0x4000 | 1)
    struct.pack_into("<Q", buf, 0x4000 + 3 * 8, l1tf_pte_46)

    swap_path = dump_path("mock_linux_swap.bin")
    backend = X86_64TranslationBackend()
    backend.initialize(io.BytesIO(bytes(buf)), swap_path=str(swap_path))
    try:
        data = backend.read_virtual("0x1000", 0xFFFF888000003000, 20)
        assert data == b"SWAP_DISK_PAGE_3_OK!"
    finally:
        backend.close()


@pytest.mark.parametrize("phys_bits", [46, 39, 48, 52])
def test_l1tf_swap_pte_candidates_across_all_phys_widths(phys_bits: int) -> None:
    """Verify L1TF bit-inverted swap PTE decoding across 46/39/48/52-bit physical masks."""
    uninv = (3 << 6) | (1 << 1)
    l1tf_pte = ((~uninv) & ((1 << phys_bits) - 1)) & ~1
    cands = LinuxSwapReader.decode_x86_64_swap_pte_candidates(l1tf_pte)
    assert (1, 3) in cands

    # Also test SWP_OFFSET_FIRST_BIT=9 encoding: type in [63:59], offset in [phys_bits-1:9]
    swp_first_bit_pte = (~((2 << 59) | (3 << 9))) & ((1 << 64) - 1) & ~1
    cands_b = LinuxSwapReader.decode_x86_64_swap_pte_candidates(swp_first_bit_pte)
    assert (2, 3) in cands_b
