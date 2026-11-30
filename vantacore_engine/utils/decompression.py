"""GPL-safe decompression utilities for compressed memory pages and segments."""

import ctypes
import ctypes.util
import io
import logging
from typing import Optional

import lz4.block
import lz4.frame
import zstandard as zstd

logger = logging.getLogger(__name__)

_MAX_ALLOWED_OUTPUT_SIZE = 64 * 1024 * 1024  # 64 MB hard bomb cap
_lzo_fn_cache: Optional[ctypes._CFuncPtr] = None


class DecompressionError(RuntimeError):
    """Raised when decompression fails, input is invalid, or output exceeds bounds."""


class LZOUnavailableError(DecompressionError):
    """Raised when system liblzo2 shared library cannot be loaded."""


def _validate_inputs(data: bytes, max_output_size: int) -> None:
    """Validate compressed buffer and output size limits.

    Args:
        data: Compressed input bytes.
        max_output_size: Maximum permitted decompressed byte size.

    Raises:
        DecompressionError: If input is empty or max_output_size is out of bounds.

    """
    if not data:
        raise DecompressionError("Compressed input buffer is empty")
    if max_output_size <= 0 or max_output_size > _MAX_ALLOWED_OUTPUT_SIZE:
        raise DecompressionError(
            f"max_output_size={max_output_size} out of bounds (1..{_MAX_ALLOWED_OUTPUT_SIZE})"
        )


def _get_lzo_decompress_fn() -> ctypes._CFuncPtr:
    """Lazily resolve and bind lzo1x_decompress_safe from system liblzo2.

    Uses LP64-correct ``ctypes.c_size_t`` for ``lzo_uint`` / ``lzo_uintp``
    and ``ctypes.POINTER(ctypes.c_ubyte)`` for binary-safe buffers.

    Returns:
        Bound ctypes function pointer for ``lzo1x_decompress_safe``.

    Raises:
        LZOUnavailableError: If liblzo2 cannot be located or loaded.

    """
    global _lzo_fn_cache
    if _lzo_fn_cache is not None:
        return _lzo_fn_cache

    candidates: list[str] = []
    found = ctypes.util.find_library("lzo2")
    if found:
        candidates.append(found)
    for soname in ("liblzo2.so.2", "liblzo2.so"):
        if soname not in candidates:
            candidates.append(soname)

    lib = None
    for candidate in candidates:
        try:
            lib = ctypes.CDLL(candidate)
            break
        except OSError:
            continue

    if lib is None:
        raise LZOUnavailableError("System liblzo2 shared library not found")

    try:
        fn = lib.lzo1x_decompress_safe
    except AttributeError as exc:
        raise LZOUnavailableError("lzo1x_decompress_safe symbol missing in liblzo2") from exc

    fn.argtypes = [
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_void_p,
    ]
    fn.restype = ctypes.c_int
    _lzo_fn_cache = fn
    return fn


def decompress_lz4(data: bytes, max_output_size: int = 16 * 1024 * 1024) -> bytes:
    """Decompress LZ4 frame formatted data with incremental bomb protection.

    Args:
        data: Compressed LZ4 frame byte string.
        max_output_size: Maximum permitted output size in bytes.

    Returns:
        Decompressed byte string.

    Raises:
        DecompressionError: If decompression fails or output exceeds max_output_size.

    """
    _validate_inputs(data, max_output_size)
    try:
        decompressor = lz4.frame.LZ4FrameDecompressor()
        out = decompressor.decompress(data, max_length=max_output_size + 1)
    except Exception as exc:
        raise DecompressionError(f"LZ4 frame decompression failed: {exc}") from exc

    if len(out) > max_output_size:
        raise DecompressionError(
            f"LZ4 frame output exceeded max_output_size ({max_output_size} bytes)"
        )
    if not decompressor.eof:
        raise DecompressionError("LZ4 frame incomplete or exceeded max_output_size")
    return out


def decompress_lz4_block(
    data: bytes,
    uncompressed_size: int = 4096,
    max_output_size: int = 16 * 1024 * 1024,
) -> bytes:
    """Decompress raw LZ4 block formatted data (e.g., Linux zram pages).

    Args:
        data: Compressed raw LZ4 block bytes.
        uncompressed_size: Expected uncompressed byte length.
        max_output_size: Maximum permitted output size in bytes.

    Returns:
        Decompressed byte string.

    Raises:
        DecompressionError: If size bounds are violated or decompression fails.

    """
    _validate_inputs(data, max_output_size)
    if uncompressed_size <= 0 or uncompressed_size > max_output_size:
        raise DecompressionError(
            f"uncompressed_size={uncompressed_size} invalid for max_output_size={max_output_size}"
        )
    try:
        out = lz4.block.decompress(data, uncompressed_size=uncompressed_size)
    except Exception as exc:
        raise DecompressionError(f"LZ4 block decompression failed: {exc}") from exc

    if len(out) > max_output_size:
        raise DecompressionError(
            f"LZ4 block output exceeded max_output_size ({max_output_size} bytes)"
        )
    return out


def decompress_zstd(data: bytes, max_output_size: int = 16 * 1024 * 1024) -> bytes:
    """Decompress Zstandard formatted data with bounded streaming read.

    Args:
        data: Compressed Zstandard byte string.
        max_output_size: Maximum permitted output size in bytes.

    Returns:
        Decompressed byte string.

    Raises:
        DecompressionError: If decompression fails or output exceeds max_output_size.

    """
    _validate_inputs(data, max_output_size)
    dctx = zstd.ZstdDecompressor()
    try:
        with dctx.stream_reader(io.BytesIO(data)) as reader:
            out = reader.read(max_output_size + 1)
    except Exception as exc:
        raise DecompressionError(f"Zstandard decompression failed: {exc}") from exc

    if len(out) > max_output_size:
        raise DecompressionError(
            f"Zstandard output exceeded max_output_size ({max_output_size} bytes)"
        )
    return out


def decompress_lzo(data: bytes, max_output_size: int = 4096) -> bytes:
    """Decompress LZO1X formatted data via system liblzo2 safe ctypes binding.

    Args:
        data: Compressed LZO1X byte string.
        max_output_size: Maximum permitted output size in bytes.

    Returns:
        Decompressed byte string.

    Raises:
        LZOUnavailableError: If system liblzo2 is unavailable.
        DecompressionError: If decompression fails or output exceeds max_output_size.

    """
    _validate_inputs(data, max_output_size)
    fn = _get_lzo_decompress_fn()

    src_len = len(data)
    src_buf = (ctypes.c_ubyte * src_len).from_buffer_copy(data)
    dst_buf = (ctypes.c_ubyte * max_output_size)()
    dst_len = ctypes.c_size_t(max_output_size)

    rc = fn(src_buf, ctypes.c_size_t(src_len), dst_buf, ctypes.byref(dst_len), None)
    if rc != 0 or dst_len.value > max_output_size:
        raise DecompressionError(f"lzo1x_decompress_safe failed: rc={rc}")

    return bytes(dst_buf[: dst_len.value])


def decompress_page(
    data: bytes,
    algorithm: str = "auto",
    page_size: int = 4096,
) -> bytes:
    """Decompress a single compressed memory or swap page.

    Args:
        data: Compressed page bytes.
        algorithm: Compression algorithm (``"lz4"``, ``"lz4_block"``,
            ``"lz4_frame"``, ``"lzo"``, ``"lzo-rle"``, ``"zstd"``, or ``"auto"``).
        page_size: Target page size in bytes (default ``4096``).

    Returns:
        Decompressed page bytes of length ``page_size``.

    Raises:
        DecompressionError: If algorithm is unsupported or decompression fails.

    """
    _validate_inputs(data, page_size)
    algo = algorithm.lower().strip()

    def _run_algo(name: str) -> bytes:
        if name in ("lz4", "lz4_block"):
            return decompress_lz4_block(data, uncompressed_size=page_size, max_output_size=page_size)
        if name == "lz4_frame":
            return decompress_lz4(data, max_output_size=page_size)
        if name in ("lzo", "lzo-rle"):
            return decompress_lzo(data, max_output_size=page_size)
        if name == "zstd":
            return decompress_zstd(data, max_output_size=page_size)
        raise DecompressionError(f"Unsupported compression algorithm: {algorithm}")

    if algo != "auto":
        out = _run_algo(algo)
        if len(out) < page_size:
            return out + b"\x00" * (page_size - len(out))
        return out

    logger.warning(
        "Compressed swap algorithm unknown; trying lz4_block -> lz4_frame -> lzo -> zstd fallback order"
    )
    partial_candidate: Optional[bytes] = None
    for candidate in ("lz4_block", "lz4_frame", "lzo", "zstd"):
        try:
            out = _run_algo(candidate)
        except DecompressionError:
            continue
        if len(out) == page_size:
            return out
        if 1 <= len(out) < page_size and partial_candidate is None:
            partial_candidate = out + b"\x00" * (page_size - len(out))

    if partial_candidate is not None:
        return partial_candidate
    raise DecompressionError("All swap page decompression fallback algorithms failed")
