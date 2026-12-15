"""CLI entry point and command implementation for VantaCore Engine."""

import argparse
from collections import deque
import hashlib
import importlib
import inspect
import json
import os
from pathlib import Path
import pkgutil
import sys
from typing import Any, Optional
from rich.console import Console
from rich.table import Table

from vantacore_engine import __version__
from vantacore_engine.core.audit import ForensicAuditTrail
from vantacore_engine.core.backends.appliances.generic_flat import GenericFlatDetector
from vantacore_engine.core.backends.appliances.registry import PlatformDetectorRegistry
from vantacore_engine.core.backends.detector import ArchitectureDetector
from vantacore_engine.core.entropy import EncryptedMemoryDetector
from vantacore_engine.core.yara_scanner import (
    SafeYaraScanner,
    YaraCompileError,
    YaraLimitError,
    YaraResourceLimits,
)
from vantacore_engine.utils.validation import InputValidator
import vantacore_engine.extractors as _extractors_pkg
from vantacore_engine.extractors.base import BaseExtractor, ExtractorDAGExecutor


def _discover_extractors(
    include_secrets: bool = False,
    yara_rules: Optional[str] = None,
    yara_timeout: int = 30,
) -> list[BaseExtractor]:
    """Walk vantacore_engine.extractors package and instantiate all BaseExtractor subclasses.

    Note that ``generic/yara`` (``YaraExtractor``) is intentionally opt-in and
    only instantiated when ``yara_rules`` is provided, preserving deterministic
    ``hops_consumed`` guarantees on standard scans.

    Args:
        include_secrets: Whether to configure extractors with secrets extraction enabled.
        yara_rules: Optional path to YARA rule file or directory.
        yara_timeout: Timeout in seconds for YARA scanning.

    Returns:
        List of instantiated BaseExtractor instances.

    """
    extractors: list[BaseExtractor] = []
    prefix = _extractors_pkg.__name__ + "."
    for _, modname, ispkg in pkgutil.walk_packages(_extractors_pkg.__path__, prefix):
        if not ispkg:
            try:
                mod = importlib.import_module(modname)
                for _, obj in inspect.getmembers(mod, inspect.isclass):
                    if (
                        issubclass(obj, BaseExtractor)
                        and obj is not BaseExtractor
                        and obj.__module__ == mod.__name__
                        and hasattr(obj, "name")
                        and obj.name
                    ):
                        sig = inspect.signature(obj.__init__)
                        kwargs: dict[str, Any] = {}
                        if "include_secrets" in sig.parameters:
                            kwargs["include_secrets"] = include_secrets
                        if "rules_path" in sig.parameters:
                            if yara_rules is None:
                                continue
                            kwargs["rules_path"] = yara_rules
                        if "timeout_seconds" in sig.parameters:
                            kwargs["timeout_seconds"] = yara_timeout
                        ext = obj(**kwargs)
                        extractors.append(ext)
            except Exception:
                continue
    return extractors


def _cmd_version(args: argparse.Namespace) -> None:
    """Print version information and exit.

    Args:
        args: Command-line arguments from argparse.

    """
    print(f"vantacore-engine {__version__}")
    print(f"Python {sys.version}")
    sys.exit(0)


def _cmd_scan(args: argparse.Namespace) -> None:
    """Execute end-to-end memory dump analysis and extraction workflow.

    Args:
        args: Command-line arguments from argparse.

    """
    if not hasattr(args, "dump") or not args.dump:
        print("Error: Path to memory dump file is required for scan.", file=sys.stderr)
        sys.exit(1)

    yara_rules = getattr(args, "yara_rules", None)
    yara_timeout = getattr(args, "yara_timeout", 30)
    include_secrets = getattr(args, "include_secrets", False)
    platform_override = getattr(args, "platform", None)
    extractors_arg = getattr(args, "extractors", None)
    skip_extractors_arg = getattr(args, "skip_extractors", None)

    registry = PlatformDetectorRegistry()
    if platform_override is not None:
        valid_platforms = sorted(set(registry.list_registered()))
        if platform_override not in valid_platforms:
            print(
                f"Error: Unknown platform '{platform_override}'. Valid options: {', '.join(valid_platforms)}",
                file=sys.stderr,
            )
            sys.exit(1)

    all_extractors = _discover_extractors(
        include_secrets=include_secrets,
        yara_rules=yara_rules,
        yara_timeout=yara_timeout,
    )
    extractor_map = {e.name: e for e in all_extractors}
    skip_set = (
        {s.strip() for s in skip_extractors_arg.split(",") if s.strip()}
        if skip_extractors_arg
        else set()
    )

    if extractors_arg is not None:
        requested = [s.strip() for s in extractors_arg.split(",") if s.strip()]
        unknown = [name for name in requested if name not in extractor_map]
        if not requested or unknown:
            valid_ext = ", ".join(sorted(extractor_map))
            print(
                f"Error: Unknown extractor(s): {', '.join(unknown or ['<empty>'])}. Valid options: {valid_ext}",
                file=sys.stderr,
            )
            sys.exit(1)
        selected_names: set[str] = set()
        dep_queue: deque[str] = deque(requested)
        while dep_queue:
            cur = dep_queue.popleft()
            if cur in selected_names or cur in skip_set:
                continue
            selected_names.add(cur)
            ext_obj = extractor_map.get(cur)
            if ext_obj is not None:
                for dep in ext_obj.dependencies:
                    if dep not in selected_names and dep not in skip_set:
                        dep_queue.append(dep)
        selected_extractors = [
            e for e in all_extractors if e.name in selected_names and e.name not in skip_set
        ]
    else:
        selected_extractors = [e for e in all_extractors if e.name not in skip_set]

    try:
        fh = open(args.dump, "rb")
    except (FileNotFoundError, PermissionError, OSError) as err:
        print(f"Error opening dump file: {err}", file=sys.stderr)
        sys.exit(1)

    if yara_rules is not None:
        try:
            SafeYaraScanner(yara_rules, YaraResourceLimits(timeout_seconds=yara_timeout))
        except (YaraCompileError, YaraLimitError) as err:
            fh.close()
            print(f"Error loading YARA rules: {err}", file=sys.stderr)
            sys.exit(1)

    audit: ForensicAuditTrail | None = None
    backend = None
    try:
        file_size = os.path.getsize(args.dump)

        # Compute SHA-256 in 4MB chunks
        h = hashlib.sha256()
        fh.seek(0)
        while chunk := fh.read(4 * 1024 * 1024):
            h.update(chunk)
        sha256 = h.hexdigest()
        fh.seek(0)

        enc = EncryptedMemoryDetector().detect(fh, file_size)
        if enc["likely_encrypted"]:
            print(
                f"WARNING: Dump shows high entropy ({enc['confidence']:.2f}). Memory may be encrypted.",
                file=sys.stderr,
            )

        if platform_override is not None:
            platform_name = platform_override
            confidence = 1.0
        else:
            fh.seek(0)
            detector = registry.detect(fh, file_size)

            if detector is None:
                detector = GenericFlatDetector()
                confidence = 0.1
            else:
                fh.seek(0)
                confidence = detector.detect(fh, file_size)

            platform_name = detector.platform_name()

        arch_detector = ArchitectureDetector()
        fh.seek(0)
        force_pml5 = getattr(args, "force_pml5", False)
        swap_path = getattr(args, "pagefile_path", None) or getattr(args, "swap_path", None)
        backend = arch_detector.detect(
            fh,
            file_size,
            force_pml5=force_pml5,
            swap_path=swap_path,
        )
        arch_name = backend.get_architecture_name()

        output_dir = (
            Path(args.output_dir)
            if getattr(args, "output_dir", None)
            else Path(f"./vantacore_output_{sha256[:8]}")
        )
        output_dir.mkdir(parents=True, exist_ok=True)

        audit_path = output_dir / "vantacore_audit.jsonl"
        audit = ForensicAuditTrail(audit_path, sha256)
        audit.record(
            ForensicAuditTrail.DUMP_INGESTED,
            file_path=args.dump,
            file_size=file_size,
            platform=platform_name,
            architecture=arch_name,
        )

        dag_executor = ExtractorDAGExecutor(selected_extractors, platform_name)

        raw_timeout = getattr(args, "timeout", None)
        timeout_seconds: Optional[float] = (
            float(raw_timeout) if raw_timeout is not None and float(raw_timeout) > 0 else None
        )

        def _stderr_progress(name: str, idx: int, total: int, status: str) -> None:
            if status == "starting":
                print(f"[{idx}/{total}] Running {name}...", file=sys.stderr)
            elif status in ("failed", "skipped"):
                print(f"[{idx}/{total}] {status.capitalize()} {name}", file=sys.stderr)

        fh.seek(0)
        result = dag_executor.execute(
            backend,
            fh,
            output_dir,
            timeout_seconds=timeout_seconds,
            progress_callback=_stderr_progress,
        )

        audit.record(
            ForensicAuditTrail.SCAN_COMPLETED,
            scan_status=result.get("scan_status", {}),
        )

        output_json_path = output_dir / "vantacore_output.json"
        with open(output_json_path, "w", encoding="utf-8") as out_f:
            json.dump(result, out_f, indent=2)

    finally:
        if backend is not None:
            backend.close()
        if audit is not None:
            audit.close()
        fh.close()

    if getattr(args, "json_output", False):
        print(json.dumps(result, indent=2))
    else:
        console = Console()
        table = Table(title="VantaCore Scan Complete")
        table.add_column("Field", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_row("Dump file", args.dump)
        table.add_row("SHA-256", sha256)
        table.add_row("Platform", f"{platform_name} (confidence: {confidence:.2f})")
        table.add_row("Architecture", arch_name)
        scan_status = result.get("scan_status", {})
        table.add_row("Scan status", str(scan_status.get("overall", "UNKNOWN")))
        table.add_row(
            "Extractors succeeded", str(len(scan_status.get("extractors_succeeded", [])))
        )
        table.add_row("Extractors failed", str(len(scan_status.get("extractors_failed", []))))
        table.add_row("Output directory", str(output_dir))
        table.add_row("Audit trail", str(output_dir / "vantacore_audit.jsonl"))
        console.print(table)

    sys.exit(0)


def _cmd_detect(args: argparse.Namespace) -> None:
    """Detect network appliances and architecture of a memory dump.

    Args:
        args: Command-line arguments from argparse.

    """
    if not hasattr(args, "dump") or not args.dump:
        print("Error: Path to memory dump file is required for detect.", file=sys.stderr)
        sys.exit(1)

    try:
        fh = open(args.dump, "rb")
    except (FileNotFoundError, PermissionError, OSError) as err:
        print(f"Error opening dump file: {err}", file=sys.stderr)
        sys.exit(1)

    backend = None
    try:
        file_size = os.path.getsize(args.dump)
        enc = EncryptedMemoryDetector().detect(fh, file_size)
        if enc["likely_encrypted"]:
            print(
                f"WARNING: Dump shows high entropy ({enc['confidence']:.2f}). Memory may be encrypted.",
                file=sys.stderr,
            )

        registry = PlatformDetectorRegistry()
        detector = registry.detect(fh, file_size)

        if detector is None:
            detector = GenericFlatDetector()
            confidence = 0.1
        else:
            fh.seek(0)
            confidence = detector.detect(fh, file_size)

        arch_detector = ArchitectureDetector()
        fh.seek(0)
        backend = arch_detector.detect(fh, file_size)
        arch_name = backend.get_architecture_name()
    finally:
        if backend is not None:
            backend.close()
        fh.close()

    result = {
        "platform_name": detector.platform_name(),
        "confidence": round(confidence, 3),
        "translation_backend": arch_name,
        "extractor_paths": detector.get_compatible_extractor_paths(),
        "platform_metadata": detector.get_platform_metadata(),
        "encrypted": enc["likely_encrypted"],
    }

    if args.json_output:
        print(json.dumps(result, indent=2))
    else:
        console = Console()
        table = Table(title="VantaCore Memory Dump Detection")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_row("Platform Name", result["platform_name"])
        table.add_row("Confidence Score", str(result["confidence"]))
        table.add_row("Translation Backend", result["translation_backend"])
        table.add_row("Extractor Paths", ", ".join(result["extractor_paths"]))
        table.add_row("Likely Encrypted", str(result["encrypted"]))
        console.print(table)

    sys.exit(0)


def _cmd_verify(args: argparse.Namespace) -> None:
    """Verify memory dump integrity, headers, platform, and architecture.

    Args:
        args: Command-line arguments from argparse.

    """
    if not hasattr(args, "dump") or not args.dump:
        print("Error: Path to memory dump file is required for verify.", file=sys.stderr)
        sys.exit(1)

    try:
        fh = open(args.dump, "rb")
    except (FileNotFoundError, PermissionError, OSError) as err:
        print(f"Error opening dump file: {err}", file=sys.stderr)
        sys.exit(1)

    backend = None
    try:
        file_size = os.path.getsize(args.dump)

        # Compute SHA-256 in 4MB chunks
        h = hashlib.sha256()
        fh.seek(0)
        while chunk := fh.read(4 * 1024 * 1024):
            h.update(chunk)
        sha256 = h.hexdigest()

        elf_valid = False
        try:
            fh.seek(0)
            hdr_bytes = fh.read(64)
            if hdr_bytes[:4] == b"\x7fELF":
                InputValidator.validate_elf_header(hdr_bytes)
                elf_valid = True
        except Exception:
            elf_valid = False

        fh.seek(0)
        enc = EncryptedMemoryDetector().detect(fh, file_size)

        fh.seek(0)
        registry = PlatformDetectorRegistry()
        detector = registry.detect(fh, file_size)
        if detector is None:
            detector = GenericFlatDetector()
            confidence = 0.1
        else:
            fh.seek(0)
            confidence = detector.detect(fh, file_size)
        platform_name = detector.platform_name()

        fh.seek(0)
        arch_detector = ArchitectureDetector()
        backend = arch_detector.detect(fh, file_size)
        arch_name = backend.get_architecture_name()

    finally:
        if backend is not None:
            backend.close()
        fh.close()

    result: dict[str, Any] = {
        "sha256": sha256,
        "file_size": file_size,
        "elf_valid": elf_valid,
        "platform": platform_name,
        "confidence": round(confidence, 3),
        "architecture": arch_name,
        "encrypted": enc["likely_encrypted"],
    }

    audit_log = getattr(args, "audit_log", None)
    chain_result: dict[str, Any] | None = None
    if audit_log is not None:
        chain_result = ForensicAuditTrail.verify_chain(audit_log, sha256)
        result["audit_chain"] = chain_result

    if getattr(args, "json_output", False):
        print(json.dumps(result, indent=2))
    else:
        console = Console()
        table = Table(title="VantaCore Memory Dump Verification")
        table.add_column("Property", style="cyan")
        table.add_column("Value", style="magenta")
        table.add_row("SHA-256", sha256)
        table.add_row("File Size", f"{file_size} bytes")
        table.add_row("ELF Header Valid", str(elf_valid))
        table.add_row("Platform", f"{platform_name} (confidence: {confidence:.2f})")
        table.add_row("Architecture", arch_name)
        table.add_row("Likely Encrypted", str(enc["likely_encrypted"]))
        if chain_result is not None:
            if chain_result["valid"]:
                status_text = f"VALID ({chain_result['records_verified']} records)"
            else:
                status_text = (
                    f"INVALID (line {chain_result['first_invalid_line']}: {chain_result['error']})"
                )
            table.add_row("Audit Chain", status_text)
        console.print(table)

    if chain_result is not None and not chain_result["valid"]:
        sys.exit(1)
    sys.exit(0)


def main() -> None:
    """CLI entry point for VantaCore Engine."""
    parser = argparse.ArgumentParser(description="VantaCore Engine CLI")
    subparsers = parser.add_subparsers(dest="command", help="Subcommand to execute")

    version_parser = subparsers.add_parser("version", help="Print version info")
    version_parser.set_defaults(func=_cmd_version)

    scan_parser = subparsers.add_parser("scan", help="Scan a memory image")
    scan_parser.add_argument("dump", nargs="?", default=None, help="Path to memory dump file")
    scan_parser.add_argument(
        "--output-dir", default=None, dest="output_dir", help="Output directory for scan artifacts"
    )
    scan_parser.add_argument(
        "--json", action="store_true", dest="json_output", help="Output as JSON"
    )
    scan_parser.add_argument(
        "--include-secrets",
        action="store_true",
        dest="include_secrets",
        help="Include extracted secrets in plaintext",
    )
    scan_parser.add_argument(
        "--force-pml5",
        action="store_true",
        dest="force_pml5",
        help="Force 5-level PML5 paging (override heuristic detection)",
    )
    scan_parser.add_argument(
        "--swap-path",
        default=None,
        dest="swap_path",
        help="Optional path to a Linux swap image for swapped-out page resolution",
    )
    scan_parser.add_argument(
        "--pagefile-path",
        default=None,
        dest="pagefile_path",
        help="Optional path to a Windows pagefile.sys image for paged-out page resolution",
    )
    scan_parser.add_argument(
        "--yara-rules",
        default=None,
        dest="yara_rules",
        help="Optional path to YARA rule file or directory of .yar/.yara files",
    )
    scan_parser.add_argument(
        "--yara-timeout",
        type=int,
        default=30,
        dest="yara_timeout",
        help="Timeout in seconds for YARA scanning (default: 30)",
    )
    scan_parser.add_argument("--workers", type=int, default=None, help="Number of worker processes")
    scan_parser.add_argument("--timeout", type=float, default=3600, help="Scan timeout in seconds")
    scan_parser.add_argument(
        "--platform",
        default=None,
        dest="platform",
        help="Override auto-detected platform name",
    )
    scan_parser.add_argument(
        "--extractors",
        default=None,
        dest="extractors",
        help="Comma-separated allowlist of extractor names to run (dependencies auto-included)",
    )
    scan_parser.add_argument(
        "--skip-extractors",
        default=None,
        dest="skip_extractors",
        help="Comma-separated denylist of extractor names to skip",
    )
    scan_parser.set_defaults(func=_cmd_scan)

    detect_parser = subparsers.add_parser("detect", help="Detect network appliances")
    detect_parser.add_argument("dump", nargs="?", default=None, help="Path to memory dump file")
    detect_parser.add_argument(
        "--json", action="store_true", dest="json_output", help="Output as JSON"
    )
    detect_parser.set_defaults(func=_cmd_detect)

    verify_parser = subparsers.add_parser("verify", help="Verify memory dump integrity")
    verify_parser.add_argument("dump", nargs="?", default=None, help="Path to memory dump file")
    verify_parser.add_argument(
        "--audit-log",
        default=None,
        dest="audit_log",
        help="Optional path to vantacore_audit.jsonl to verify HMAC chain",
    )
    verify_parser.add_argument(
        "--json", action="store_true", dest="json_output", help="Output as JSON"
    )
    verify_parser.set_defaults(func=_cmd_verify)

    args = parser.parse_args()

    if hasattr(args, "func"):
        args.func(args)
    else:
        parser.print_help()
        sys.exit(0)
