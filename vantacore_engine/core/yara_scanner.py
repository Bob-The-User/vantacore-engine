"""Safe resource-bounded YARA rule compiler and chunked memory scanner."""

import dataclasses
import logging
import math
import os
from pathlib import Path
import stat
import time
from typing import Any, BinaryIO, Optional

import yara

logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class YaraResourceLimits:
    """Resource and safety caps enforced by ``SafeYaraScanner``."""

    max_rule_file_bytes: int = 1048576
    max_rule_files: int = 500
    max_total_source_bytes: int = 16 * 1024 * 1024
    max_rules_total: int = 500
    timeout_seconds: int = 30
    max_matches_per_rule: int = 1000
    max_total_matches: int = 10000
    chunk_size: int = 4194304
    chunk_overlap: int = 4096
    fast_mode: bool = False


class YaraCompileError(RuntimeError):
    """Raised when YARA rules fail pre-validation or compilation."""


class YaraLimitError(RuntimeError):
    """Raised when YARA rules exceed configured size or rule-count limits."""


class SafeYaraScanner:
    """Resource-bounded YARA compiler and streaming dump scanner."""

    def __init__(
        self,
        rules_path: str | Path,
        limits: Optional[YaraResourceLimits] = None,
    ) -> None:
        """Validate, load, and compile YARA rules without file includes or symlinks.

        Args:
            rules_path: Path to a single ``.yar``/``.yara`` file or directory of rules.
            limits: Optional ``YaraResourceLimits`` configuration.

        Raises:
            YaraCompileError: If path is missing, symlinked, non-regular, empty, or invalid syntax.
            YaraLimitError: If any rule file exceeds size cap or total rules exceed cap.

        """
        self._limits = limits or YaraResourceLimits()
        self.last_chunks_scanned: int = 0

        yara.set_config(
            stack_size=16384,
            max_strings_per_rule=1000,
            max_match_data=256,
        )

        root = Path(rules_path)
        if os.path.islink(root) or not root.exists():
            raise YaraCompileError(f"Invalid or symlinked YARA rules path: {rules_path}")

        root_stat = os.lstat(root)
        rule_files: list[Path] = []
        if stat.S_ISDIR(root_stat.st_mode):
            for child in sorted(root.iterdir()):
                if child.suffix.lower() not in (".yar", ".yara"):
                    continue
                if os.path.islink(child) or not stat.S_ISREG(os.lstat(child).st_mode):
                    raise YaraCompileError(f"Refusing symlink or non-regular rule file: {child}")
                rule_files.append(child)
        elif stat.S_ISREG(root_stat.st_mode):
            rule_files.append(root)
        else:
            raise YaraCompileError(f"YARA rules path is not a regular file or directory: {rules_path}")

        if not rule_files:
            raise YaraCompileError(f"No YARA rule files found at: {rules_path}")

        if len(rule_files) > self._limits.max_rule_files:
            raise YaraLimitError(
                f"YARA rule file count {len(rule_files)} exceeds max_rule_files {self._limits.max_rule_files}"
            )

        total_source_bytes = 0
        validated_files: list[Path] = []
        for fpath in rule_files:
            fst = os.lstat(fpath)
            if not stat.S_ISREG(fst.st_mode):
                raise YaraCompileError(f"Refusing non-regular rule file: {fpath}")
            if fst.st_size > self._limits.max_rule_file_bytes:
                raise YaraLimitError(
                    f"YARA rule file {fpath.name} exceeds max size ({fst.st_size} > {self._limits.max_rule_file_bytes})"
                )
            total_source_bytes += fst.st_size
            if total_source_bytes > self._limits.max_total_source_bytes:
                raise YaraLimitError(
                    f"Total YARA rule source size {total_source_bytes} exceeds max_total_source_bytes {self._limits.max_total_source_bytes}"
                )
            validated_files.append(fpath)

        sources: dict[str, str] = {}
        for idx, fpath in enumerate(validated_files):
            sources[f"ns_{idx}_{fpath.stem}"] = fpath.read_text(encoding="utf-8", errors="replace")

        try:
            self._rules = yara.compile(sources=sources, includes=False)
        except (yara.SyntaxError, yara.Error) as exc:
            raise YaraCompileError(f"YARA rule compilation failed: {exc}") from exc

        self._rules_loaded = sum(1 for _ in self._rules)
        if self._rules_loaded > self._limits.max_rules_total:
            raise YaraLimitError(
                f"Loaded YARA rule count {self._rules_loaded} exceeds max_rules_total {self._limits.max_rules_total}"
            )

    def scan_dump(self, dump_handle: BinaryIO, file_size: int) -> dict[str, Any]:
        """Stream a memory dump in overlapping chunks and match compiled YARA rules.

        Args:
            dump_handle: Open binary memory dump file handle.
            file_size: Total size of memory dump in bytes.

        Returns:
            Dictionary with ``yara_matches`` list and ``yara_status`` metadata.

        """
        matches_list: list[dict[str, Any]] = []
        seen_matches: set[tuple[str, str, int]] = set()
        per_rule_counts: dict[str, int] = {}
        timed_out = False
        truncated = False
        chunks_scanned = 0
        self.last_chunks_scanned = 0

        if file_size <= 0:
            return {
                "yara_matches": matches_list,
                "yara_status": {
                    "rules_loaded": self._rules_loaded,
                    "match_count": 0,
                    "timed_out": False,
                    "truncated": False,
                },
            }

        deadline = time.monotonic() + self._limits.timeout_seconds
        chunk_size = max(1, self._limits.chunk_size)
        overlap = max(0, min(self._limits.chunk_overlap, chunk_size - 1))
        offset = 0

        while offset < file_size:
            if time.monotonic() >= deadline:
                timed_out = True
                logger.warning("SafeYaraScanner: timeout reached at offset 0x%x", offset)
                break
            if len(matches_list) >= self._limits.max_total_matches:
                truncated = True
                break

            dump_handle.seek(offset)
            chunk = dump_handle.read(chunk_size)
            if not chunk:
                break
            chunks_scanned += 1

            remaining_secs = max(1, int(math.ceil(deadline - time.monotonic())))
            cb_state = {"count": len(matches_list), "aborted": False}

            def _on_rule(data: dict[str, Any]) -> int:
                if data.get("matches"):
                    strings = data.get("strings", [])
                    if strings:
                        added = sum(min(len(sm.instances), 32) for sm in strings)
                    else:
                        added = 1
                    cb_state["count"] += added
                    if cb_state["count"] >= self._limits.max_total_matches:
                        cb_state["aborted"] = True
                        return yara.CALLBACK_ABORT
                return yara.CALLBACK_CONTINUE

            try:
                chunk_matches = self._rules.match(
                    data=chunk,
                    timeout=remaining_secs,
                    fast=self._limits.fast_mode,
                    callback=_on_rule,
                    which_callbacks=yara.CALLBACK_MATCHES,
                )
            except yara.TimeoutError:
                timed_out = True
                logger.warning("SafeYaraScanner: YARA match timed out at offset 0x%x", offset)
                break
            except yara.Error as exc:
                logger.warning("SafeYaraScanner: YARA error at offset 0x%x: %s", offset, exc)
                break

            if cb_state["aborted"]:
                truncated = True

            for m in chunk_matches:
                if len(matches_list) >= self._limits.max_total_matches:
                    truncated = True
                    break

                rule_count = per_rule_counts.get(m.rule, 0)
                if rule_count >= self._limits.max_matches_per_rule:
                    truncated = True
                    continue

                if m.strings:
                    for sm in m.strings:
                        for inst in sm.instances[:32]:
                            if len(matches_list) >= self._limits.max_total_matches:
                                truncated = True
                                break
                            if per_rule_counts.get(m.rule, 0) >= self._limits.max_matches_per_rule:
                                truncated = True
                                break
                            global_off = offset + inst.offset
                            dedup_key = (m.rule, sm.identifier, global_off)
                            if dedup_key in seen_matches:
                                continue
                            seen_matches.add(dedup_key)
                            per_rule_counts[m.rule] = per_rule_counts.get(m.rule, 0) + 1
                            matches_list.append(
                                {
                                    "rule": m.rule,
                                    "namespace": m.namespace,
                                    "tags": list(m.tags),
                                    "identifier": sm.identifier,
                                    "offset": global_off,
                                    "matched_length": inst.matched_length,
                                }
                            )
                else:
                    dedup_key = (m.rule, "", offset)
                    if dedup_key not in seen_matches:
                        seen_matches.add(dedup_key)
                        per_rule_counts[m.rule] = per_rule_counts.get(m.rule, 0) + 1
                        matches_list.append(
                            {
                                "rule": m.rule,
                                "namespace": m.namespace,
                                "tags": list(m.tags),
                                "identifier": "",
                                "offset": offset,
                                "matched_length": 0,
                            }
                        )

            if truncated or len(matches_list) >= self._limits.max_total_matches:
                truncated = True
                break

            if len(chunk) == chunk_size and overlap > 0 and offset + len(chunk) < file_size:
                offset += len(chunk) - overlap
            else:
                offset += len(chunk)

        self.last_chunks_scanned = chunks_scanned
        return {
            "yara_matches": matches_list,
            "yara_status": {
                "rules_loaded": self._rules_loaded,
                "match_count": len(matches_list),
                "timed_out": timed_out,
                "truncated": truncated,
            },
        }
