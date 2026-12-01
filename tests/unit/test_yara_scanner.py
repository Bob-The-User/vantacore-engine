"""Unit tests for SafeYaraScanner and YaraExtractor resource caps and security checks."""

import io
import logging
import os
from pathlib import Path
from typing import Any

import pytest
import yara

from vantacore_engine.core.backends.flat_image import FlatImageBackend
from vantacore_engine.core.yara_scanner import (
    SafeYaraScanner,
    YaraCompileError,
    YaraLimitError,
    YaraResourceLimits,
)
from vantacore_engine.extractors.generic.yara_scan import YaraExtractor


def test_yara_straddle_chunk_boundary_deduplication_and_no_raw_log(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify pattern at 4194300 straddling 4MB chunk boundary deduplicates with zero raw bytes."""
    caplog.set_level(logging.DEBUG)
    rule_file = tmp_path / "straddle.yar"
    rule_file.write_text(
        'rule StraddleTest : forensic {\n'
        '    strings: $s = "VANTACORE_STRADDLE"\n'
        '    condition: $s\n'
        '}\n',
        encoding="utf-8",
    )

    # Place 18-byte pattern at 4194300 (4MB - 4 = 4194300, straddles 4194304 boundary!)
    dump = bytearray(4 * 1024 * 1024 + 4096)
    pattern = b"VANTACORE_STRADDLE"
    dump[4194300 : 4194300 + len(pattern)] = pattern

    scanner = SafeYaraScanner(rule_file)
    res = scanner.scan_dump(io.BytesIO(bytes(dump)), len(dump))
    assert res["yara_status"]["rules_loaded"] == 1
    assert res["yara_status"]["match_count"] == 1
    assert res["yara_status"]["timed_out"] is False
    assert res["yara_status"]["truncated"] is False

    match = res["yara_matches"][0]
    assert match["rule"] == "StraddleTest"
    assert match["tags"] == ["forensic"]
    assert match["identifier"] == "$s"
    assert match["offset"] == 4194300
    assert match["matched_length"] == len(pattern)
    assert "matched_data" not in match
    assert "VANTACORE_STRADDLE" not in caplog.text


def test_yara_security_rejections_include_symlink_size_and_rule_count(
    tmp_path: Path,
) -> None:
    """Verify SafeYaraScanner rejects includes, symlinks, oversized files, and >max_rules_total."""
    # 1. include "/etc/passwd" -> YaraCompileError (includes=False)
    inc_rule = tmp_path / "inc.yar"
    inc_rule.write_text('include "/etc/passwd"\nrule R1 { condition: true }\n', encoding="utf-8")
    with pytest.raises(YaraCompileError):
        SafeYaraScanner(inc_rule)

    # 2. Symlinked rule file -> YaraCompileError
    real_rule = tmp_path / "real.yar"
    real_rule.write_text("rule RealRule { condition: filesize > 0 }\n", encoding="utf-8")
    sym_rule = tmp_path / "sym.yar"
    os.symlink(real_rule, sym_rule)
    with pytest.raises(YaraCompileError):
        SafeYaraScanner(sym_rule)

    # Symlinked child inside rules directory -> YaraCompileError
    rule_dir = tmp_path / "rules_dir"
    rule_dir.mkdir()
    os.symlink(real_rule, rule_dir / "child_sym.yar")
    with pytest.raises(YaraCompileError):
        SafeYaraScanner(rule_dir)

    # 3. Rule file > max_rule_file_bytes (1 MB) -> YaraLimitError
    big_rule = tmp_path / "big.yar"
    big_rule.write_text("// " + ("A" * (1048576 + 100)) + "\nrule Big { condition: true }\n", encoding="utf-8")
    with pytest.raises(YaraLimitError):
        SafeYaraScanner(big_rule)

    # 4. > max_rules_total -> YaraLimitError
    many_rules = tmp_path / "many.yar"
    many_rules.write_text(
        "\n".join(f"rule R{i} {{ condition: filesize > {i} }}" for i in range(12)),
        encoding="utf-8",
    )
    with pytest.raises(YaraLimitError):
        SafeYaraScanner(many_rules, YaraResourceLimits(max_rules_total=5))


def test_yara_wildcard_bomb_callback_abort_and_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify { 00 } wildcard bomb aborts via CALLBACK_ABORT and yara.TimeoutError returns partial."""
    bomb_rule = tmp_path / "bomb.yar"
    bomb_rule.write_text(
        "rule NullBomb { strings: $a = { 00 } condition: $a }\n",
        encoding="utf-8",
    )

    dump = io.BytesIO(b"\x00" * 4096)
    scanner = SafeYaraScanner(bomb_rule, YaraResourceLimits(max_total_matches=25))
    res = scanner.scan_dump(dump, 4096)
    assert res["yara_status"]["truncated"] is True
    assert res["yara_status"]["match_count"] == 25
    assert len(res["yara_matches"]) == 25

    # Condition-only rule + TimeoutError simulation
    cond_rule = tmp_path / "cond.yar"
    cond_rule.write_text("rule AlwaysTrue { condition: filesize > 0 }\n", encoding="utf-8")
    scanner2 = SafeYaraScanner(
        cond_rule,
        YaraResourceLimits(chunk_size=1024, chunk_overlap=0, timeout_seconds=10),
    )

    real_rules = scanner2._rules

    class _TimeoutRulesProxy:
        def __init__(self) -> None:
            self.calls = 0

        def match(self, **kwargs: Any) -> list[Any]:
            self.calls += 1
            if self.calls == 1:
                return real_rules.match(**kwargs)
            raise yara.TimeoutError("simulated timeout")

    monkeypatch.setattr(scanner2, "_rules", _TimeoutRulesProxy())
    res_to = scanner2.scan_dump(io.BytesIO(b"A" * 2048), 2048)
    assert res_to["yara_status"]["timed_out"] is True
    assert res_to["yara_status"]["match_count"] == 1


def test_yara_extractor_noop_and_active_scan(tmp_path: Path) -> None:
    """Verify YaraExtractor is a no-op without rules_path and runs SafeYaraScanner when provided."""
    backend = FlatImageBackend()
    fh = io.BytesIO(b"HELLO_YARA_EXTRACTOR")

    noop = YaraExtractor(rules_path=None)
    assert noop.run(backend, fh, tmp_path) == {}
    assert noop._hop_tracker.hops_consumed == 0

    rule_file = tmp_path / "ext.yar"
    rule_file.write_text(
        'rule Hit { strings: $h = "HELLO_YARA_EXTRACTOR" condition: $h }\n',
        encoding="utf-8",
    )
    active = YaraExtractor(rules_path=str(rule_file), timeout_seconds=15)
    out = active.run(backend, fh, tmp_path)
    assert out["yara_status"]["match_count"] == 1
    assert active._hop_tracker.hops_consumed == 1


@pytest.mark.parametrize(
    "bad_input",
    [
        "nonexistent_dir_or_file.yar",
        "empty_dir",
        "bad_syntax.yar",
    ],
)
def test_yara_scanner_compile_errors_and_per_rule_cap(
    tmp_path: Path, bad_input: str
) -> None:
    """Verify YaraCompileError on missing/empty/syntax errors and per-rule match cap."""
    if bad_input == "empty_dir":
        target = tmp_path / "empty_rules"
        target.mkdir()
    elif bad_input == "bad_syntax.yar":
        target = tmp_path / "bad_syntax.yar"
        target.write_text("rule Broken { condition: ??? }\n", encoding="utf-8")
    else:
        target = tmp_path / bad_input

    with pytest.raises(YaraCompileError):
        SafeYaraScanner(target)

    # Multi-file directory compile + per-rule match cap + empty dump
    rdir = tmp_path / "valid_dir"
    rdir.mkdir()
    (rdir / "a.yar").write_text('rule HitA { strings: $a = "AA" condition: $a }\n', encoding="utf-8")
    scanner = SafeYaraScanner(
        rdir,
        YaraResourceLimits(max_matches_per_rule=2, max_total_matches=100),
    )
    empty_res = scanner.scan_dump(io.BytesIO(b""), 0)
    assert empty_res["yara_status"]["match_count"] == 0

    capped_res = scanner.scan_dump(io.BytesIO(b"AA" * 10), 20)
    assert capped_res["yara_status"]["truncated"] is True
    assert capped_res["yara_status"]["match_count"] == 2
