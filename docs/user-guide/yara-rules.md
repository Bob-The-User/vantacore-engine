# Safe YARA Rule Scanning

VantaCore Engine includes a resource-bounded YARA scanner (`SafeYaraScanner` and `generic/yara`) designed to scan untrusted memory dumps without risking denial-of-service, arbitrary file inclusion, or raw secret leakage.

## Security & Resource Model

Every YARA compilation and scan enforces `YaraResourceLimits`:

- **No File Includes (`includes=False`)**: External `include` directives are disabled at compile time to prevent arbitrary local file disclosure.
- **Regular File Enforcement**: Rule paths and directory children are checked with `os.lstat` / `stat.S_ISREG`; symlinks, FIFOs, and device files are rejected with `YaraCompileError`.
- **Size & Rule-Count Caps**: Individual rule files are capped at `1 MB` (`1,048,576` bytes) and total compiled rules are capped at `500` (`YaraLimitError`).
- **Chunked Streaming & Match Caps**: Memory dumps are streamed in `4 MB` chunks with `4 KB` overlap (`(rule, identifier, global_offset)` deduplication across chunk boundaries). Wildcard rule bombs trigger `yara.CALLBACK_ABORT` once `max_total_matches` (`10,000`) is reached.
- **Zero Raw Match Logging**: Matched byte payloads (`matched_data`) are never stored in JSON output or emitted to logs; only rule metadata, identifier, offset, and matched length are recorded.

## CLI Options

| Flag | Default | Description |
|---|---|---|
| `--yara-rules PATH` | `None` | Path to a `.yar`/`.yara` file or directory of rule files |
| `--yara-timeout SECS` | `30` | Maximum cumulative YARA scan budget in seconds |

## Example

```bash
vantacore scan /evidence/memory.bin --yara-rules /rules/malware.yar --yara-timeout 20 --json
```
