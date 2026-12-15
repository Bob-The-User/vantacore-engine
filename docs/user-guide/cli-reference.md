# CLI Reference

VantaCore Engine provides a unified command-line interface `vantacore` for memory analysis, appliance detection, integrity verification, and structured data extraction.

## Global Synopsis

```bash
vantacore [--help] <command> [options] [arguments]
```

---

## Commands

### `vantacore scan`

Execute end-to-end memory dump analysis, including appliance detection, architecture translation backend binding, and DAG extractor execution.

#### Synopsis

```bash
vantacore scan <dump> [--output-dir OUTPUT_DIR] [--json] [--include-secrets] [--force-pml5] [--swap-path SWAP_PATH] [--pagefile-path PAGEFILE_PATH] [--yara-rules YARA_RULES] [--yara-timeout YARA_TIMEOUT] [--platform PLATFORM] [--extractors EXTRACTORS] [--skip-extractors SKIP_EXTRACTORS] [--workers WORKERS] [--timeout TIMEOUT]
```

#### Options

| Option | Type | Default | Description |
|---|---|---|---|
| `<dump>` | Positional | Required | Path to raw memory dump or ELF core file. |
| `--output-dir` | Path | `./vantacore_output_<hash>` | Directory where extraction artifacts and audit logs will be written. |
| `--json` | Flag | `False` | Output extraction results to stdout as formatted JSON. |
| `--include-secrets` | Flag | `False` | Include sensitive credentials (cleartext SNMP communities, VPN PSKs, Ivanti session keys/bind passwords, Windows Registry secrets) in output. |
| `--force-pml5` | Flag | `False` | Force 5-level PML5 page-table walking (override automatic PML5 heuristic detection). |
| `--swap-path` | Path | `None` | Optional path to a Linux swap image (`SWAPSPACE2`) for resolving swapped-out PTEs. |
| `--pagefile-path` | Path | `None` | Optional path to a Windows `pagefile.sys` image for resolving paged-out Software PTEs. |
| `--yara-rules` | Path | `None` | Optional path to a YARA rule file or directory of `.yar`/`.yara` files (`includes=False`). |
| `--yara-timeout` | Integer | `30` | Timeout in seconds for YARA scanning. |
| `--platform` | String | `None` | Override auto-detected platform name (validated against registered platform detectors). |
| `--extractors` | CSV | `None` | Comma-separated allowlist of extractor names to run; transitive dependencies are auto-included unless listed in `--skip-extractors`. |
| `--skip-extractors` | CSV | `None` | Comma-separated denylist of extractor names to skip. |
| `--workers` | Integer | CPU Count | Number of concurrent worker processes for memory scanning. |
| `--timeout` | Float | `3600` | Cooperative scan timeout limit in seconds (returns `PARTIAL` with `timed_out: true` when reached). |

#### Example

```bash
# Scan a Cisco ASA dump with secrets included and custom output directory
vantacore scan /evidence/asa_core.bin --output-dir /cases/case001/evidence --include-secrets

# Scan a Linux DRAM dump with an external swap partition image and forced PML5 paging
vantacore scan /evidence/linux_dram.bin --swap-path /evidence/linux_swap.img --force-pml5

# Fast multi-GB triage targeting Linux network sockets without full strings extraction
vantacore scan /evidence/host.lime --platform linux --extractors linux/network --skip-extractors generic/strings --timeout 600
```

---

### `vantacore detect`

Identify appliance platforms, detection confidence scores, translation architecture, and encryption indicators.

#### Synopsis

```bash
vantacore detect <dump> [--json]
```

#### Options

| Option | Type | Default | Description |
|---|---|---|---|
| `<dump>` | Positional | Required | Path to memory dump file. |
| `--json` | Flag | `False` | Format detection result as JSON. |

#### Example

```bash
vantacore detect /evidence/cisco_ios.bin --json
```

---

### `vantacore verify`

Compute cryptographic hashes, validate ELF headers and program headers, check memory entropy, and confirm structural integrity.

#### Synopsis

```bash
vantacore verify <dump> [--audit-log AUDIT_LOG] [--json]
```

#### Options

| Option | Type | Default | Description |
|---|---|---|---|
| `<dump>` | Positional | Required | Path to memory dump file. |
| `--audit-log` | Path | `None` | Optional path to `vantacore_audit.jsonl` to verify HMAC-SHA256 chain integrity against the dump's SHA-256 (exits `1` on mismatch or tampering). |
| `--json` | Flag | `False` | Output verification payload as JSON. |

#### Example

```bash
vantacore verify /evidence/dump_x86_64.bin --audit-log ./vantacore_output_a1b2c3d4/vantacore_audit.jsonl
```

---

### `vantacore version`

Display package version and Python runtime details.

#### Synopsis

```bash
vantacore version
```

#### Example

```bash
vantacore version
# Output:
# vantacore-engine 0.1.0
# Python 3.12.13 ...
```
