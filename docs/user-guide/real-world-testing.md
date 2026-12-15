# Real-World Testing Playbook

This operational guide walks incident responders and QA engineers through acquiring real volatile memory images, verifying chain-of-custody, running targeted multi-GB triage scans, inspecting lossless spill artifacts, and validating end-to-end Enterprise graph ingestion.

---

## 1. Safe Volatile Memory Acquisition Recipes

Never write acquired memory images onto the compromised target's local filesystem unless no external target (NFS, SFTP, dedicated evidence volume) is available. Always capture read-only or write-once evidence onto an external forensic disk.

### Linux (AVML — Recommended for Azure/Cloud & Modern x86_64/ARM64)

```bash
# Acquire LiME-format compressed/uncompressed capture via Microsoft AVML
sudo ./avml --source /proc/kcore /mnt/evidence/host01.lime
```

### Linux (LiME Kernel Module)

```bash
# Load LiME on the target host and write a multi-range LiME capture
sudo insmod lime-$(uname -r).ko "path=/mnt/evidence/host01.lime format=lime"
```

### QEMU / KVM Hypervisor Guests

```bash
# From the QEMU monitor (HMP/QMP) without guest cooperation
(qemu) dump-guest-memory -p /mnt/evidence/guest01.elf
```

QEMU `dump-guest-memory` writes an ELF64 `ET_CORE` image with `PT_LOAD` physical runs (`p_paddr -> p_offset`). VantaCore's `PhysicalMemoryMap` detects these physical runs automatically.

### Microsoft Windows (WinPmem / Kernel Crashdump)

```powershell
# Acquire raw physical RAM with WinPmem
winpmem_mini_x64_rc2.exe E:\evidence\winhost01.raw

# Or collect a Complete/Active kernel crash dump (PAGEDU64) from %SystemRoot%\MEMORY.DMP
```

### Cisco ASA / FTD (`lina` ELF64 Coredump)

```text
ciscoasa# write core
! Or retrieve crashinfo / corefiles from disk0:/coredumpfsys/
```

---

## 2. Ingestion, Integrity Verification & Chain of Custody

Before scanning, compute and verify the dump's SHA-256 hash, container format, and platform detection:

```bash
vantacore verify /mnt/evidence/host01.lime --json
```

After running a scan, verify that the cryptographic HMAC-SHA256 audit trail (`vantacore_audit.jsonl`) has not been altered and matches the source dump's SHA-256:

```bash
vantacore verify /mnt/evidence/host01.lime \
  --audit-log ./vantacore_output_<hash>/vantacore_audit.jsonl
```

A tampered or mismatched audit log exits with status code `1` and reports the exact `first_invalid_line`.

---

## 3. Targeted Multi-GB Triage & Lossless Spill Artifacts

On 8 GB–64 GB production memory images, run fast targeted triage first with `--platform`, `--extractors`, `--skip-extractors`, and `--timeout`:

```bash
# Fast Linux process + network triage (skips slow full-dump string extraction)
vantacore scan /mnt/evidence/host01.lime \
  --platform linux \
  --extractors linux/network \
  --skip-extractors generic/strings \
  --timeout 600 \
  --output-dir /cases/inc-042/host01
```

Note that `--extractors linux/network` automatically includes its transitive dependency `linux/process` unless explicitly excluded via `--skip-extractors`.

### Lossless Disk Spill Artifacts

To keep `vantacore_output.json` compact and responsive while preserving **100% of extracted evidence**, high-volume extractors stream all records directly to disk inside `--output-dir`:

| Extractor | Disk Spill Artifact | Inline JSON Preview Cap | Notes |
|---|---|---|---|
| `generic/strings` | `strings.txt` | `50,000` lines (`strings`) | Streamed line-by-line via `llvm-strings` (`O(1)` RAM) |
| `generic/keys` | `high_entropy_regions.jsonl` | Top `10,000` (`high_entropy_regions`) | Inline preview surfaces the highest-entropy windows across the whole dump |
| `linux/network` | `linux_connections.jsonl` | `10,000` (`connections`) | Validated via `sock_common` headers + deduplicated |

Each JSON response includes `*_total_count`, `*_artifact`, and `*_truncated_in_json` metadata fields.

---

## 4. Enterprise Live Ingestion & DuckDB / Sigma / AI Verification

1. Upload or register a memory image inside the configured `VANTACORE_DATA_DIR` for a Case.
2. Trigger a scan via `POST /api/scans/{scan_id}/run` (or the Enterprise UI **Run Scan** button).
3. Monitor WebSocket progress phases (`hashing` -> `detecting` -> `extracting` -> `compacting` -> `done`).
4. Verify:
   - **Graph & Parquet**: `GET /api/queries/execute` with `SELECT node_type, COUNT(*) AS cnt FROM nodes GROUP BY node_type`
   - **Sigma Alerts**: `GET /api/queries/scans/{scan_id}/sigma-alerts`
   - **AI Workbench / MCP**: `get_anomalies` tool surfaces persisted DKOM, VAD, module, YARA, and SonicWall SMA anomalies alongside live Sigma alerts (all strings PII-redacted before any cloud LLM call).

---

## 5. Section 14 Profiling & Resource Thresholds

Use these Section 14 operational budgets when benchmarking real-world captures:

| Workload | Target Budget | Verification Command / Metric |
|---|---|---|
| `vantacore scan` (16 GB raw/LiME DRAM) | Streaming `O(1)` extractor RAM (`< 2 GB` RSS) | `/usr/bin/time -v vantacore scan ...` |
| `KeysExtractor` throughput | Vectorized 1 MB chunks, up to 500 GB physical ceiling (`500_000` hops) | `scan_status.extractors_succeeded` (`generic/keys`) |
| `LinuxNetworkExtractor` throughput | 1 MB chunks, up to 500 GB physical ceiling, zero noise flood | `connections_total_count` vs `linux_connections.jsonl` line count |
| DuckDB analytical queries | `< 500 ms` interactive read-only queries (`2 GB` limit, `4` threads) | `execution_ms` in `POST /api/queries/execute` |
| Enterprise `Scan.result_json` | Bounded summary (`<= 500` anomaly items per key); full evidence in Parquet & JSONL | SQLite row size remains compact even on multi-GB dumps |
