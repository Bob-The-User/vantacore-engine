# Windows x64 Memory Forensics

VantaCore Engine supports forensic analysis of Microsoft Windows x64 memory images, including raw physical DRAM captures and Microsoft `PAGEDU64` crash dumps.

## Platform Detection & Backends

`WindowsDetector` (`windows`) identifies Windows images by checking for:

- **PAGEDU64 Crash Dumps**: `PAGEDU64` header magic at offset `0x00` (`1.0` confidence), parsing physical memory run descriptors (`NumberOfRuns <= 128`) with 64-bit overflow and file-bounds validation.
- **Raw x64 DRAM Dumps**: `_KDDEBUGGER_DATA64` (`KDBG`) blocks (`0.85` confidence) or `ntoskrnl.exe` paired with kernel anchors (`PsActiveProcessHead`, `Windows NT`, `KPCR_WIN64`, `0.75` confidence).

`WindowsTranslationBackend` (`windows_x86_64`) supports:

- **4-level x64 PML4 Paging**: Including 1 GB PDPT and 2 MB PD large pages.
- **KVA Shadow (Meltdown Mitigation)**: Automatically detects `UserDirectoryTableBase` and promotes `GLOBAL_KERNEL` or kernel-half virtual addresses (`>= 0xFFFF800000000000`) to `System` DTB.
- **Transition & Software Pagefile PTEs**: Resolves Transition PTEs (`Valid=0, Prototype=0, Transition=1`) directly from physical RAM PFNs, and Software Pagefile PTEs (`PageFileHigh > 0`) via `--pagefile-path`. DemandZero (`PageFileHigh == 0`) and Prototype PTEs are safely zero-filled.

## Windows Extractors

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `windows/process` | `windows_processes`, `dkom_anomalies` | Iterative `ActiveProcessLinks` walk + `Proc`/`Pro\xe3` pool-tag carving for `eprocess_unlinking` DKOM |
| `windows/vad` | `windows_vads`, `vad_anomalies` | Iterative `_MMVAD_SHORT` tree traversal (with `VadS`/`Vad `/`Vadl` fallback) flagging `PAGE_EXECUTE_READWRITE` and unbacked private executable VADs |
| `windows/modules` | `windows_modules`, `module_anomalies` | `PEB_LDR_DATA` (`InLoadOrderModuleList` vs. `InMemoryOrderModuleList`) cross-referenced against `VadImageMap` to detect `peb_unlinking` |
| `windows/network` | `windows_connections` | IPv4/IPv6 endpoints carved from `TcpE`, `TcpL`, and `UdpA` pool blocks |
| `windows/registry` | `windows_registry_hives`, `windows_registry_keys` | `regf` hive headers and `hbin` `nk`/`vk` cell walking with `--include-secrets` gating for `DefaultPassword`, `NL$KM`, `LSA_SECRET`, and `SAM_Hash` |

## Example CLI Usage

```bash
# Analyze a raw Windows x64 dump with an external pagefile.sys
vantacore scan /evidence/win10_dram.raw --pagefile-path /evidence/pagefile.sys --json

# Include redacted registry credentials in plaintext JSON output
vantacore scan /evidence/memory.dmp --include-secrets --output-dir /cases/win_case
```
