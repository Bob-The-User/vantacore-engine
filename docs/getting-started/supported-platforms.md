# Supported Platforms

VantaCore Engine supports a wide range of appliance operating environments and raw memory dump formats.

## Platform Support Matrix

The following table summarizes platform support in VantaCore Engine:

| Platform | Backend | Extractors | DKOM Detection | Struct-Parse | Status |
|---|---|---|---|---|---|
| **Cisco ASA (lina coredump)** | x86_64 Translation Backend | `lina_process`, `conn_table`, `acl_rules`, `vpn_sessions`, `cli_history`, `snmp_config`, `running_config` | Supported via carving fallback | Version-tagged `conn_t`, `ace_t`, `vpn_session_t`, `lina_thread_t` (`8.x`, `9.12-9.16`, `9.17+`) + ELF `PT_NOTE` + text fallback | Tier 1 (Stable) |
| **Cisco FTD (Firepower)** | x86_64 Translation Backend | `cisco/ftd/snort_rules`, `cisco/ftd/ftd_sessions`, `linux/*`, `cisco/common/*` | Supported via slab carving | `snort_rule_t`, `ftd_flow_t` + text fallback | Tier 1 (Stable) |
| **Cisco NX-OS** | x86_64 Translation Backend | `linux/*`, `cisco/common/cli_history`, `cisco/common/snmp_config` | Supported via slab carving | Linux kernel structs + NX-OS CLI/SNMP extractors | Tier 1 (Stable) |
| **Cisco IOS Classic** | FlatImageBackend | `ios_processes`, `routing_table`, `running_config`, `cli_history`, `snmp_config` | N/A (Flat Memory) | Text-pattern & Mempool Carving | Tier 1 (Stable) |
| **Cisco IOS-XE** | x86_64 Translation Backend | `linux/process`, `linux/network`, `linux/modules`, `cisco/ios/*`, `cisco/common/*` | Supported via slab carving | Kernel structs + IOSd pattern parsing | Tier 1 (Stable) |
| **Palo Alto PAN-OS** | x86_64 Translation Backend | `paloalto/sessions`, `paloalto/policies`, `paloalto/threat_logs`, `linux/*` | Supported via slab carving | `session_t`, compiled policy rules, buffered threat logs + text fallback | Tier 1 (Stable) |
| **Ivanti Pulse Secure** | x86_64 Translation Backend | `ivanti/pulse_sessions`, `linux/*` | Supported via slab carving | `pulse_session_t` (with AES-256 key & LDAP/RADIUS secret gating) + DSID fallback | Tier 1 (Stable) |
| **SonicWall SMA (100/1000)** | x86_64 Translation Backend | `sonicwall/sma_sessions`, `sonicwall/sma_config`, `linux/*` | Supported via slab carving | `SMAS` sessions (`swap_token` + key gating), `SMAC` config, persistence/OVERSTEP anomalies | Tier 1 (Stable) |
| **Fortinet FortiOS** | x86_64 Translation Backend | `fortinet/fortios_sessions`, `fortinet/fortios_policies`, `linux/*` | Supported via slab carving | `FGSS` sessions (`SVPNCOOKIE` + PSK gating), `FGPL` policies & admin accounts | Tier 1 (Stable) |
| **F5 BIG-IP (TMOS)** | x86_64 Translation Backend | `f5/tmm_sessions`, `linux/*` | Supported via slab carving | `F5TM` TMM/APM sessions (`MRHSession` + key gating) + RADIUS secret fallback | Tier 1 (Stable) |
| **Juniper Junos (FreeBSD)** | x86_64 Translation Backend | `juniper/junos_sessions`, `generic/*` | N/A (FreeBSD) | `JNSS` `flowd` sessions & `rpd` routes + `kmd` secret gating (`linux/*` excluded) | Tier 1 (Stable) |
| **Citrix NetScaler (FreeBSD)** | x86_64 Translation Backend | `citrix/netscaler_sessions`, `generic/*` | N/A (FreeBSD) | `NSAS` AAA sessions (`NSC_AAAC`/`NSC_TMAS` + LDAP/RADIUS secret gating, `linux/*` excluded) | Tier 1 (Stable) |
| **Generic Linux (ELF / DRAM)** | x86_64 Translation Backend (PML4/PML5, KPTI, `CONFIG_RANDOMIZE_MEMORY`, swap/`zram`/`zswap`) | `linux/process`, `linux/network`, `linux/modules`, `generic/keys`, `generic/strings`, `generic/yara` | Dual-Path (List-walk + Slab carve) | `task_struct`, `net_device`, `module` + `VMCOREINFO` + swap/`zram`/`zswap` page resolution | Tier 1 (Stable) |
| **ARM64 Linux (ELF / DRAM)** | ARM64 Translation Backend (`4KB`/`16KB`/`64KB` granules, `TTBR0`/`TTBR1`, TBI, KPTI, AArch64 swap) | `linux/process`, `linux/network`, `linux/modules`, `generic/keys`, `generic/strings`, `generic/yara` | Dual-Path (List-walk + Slab carve) | AArch64 table walk (`VA_BITS` 39/42/48/52) + `VMCOREINFO` `KERNELOFFSET` + AArch64 swap PTEs | Tier 1 (Stable) |
| **Microsoft Windows x64 (`PAGEDU64` / DRAM)** | Windows Translation Backend (PML4, KVA Shadow, Transition + `pagefile.sys` PTEs) | `windows/process`, `windows/vad`, `windows/modules`, `windows/network`, `windows/registry`, `generic/*` | `ActiveProcessLinks` + `Proc` pool carving; PEB vs VAD cross-ref | `_EPROCESS`, `_MMVAD`, `PEB_LDR_DATA`, `TcpE`/`TcpL`/`UdpA`, `regf`/`hbin` (`nk`/`vk`) | Tier 1 (Stable) |
| **Hypervisor Guests (Intel EPT / AMD NPT)** | Hypervisor Two-Stage Backend (`GVA -> GPA -> HPA`) wrapping inner guest backend | Delegates to detected inner guest platform extractors + `generic/yara` | Inherited from inner guest backend | 4-level Intel VMCS EPT (incl. execute-only) & AMD VMCB NPT with host-physical fallback | Tier 1 (Stable) |
| **Generic Flat Memory** | FlatImageBackend | `generic/keys`, `generic/strings`, `generic/yara` | N/A | Heuristic entropy, string & YARA scanning | Tier 1 (Stable) |

## Support Tiers

1. **Tier 1 (Core Appliances)**: Native platform detectors, version-tagged struct-walk extractors with 4-level graceful degradation, and automated regression test coverage against deterministic binary fixtures (Cisco ASA, Cisco FTD, Cisco NX-OS, Cisco IOS, Cisco IOS-XE, Palo Alto PAN-OS, Ivanti Pulse Secure, SonicWall SMA, Fortinet FortiOS, F5 BIG-IP, Juniper Junos, Citrix NetScaler, Linux x86_64/ARM64, Windows x64, Hypervisor EPT/NPT).
2. **Swap & Compressed Swap Support**: The x86_64 and ARM64 backends support Linux swap file images (`--swap-path`) as well as in-memory `zram` (`lz4_block`, `lzo`/`liblzo2`, `zstd`) and `zswap` RB-tree compressed swap pages. The x86_64 swap decoder handles both standard uninverted Linux swap PTEs and L1TF-inverted swap PTEs across 39/46/48/52-bit physical address masks (`decode_x86_64_swap_pte_candidates`); Windows `--pagefile-path` resolves Software Pagefile PTEs (`PageFileHigh > 0`).
