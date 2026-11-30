# Cisco FTD & Cisco NX-OS Forensics

VantaCore supports both **Cisco Firepower Threat Defense (FTD)** and **Cisco Nexus Operating System (NX-OS)** x86_64 memory images.

## Cisco FTD (`cisco_ftd`)

FTD unifies ASA firewalling with Snort IPS inspection on a Linux base (`SFDataCorrelator`, `ngfwManager`, `/ngfw/var/sf/`).

- **Detector**: `CiscoFTDDetector` requires a primary FTD anchor (`Cisco Firepower Threat Defense`, `SFDataCorrelator`, `ngfwManager`, or `/ngfw/var/sf/`) before adding secondary `Snort` or ELF64 bonuses, preventing false positives on generic Linux Snort hosts.
- **Extractors**:
  - `cisco/ftd/snort_rules` (`ftd_snort_rules`): Compiled `snort_rule_t` structures (`gid`, `sid`, `rev`, `action`, `protocol`, `classtype`, `msg`) with Snort rule-text fallback.
  - `cisco/ftd/ftd_sessions` (`ftd_sessions`): Active `ftd_flow_t` data-plane flows (`flow_id`, verdict `ALLOW`/`BLOCK`/`TRUST`/`INSPECT`, 4-tuple, byte counters, `app_protocol`) with `FTD-FLOW` fallback.
  - Shared `linux/*` and `cisco/common/*` extractors (`cli_history`, `snmp_config`).

## Cisco NX-OS (`cisco_nxos`)

NX-OS runs on top of Wind River Linux using `/isan/bin/` and `/isan/plugin/` control-plane binaries.

- **Detector**: `CiscoNXOSDetector` requires `Cisco Nexus Operating System`, `NX-OS(tm)`, `/isan/bin/`, or `/isan/plugin/` before scoring `Wind River Linux` or ELF64 headers.
- **Extractors**: Full `linux/*` process/network/module DKOM coverage plus `cisco/common/cli_history` and `cisco/common/snmp_config`.
