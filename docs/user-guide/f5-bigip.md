# F5 BIG-IP TMOS Forensics

F5 BIG-IP appliances run TMOS on a Linux host with the Traffic Management Microkernel (`tmm`) and Access Policy Manager (`apmd`) handling high-throughput ADC flows and SSL-VPN sessions.

## Detection Signatures

`F5BIGIPDetector` (`f5_bigip`) matches primary vendor markers (`BIG-IP`, `F5 Networks`, `TMOS `, `/config/bigip.conf`, `MRHSession`, `mcpd`, `apmd`) alongside daemon signatures (`tmm`, `restjavad`, `LastMRH_Session`).

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `f5/tmm_sessions` | `f5_sessions`, `f5_secrets` | Active `F5TM` TMM flows and APM VPN sessions (`client_ip`, `vs_ip`, `username`, `virtual_server`, `mrh_session`, `session_key`) + `MRHSession=` fallback, plus `MRHSession`, `LastMRH_Session`, and `radius-secret` entries |
| `linux/*`, `generic/*` | `processes`, `connections`, `modules` | Underlying Linux kernel tasks, sockets, and kernel modules |

> **Chain-of-Custody & Secret Gating**: `MRHSession` / `LastMRH_Session` bearer cookies, session keys, and RADIUS shared secrets are **redacted by default** (`"redacted": true`, value `null`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
