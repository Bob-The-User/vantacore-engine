# Fortinet FortiGate / FortiOS Forensics

Fortinet FortiGate appliances run FortiOS, an embedded hardened Linux operating system separating SSL-VPN (`sslvpnd`), IPsec (`iked`), IPS (`ipsengine`), and firewall policy enforcement.

## Detection Signatures

`FortinetFortiOSDetector` (`fortinet_fortios`) matches primary vendor strings (`FortiOS`, `FortiGate`, `Fortinet Inc.`, `/data/config/sys_global.conf`, `SVPNCOOKIE`, `sslvpnd`, `miglogd`) alongside daemon signatures (`ipsengine`, `iked`, `config firewall policy`).

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `fortinet/fortios_sessions` | `fortios_sessions`, `fortios_secrets` | Active `FGSS` SSL-VPN, IPsec, and firewall sessions (`src_ip`, `dst_ip`, `username`, `vdom`, `session_token`, `session_key`) + `sslvpn_session` fallback, plus `SVPNCOOKIE`, `psksecret`, and `ldap-password` entries |
| `fortinet/fortios_policies` | `fortios_policies`, `fortios_admins` | Compiled `FGPL` firewall policies (`policy_id`, `action`, `srcintf`, `dstintf`, `service`) and system administrator entries (`accprofile`, `trusthost`) + `forti-policy`/`forti-admin` fallback |
| `linux/*`, `generic/*` | `processes`, `connections`, `modules` | Underlying Linux kernel tasks, sockets, and kernel modules |

> **Chain-of-Custody & Secret Gating**: Hijackable `SVPNCOOKIE` session tokens, AES session keys, IPsec pre-shared keys, and LDAP passwords are **redacted by default** (`"redacted": true`, value `null`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
