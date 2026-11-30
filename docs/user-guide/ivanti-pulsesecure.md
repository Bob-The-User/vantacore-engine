# Ivanti Pulse Secure / Connect Secure Forensics

Ivanti Connect Secure (formerly Pulse Secure / Juniper IVE OS) runs a hardened embedded Linux host with a custom VPN concentrator daemon and Perl CGI management stack (`DSConfig.pm`).

## Detection Signatures

`IvantiPulseSecureDetector` (`ivanti_pulsesecure`) matches primary vendor strings (`Pulse Secure`, `Ivanti Connect Secure`, `Juniper Networks, Inc. IVE OS`, `DSConfig.pm`, `dsconfig.pl`, `/data/runtime/`, `/home/webserver/`) before applying ELF64 confirmation.

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `ivanti/pulse_sessions` | `ivanti_sessions`, `ivanti_secrets` | Active `pulse_session_t` SSL VPN sessions (`username`, `src_ip`, `session_id`, `auth_realm`, `role`, AES-256 `session_key`) + `DSID=` fallback, plus cached `ldap-bind-password` and `radius-secret` entries |
| `linux/*`, `generic/*` | `processes`, `connections`, `modules` | Underlying Linux kernel tasks, sockets, and kernel modules |

> **Chain-of-Custody & Secret Gating**: AES-256 session keys, LDAP bind passwords, and RADIUS shared secrets are **redacted by default** (`"redacted": true`, value `null`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
