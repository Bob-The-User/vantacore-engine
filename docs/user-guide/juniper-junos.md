# Juniper Junos OS Forensics

Juniper Junos OS (SRX firewalls and MX/EX routers) runs on a **FreeBSD-derived kernel** with `flowd` (packet forwarding/sessions), `rpd` (routing protocol daemon), `mgd`, and `kmd` (IKE/IPsec key management).

## Detection Signatures

`JuniperJunosDetector` (`juniper_junos`) matches primary Junos markers (`JUNOS `, `/config/juniper.conf`, `junos-defaults`, `flowd`, and `Juniper Networks` when `IVE OS` is absent so it never collides with Ivanti Pulse Secure). Because Junos is FreeBSD-derived, `get_compatible_extractor_paths()` returns `["generic", "juniper"]` and excludes `linux/*` extractors.

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `juniper/junos_sessions` | `junos_sessions`, `junos_routes`, `junos_secrets` | Active `JNSS` `flowd` sessions and `rpd` RIB routes (`prefix`, `next_hop`, `interface`, `routing_instance`), plus `session_key`, `pre-shared-key`, `tacplus-secret`, and `radius-secret` entries and `junos-session`/`junos-route` fallback |
| `generic/*` | `keys`, `strings`, `yara` | Generic cryptographic key carving, strings, and opt-in YARA scanning |

> **Chain-of-Custody & Secret Gating**: IPsec `session_key`, `pre-shared-key`, TACACS+, and RADIUS secrets are **redacted by default** (`"redacted": true`, value `null`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
