# Citrix NetScaler / ADC Forensics

Citrix NetScaler (Citrix ADC) runs a **FreeBSD-derived kernel** hosting the `nsppe` packet engine and `aaad` authentication daemon for Gateway/AAA VPN termination.

## Detection Signatures

`CitrixNetScalerDetector` (`citrix_netscaler`) matches primary NetScaler markers (`NetScaler NS`, `Citrix ADC`, `NetScaler ADC`, `/nsconfig/ns.conf`, `/var/netscaler/`, `nsppe`, `NSC_AAAC`). Because NetScaler is FreeBSD-derived, `get_compatible_extractor_paths()` returns `["generic", "citrix"]` and excludes `linux/*` extractors.

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `citrix/netscaler_sessions` | `citrix_sessions`, `citrix_secrets` | Active `NSAS` AAA sessions (`client_ip`, `intranet_ip`, `username`, `vserver_name`, `nsc_aaac_token`, `group_name`, `session_key`) + `NSC_AAAC=` fallback, plus `NSC_AAAC`, `NSC_TMAS`, `ldapBindDnPassword`, and `radKey` secrets |
| `generic/*` | `keys`, `strings`, `yara` | Generic cryptographic key carving, strings, and opt-in YARA scanning |

> **Chain-of-Custody & Secret Gating**: `NSC_AAAC` / `NSC_TMAS` session cookies, session keys, LDAP bind passwords, and RADIUS secrets are **redacted by default** (`"redacted": true`, value `null`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
