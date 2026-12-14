# SonicWall SMA Forensics

SonicWall Secure Mobile Access (SMA 100 and SMA 1000 series, including legacy Aventail WorkPlace) runs an embedded Linux appliance host terminating NetExtender and WorkPlace SSL-VPN sessions.

## Detection Signatures

`SonicWallSMADetector` (`sonicwall_sma`) matches primary vendor strings (`SonicWall SMA`, `SonicWALL SSL-VPN`, `SonicWall Secure Mobile Access`, `Aventail WorkPlace`, `/etc/EasyAccess/`, `/usr/src/EasyAccess/`, `sw_sma_`) and populates `get_platform_metadata()` with `{"series": "sma100" | "sma1000" | "unknown"}`.

## Extractors & Secret Handling

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `sonicwall/sma_sessions` | `sonicwall_sma_sessions`, `sonicwall_sma_secrets` | Active `SMAS` SSL-VPN sessions (`username`, `src_ip`, `vpn_ip`, `auth_domain`, `client_type`, `swap_token`, AES-256 `session_key`) + `swap=` text fallback, plus `ldap_bind_pw`, `radius_secret`, and `otp_seed` secrets |
| `sonicwall/sma_config` | `sonicwall_sma_config`, `sonicwall_sma_anomalies` | `SMAC` EasyAccess config entries (`auth_domain`, `bookmark`, `admin_user`, `portal`) + rootkit/persistence tampering indicators (`/etc/ld.so.preload`, `rc.local`, `persist.db.bak`, `authorized_keys`, `/cgi-bin/handleSql`, `OVERSTEP`) |
| `linux/*`, `generic/*` | `processes`, `connections`, `modules` | Underlying Linux kernel tasks, sockets, and kernel modules |

> **Chain-of-Custody & Secret Gating**: Session `swap_token` bearer tokens, AES-256 `session_key` values, LDAP bind passwords, RADIUS secrets, and OTP seeds are **redacted by default** (`"redacted": true`, value `null` on both sessions and `sonicwall_sma_secrets`). Pass `--include-secrets` to `vantacore scan` only in authorized forensic workflows.
