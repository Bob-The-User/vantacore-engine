# Palo Alto PAN-OS Forensics

Palo Alto PAN-OS runs a customized Linux distribution separating the management plane (`mgmtsrvr`) from the packet-processing data plane (`pan_task` / `dp-state`).

## Detection Signatures

`PaloAltoPANOSDetector` (`paloalto_panos`) identifies PAN-OS memory images using primary vendor anchors (`Palo Alto Networks`, `PanOS `, `PAN-OS `, `/opt/pancfg/`, `/var/log/pan/`, `pan_task`, `mgmtsrvr`) paired with secondary data-plane markers (`panpacket`, `panflow`, ELF64).

## Extractors

| Extractor | Output Key | Artifacts Recovered |
|---|---|---|
| `paloalto/sessions` | `panos_sessions` | Active `session_t` entries (`session_id`, protocol, 4-tuple, App-ID, byte counters, zones, rule name) + `PANFLOW` text fallback |
| `paloalto/policies` | `panos_policies` | Compiled security policy rules (`rule_name`, action, source/destination zones, application, profile group) + `pan-policy` text fallback |
| `paloalto/threat_logs` | `panos_threat_logs` | In-memory buffered threat logs (`threat_id`, severity, action, 4-tuple, application, URL) + `THREAT,` CSV fallback |
| `linux/*`, `generic/*` | `processes`, `connections`, `modules` | Underlying Linux kernel tasks, sockets, and kernel modules |
