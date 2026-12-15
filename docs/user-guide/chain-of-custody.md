# Chain of Custody & Audit Integrity

Forensic admissibility in legal and regulatory proceedings requires strict adherence to evidence integrity and tamper-evident audit trails.

## Non-Destructive Ingestion

VantaCore Engine enforces read-only access to all input memory dump files:

1. **Cryptographic Fingerprinting**: Computes a streaming SHA-256 digest of the entire image during initial ingestion.
2. **Read-Only File Handles**: All memory handles are opened strictly in binary read (`rb`) mode.
3. **Deterministic Parsing**: Fixture generators and extractors operate deterministically without persistent side effects on source evidence.

## Forensic Audit Trail (`vantacore_audit.jsonl`)

Every action taken during a scan is recorded sequentially in a JSON Lines audit log:

```json
{"event": "scan_started", "timestamp": "2026-08-17T12:00:00Z", "sha256": "...", "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000"}
{"event": "extractor_completed", "extractor": "cisco/asa/conn_table", "timestamp": "2026-08-17T12:00:02Z", "prev_hash": "a1b2c3..."}
```

- **HMAC-SHA256 Chaining**: Each audit entry includes an HMAC-SHA256 tag derived from the target dump's SHA-256 digest and chained with the previous record's HMAC (`_prev_hmac`). Resuming/appending to an existing log automatically validates matching `dump_hash` and continues the chain.
- **Audit Verification (`vantacore verify --audit-log`)**: Verify both the dump file hash and the complete `vantacore_audit.jsonl` HMAC chain in one command:

```bash
vantacore verify /evidence/host01.lime --audit-log ./vantacore_output_a1b2c3d4/vantacore_audit.jsonl
```

If any line is altered, reordered, truncated, or belongs to a different dump SHA-256, `ForensicAuditTrail.verify_chain()` fails immediately, reports `first_invalid_line`, and `vantacore verify` exits with code `1`.
