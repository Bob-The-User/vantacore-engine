"""Cryptographically verifiable forensic audit trail logging."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from typing import Any, Union


class ForensicAuditTrail:
    """Append-only, HMAC-SHA256 chained audit trail for forensic actions."""

    DUMP_INGESTED = "dump_ingested"
    ARCHITECTURE_DETECTED = "architecture_detected"
    TRANSLATION_INITIALIZED = "translation_initialized"
    PAGE_FAULT = "page_fault"
    NODE_EXTRACTED = "node_extracted"
    EDGE_EXTRACTED = "edge_extracted"
    EXTRACTOR_STARTED = "extractor_started"
    EXTRACTOR_COMPLETED = "extractor_completed"
    EXTRACTOR_FAILED = "extractor_failed"
    DKOM_ANOMALY = "dkom_anomaly"
    SCAN_COMPLETED = "scan_completed"

    def __init__(self, audit_path: Union[str, Path], dump_integrity_hash: str) -> None:
        """Initialize forensic audit trail and derive HMAC key.

        Args:
            audit_path: Destination file path for JSONL audit log.
            dump_integrity_hash: Hex SHA-256 string of the target dump file.

        """
        self._dump_hash = dump_integrity_hash
        self._hmac_key = hashlib.sha256(dump_integrity_hash.encode("utf-8")).digest()
        path = Path(audit_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._prev_hmac: str = ""
        if path.exists() and path.stat().st_size > 0:
            last_non_empty = ""
            with open(path, "r", encoding="utf-8") as existing_fh:
                for raw_line in existing_fh:
                    stripped = raw_line.strip()
                    if stripped:
                        last_non_empty = stripped
            if last_non_empty:
                try:
                    last_obj = json.loads(last_non_empty)
                except json.JSONDecodeError as err:
                    raise ValueError(f"Corrupt trailing audit record in {path}: {err}") from err
                if not isinstance(last_obj, dict):
                    raise ValueError(f"Invalid trailing audit record in {path}: expected JSON object")
                if last_obj.get("dump_hash") != dump_integrity_hash:
                    raise ValueError("Cannot append to audit trail for a different dump_hash")
                if isinstance(last_obj.get("hmac"), str):
                    self._prev_hmac = last_obj["hmac"]
        self._fh = open(path, "a", encoding="utf-8")

    def record(self, event_name: str, **fields: Any) -> None:
        """Record an audit event and update the cryptographic chain.

        Args:
            event_name: Predefined or custom forensic event name.
            **fields: Additional event-specific key-value fields.

        """
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event_name,
            "dump_hash": self._dump_hash,
            **fields,
        }
        payload_json = json.dumps(payload, sort_keys=True)
        mac = hmac.new(
            self._hmac_key,
            (payload_json + self._prev_hmac).encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        self._prev_hmac = mac
        final_record = {**payload, "hmac": mac}
        self._fh.write(json.dumps(final_record, sort_keys=True) + "\n")
        self._fh.flush()

    def close(self) -> None:
        """Flush and close the underlying log file."""
        if hasattr(self, "_fh") and not self._fh.closed:
            self._fh.flush()
            self._fh.close()

    def __enter__(self) -> "ForensicAuditTrail":
        """Enter context manager."""
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        """Exit context manager and close file."""
        self.close()

    @classmethod
    def verify_chain(cls, audit_path: Union[str, Path], dump_integrity_hash: str) -> dict[str, Any]:
        """Verify the cryptographic HMAC-SHA256 chain of an audit JSONL file.

        Args:
            audit_path: Path to the ``vantacore_audit.jsonl`` log file.
            dump_integrity_hash: Expected hex SHA-256 hash of the target memory dump.

        Returns:
            Dictionary with keys ``valid``, ``records_verified``, ``first_invalid_line``,
            and ``error``.

        """
        hmac_key = hashlib.sha256(dump_integrity_hash.encode("utf-8")).digest()
        prev_hmac = ""
        records_verified = 0
        non_empty_lines = 0

        try:
            fh = open(Path(audit_path), "r", encoding="utf-8")
        except OSError as err:
            return {
                "valid": False,
                "records_verified": 0,
                "first_invalid_line": None,
                "error": str(err),
            }

        with fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                non_empty_lines += 1

                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError as err:
                    return {
                        "valid": False,
                        "records_verified": records_verified,
                        "first_invalid_line": line_no,
                        "error": f"Invalid JSON: {err}",
                    }

                if not isinstance(obj, dict):
                    return {
                        "valid": False,
                        "records_verified": records_verified,
                        "first_invalid_line": line_no,
                        "error": "Audit record is not a JSON object",
                    }

                recorded_mac = obj.get("hmac")
                if not isinstance(recorded_mac, str):
                    return {
                        "valid": False,
                        "records_verified": records_verified,
                        "first_invalid_line": line_no,
                        "error": "Missing or invalid 'hmac' field",
                    }

                if obj.get("dump_hash") != dump_integrity_hash:
                    return {
                        "valid": False,
                        "records_verified": records_verified,
                        "first_invalid_line": line_no,
                        "error": "dump_hash mismatch",
                    }

                payload = {k: v for k, v in obj.items() if k != "hmac"}
                payload_json = json.dumps(payload, sort_keys=True)
                expected_mac = hmac.new(
                    hmac_key,
                    (payload_json + prev_hmac).encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()

                if not hmac.compare_digest(recorded_mac, expected_mac):
                    return {
                        "valid": False,
                        "records_verified": records_verified,
                        "first_invalid_line": line_no,
                        "error": "HMAC verification failed",
                    }

                prev_hmac = recorded_mac
                records_verified += 1

        if non_empty_lines == 0:
            return {
                "valid": False,
                "records_verified": 0,
                "first_invalid_line": None,
                "error": "Audit log is empty",
            }

        return {
            "valid": True,
            "records_verified": records_verified,
            "first_invalid_line": None,
            "error": None,
        }
