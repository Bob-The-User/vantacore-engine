"""Unit tests for DualLayerPIIRedactor."""

import pytest
from vantacore_engine.utils.pii_redactor import DualLayerPIIRedactor


@pytest.fixture(scope="module")
def redactor() -> DualLayerPIIRedactor:
    """Fixture providing a standard DualLayerPIIRedactor instance."""
    return DualLayerPIIRedactor()


def test_redact_ipv4(redactor: DualLayerPIIRedactor) -> None:
    """Verify IPv4 addresses are redacted with [REDACTED_IP]."""
    text = "The server at 192.168.1.1 connected to 10.0.0.254 on port 80."
    redacted = redactor.redact(text)
    assert "192.168.1.1" not in redacted
    assert "10.0.0.254" not in redacted
    assert "[REDACTED_IP]" in redacted
    assert redacted == "The server at [REDACTED_IP] connected to [REDACTED_IP] on port 80."


def test_redact_email(redactor: DualLayerPIIRedactor) -> None:
    """Verify email addresses are redacted with [REDACTED_EMAIL]."""
    text = "Contact support at support@example.com or admin.root@corp.internal for access."
    redacted = redactor.redact(text)
    assert "support@example.com" not in redacted
    assert "admin.root@corp.internal" not in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert redacted == "Contact support at [REDACTED_EMAIL] or [REDACTED_EMAIL] for access."


def test_redact_ssn(redactor: DualLayerPIIRedactor) -> None:
    """Verify Social Security Numbers are redacted with [REDACTED_SSN]."""
    text = "Employee SSN: 123-45-6789 on record."
    redacted = redactor.redact(text)
    assert "123-45-6789" not in redacted
    assert "[REDACTED_SSN]" in redacted
    assert redacted == "Employee SSN: [REDACTED_SSN] on record."


def test_redact_credit_card(redactor: DualLayerPIIRedactor) -> None:
    """Verify Credit Card numbers are redacted with [REDACTED_CC]."""
    text = "Card 4111-2222-3333-4444 and 5500 0000 0000 0004 charged."
    redacted = redactor.redact(text)
    assert "4111-2222-3333-4444" not in redacted
    assert "5500 0000 0000 0004" not in redacted
    assert "[REDACTED_CC]" in redacted
    assert redacted == "Card [REDACTED_CC] and [REDACTED_CC] charged."


def test_redact_phone(redactor: DualLayerPIIRedactor) -> None:
    """Verify phone numbers are redacted with [REDACTED_PHONE]."""
    text = "Call 555-123-4567 or +1-800-555-0199 for assistance."
    redacted = redactor.redact(text)
    assert "555-123-4567" not in redacted
    assert "+1-800-555-0199" not in redacted
    assert "[REDACTED_PHONE]" in redacted
    assert redacted == "Call [REDACTED_PHONE] or [REDACTED_PHONE] for assistance."


def test_redact_ner_person_org(redactor: DualLayerPIIRedactor) -> None:
    """Verify named persons and organizations are redacted via spaCy NER."""
    text = "John Smith was hired by Microsoft Corporation in Seattle."
    redacted = redactor.redact(text)
    assert "John Smith" not in redacted
    assert "Microsoft Corporation" not in redacted
    assert "[REDACTED_PERSON]" in redacted
    assert "[REDACTED_ORG]" in redacted


def test_redact_spacy_unavailable_fallback() -> None:
    """Verify fallback to regex-only redaction when spaCy model fails to load."""
    fallback_redactor = DualLayerPIIRedactor(model_name="nonexistent_spacy_model_xyz")
    assert fallback_redactor._nlp is None

    text = "User at 10.1.2.3 sent email to test@domain.org regarding John Smith."
    redacted = fallback_redactor.redact(text)
    # Regex layer should succeed
    assert "[REDACTED_IP]" in redacted
    assert "[REDACTED_EMAIL]" in redacted
    assert "10.1.2.3" not in redacted
    assert "test@domain.org" not in redacted
    # Person not redacted because NER is disabled
    assert "John Smith" in redacted


def test_redact_idempotent(redactor: DualLayerPIIRedactor) -> None:
    """Verify redacting already-redacted text is idempotent and does not corrupt markers."""
    text = "Alice Johnson at 172.16.0.1 emailed ops@corp.net from Google."
    pass1 = redactor.redact(text)
    pass2 = redactor.redact(pass1)
    pass3 = redactor.redact(pass2)
    assert pass1 == pass2 == pass3


def test_redact_dict(redactor: DualLayerPIIRedactor) -> None:
    """Verify recursive dictionary redaction without mutating original record."""
    original = {
        "user": "Alice Cooper",
        "ip": "10.0.0.1",
        "contact": {
            "email": "alice@corp.com",
            "phone": "555-987-6543",
        },
        "tags": ["192.168.1.50", "admin", 42],
        "count": 100,
        "active": True,
    }

    result = redactor.redact_dict(original)

    # Original unchanged
    assert original["user"] == "Alice Cooper"
    assert original["ip"] == "10.0.0.1"
    assert original["contact"]["email"] == "alice@corp.com"
    assert original["tags"][0] == "192.168.1.50"

    # Redacted correctly
    assert "[REDACTED_PERSON]" in result["user"] or "[REDACTED" in result["user"]
    assert result["ip"] == "[REDACTED_IP]"
    assert result["contact"]["email"] == "[REDACTED_EMAIL]"
    assert result["contact"]["phone"] == "[REDACTED_PHONE]"
    assert result["tags"][0] == "[REDACTED_IP]"
    assert result["tags"][1] == "admin"
    assert result["tags"][2] == 42
    assert result["count"] == 100
    assert result["active"] is True


def test_redact_ner_model_alias_and_oversized_blob_speed() -> None:
    """Verify ner_model parameter, marker integrity, and fast execution on 50KB non-prose blobs."""
    import time

    r = DualLayerPIIRedactor(ner_model="en_core_web_sm")
    evil = ("a" * 25000) + "@" + ("b" * 25000) + " " + ("123-" * 5000)
    t0 = time.perf_counter()
    _ = r.redact(evil)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 250.0

    # Existing placeholder text must never be re-tagged into nested brackets
    sample = "Host 10.0.0.1 and REDACTED_IP and Alice Johnson at Microsoft Corporation"
    out = r.redact(sample)
    assert "[[" not in out and "]]" not in out
    assert r.redact(out) == out


def test_redact_ipv6_forms_and_stats(redactor: DualLayerPIIRedactor) -> None:
    """Trap 1: IPv6 forms collapse to [REDACTED_IP] with exact redaction count."""
    cases = [
        "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        "fe80::1ff:fe23:4567:890a",
        "::1",
        "::ffff:192.0.2.128",
        "2001:db8::",
        "::",
    ]
    for addr in cases:
        sanitized, count = redactor.redact_with_stats(f"Host {addr} connected")
        assert sanitized == "Host [REDACTED_IP] connected", f"Failed for {addr}: {sanitized}"
        assert count == 1, f"Expected count 1 for {addr}, got {count}"


def test_redact_forensic_non_pii_zero_false_positives(
    redactor: DualLayerPIIRedactor,
) -> None:
    """Trap 2: Forensic hex/symbol strings remain unmodified with count == 0."""
    non_pii = [
        "0xffff888000000000",
        "CR3:0x1a000",
        "std::vector<int>",
        "Lina::ConnTable",
        "2026-12-04T15:54:45Z",
        "12:34:56",
        "0xfe80::1",
        "1:2:3:4:5:6:7:8:9",
        "1:2::3:4:5:6:7:8",
        "foo::bar",
        "x+44 20 7946 0958",
        "+12345678901234567",
    ]
    for sample in non_pii:
        sanitized, count = redactor.redact_with_stats(sample)
        assert sanitized == sample, f"False positive on {sample}: {sanitized}"
        assert count == 0, f"Expected count 0 for {sample}, got {count}"


def test_redact_mac_e164_amex_and_idempotency(redactor: DualLayerPIIRedactor) -> None:
    """Trap 3: MAC, E.164 phone, and 15-digit Amex redact and are idempotent."""
    text = (
        "MACs aa:bb:cc:dd:ee:ff and 00-1A-2B-3C-4D-5E; "
        "Phones +44 20 7946 0958 and +49-30-901820; "
        "Cards 3782-822463-10005 and 340000000000009."
    )
    pass1, count1 = redactor.redact_with_stats(text)
    assert pass1 == (
        "MACs [REDACTED_MAC] and [REDACTED_MAC]; "
        "Phones [REDACTED_PHONE] and [REDACTED_PHONE]; "
        "Cards [REDACTED_CC] and [REDACTED_CC]."
    )
    assert count1 == 6

    pass2, count2 = redactor.redact_with_stats(pass1)
    assert pass2 == pass1
    assert count2 == 0


def test_redact_dict_with_stats_deep_nesting_and_immutability(
    redactor: DualLayerPIIRedactor,
) -> None:
    """Trap 4: 70-level nested dict is handled iteratively with depth cap >= 64."""
    deep: dict = {"leaf": "10.0.0.1"}
    for idx in range(70):
        deep = {f"level_{idx}": deep}

    # Add a top-level list-of-lists and PII to verify mixed container stats
    payload = {
        "root_ip": "192.168.1.10",
        "nested_list": [["fe80::1", "aa:bb:cc:dd:ee:ff"], {"email": "a@b.com"}],
        "deep": deep,
    }

    sanitized, count = redactor.redact_dict_with_stats(payload)
    assert payload["root_ip"] == "192.168.1.10"
    assert sanitized["root_ip"] == "[REDACTED_IP]"
    assert sanitized["nested_list"][0] == ["[REDACTED_IP]", "[REDACTED_MAC]"]
    assert sanitized["nested_list"][1]["email"] == "[REDACTED_EMAIL]"
    assert count == 4

    # Walk down 63 levels under "deep" (depth 1 -> 63) to verify level 64 is truncated
    cur = sanitized["deep"]
    for idx in range(69, 69 - 62, -1):
        cur = cur[f"level_{idx}"]
    # At depth 63, its child (depth 64) must be "[TRUNCATED_DEPTH]"
    assert cur["level_7"] == "[TRUNCATED_DEPTH]"

    # Edge: max_depth <= 0 returns empty dict
    empty_res, empty_count = redactor.redact_dict_with_stats(payload, max_depth=0)
    assert empty_res == {}
    assert empty_count == 0
    assert redactor.redact_with_stats("") == ("", 0)

