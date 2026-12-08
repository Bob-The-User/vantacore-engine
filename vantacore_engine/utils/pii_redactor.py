"""Dual-layer PII redactor combining re2 regex and spaCy NER."""

import logging
from typing import Any, Dict, Set
import re2

logger = logging.getLogger(__name__)


class DualLayerPIIRedactor:
    """Dual-layer PII redactor combining deterministic regexes and contextual NER.

    Layer 1 uses Google RE2 for ReDoS-safe deterministic redaction of common
    structured PII (IPv4 addresses, email addresses, SSNs, credit cards, phone numbers).
    Layer 2 uses spaCy NER for contextual entity redaction (PERSON, ORG, GPE, LOC, FAC).
    """

    _IPV4_PATTERN = re2.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    _IPV6_PATTERN = re2.compile(
        r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[fF]{4}:(?:\d{1,3}\.){3}\d{1,3}"
        r"|::[fF]{4}:(?:\d{1,3}\.){3}\d{1,3}"
        r"|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}"
        r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
        r"|:(?::[0-9A-Fa-f]{1,4}){1,7}"
        r"|::"
    )
    _MAC_PATTERN = re2.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
    _EMAIL_PATTERN = re2.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
    _SSN_PATTERN = re2.compile(r"\b\d{3}-\d{2}-\d{4}\b")
    _AMEX_PATTERN = re2.compile(r"\b3[47]\d{2}(?:[-\s]\d{6}[-\s]\d{5}|\d{11})\b")
    _CC_PATTERN = re2.compile(r"\b(?:\d{4}[-\s]?){3}\d{4}\b")
    _E164_PHONE_PATTERN = re2.compile(r"\+[1-9](?:[-. \t]?\d){7,14}")
    _PHONE_PATTERN = re2.compile(
        r"(?:(?:\+1|\b1)[-.\s]*)?(?:\(\d{3}\)|\b\d{3})[-.\s]?\d{3}[-.\s]?\d{4}\b"
    )

    _NER_ENTITY_LABELS: Set[str] = {"PERSON", "ORG", "GPE", "LOC", "FAC"}
    _PLACEHOLDER_PATTERN = re2.compile(r"\[REDACTED_[A-Z0-9_]+\]")
    _OVERSIZED_TOKEN_PATTERN = re2.compile(r"\S{500,}")
    _HEX_LITERAL_PATTERN = re2.compile(r"0[xX][0-9A-Fa-f]+")

    def __init__(
        self,
        ner_model: str = "en_core_web_sm",
        *,
        model_name: str | None = None,
    ) -> None:
        """Initialize the PII redactor.

        Args:
            ner_model: spaCy language model name to load for Layer 2 NER.
                Defaults to 'en_core_web_sm'. If loading fails, Layer 1 regex
                redaction remains active and a warning is logged.
            model_name: Optional alias for ner_model kept for backward compatibility.

        """
        effective_model = model_name if model_name is not None else ner_model
        self._model_name = effective_model
        self._nlp = None

        try:
            import spacy

            self._nlp = spacy.load(effective_model)
        except Exception as exc:
            logger.warning(
                "spaCy model '%s' could not be loaded: %s. "
                "Contextual NER layer disabled; deterministic regex layer active.",
                effective_model,
                exc,
            )

    def _redact_ipv6_spans(self, text: str) -> tuple[str, int]:
        """Redact valid IPv6 addresses while avoiding forensic hex/symbol false positives.

        Args:
            text: Input string to scan for IPv6 candidates.

        Returns:
            Tuple of `(redacted_text, replacement_count)`.

        """
        parts: list[str] = []
        last_idx = 0
        count = 0
        text_len = len(text)

        for match in self._IPV6_PATTERN.finditer(text):
            s, e = match.span()
            candidate = text[s:e]

            if s > 0 and (text[s - 1].isalnum() or text[s - 1] in "_:"):
                continue
            if s >= 2 and text[s - 2 : s].lower() == "0x":
                continue
            if e < text_len and (text[e].isalnum() or text[e] in "_:"):
                continue

            if candidate == "::":
                prev_ok = s == 0 or text[s - 1] in " \t\n([,=\"'"
                next_ok = e == text_len or text[e] in " \t\n)],;/\"'"
                if not (prev_ok and next_ok):
                    continue
            elif "::" in candidate:
                if candidate.count("::") != 1 or ":::" in candidate:
                    continue
                if "." not in candidate:
                    non_empty_groups = [g for g in candidate.split(":") if g]
                    if not (1 <= len(non_empty_groups) <= 7):
                        continue

            parts.append(text[last_idx:s])
            parts.append("[REDACTED_IP]")
            last_idx = e
            count += 1

        if count == 0:
            return text, 0
        parts.append(text[last_idx:])
        return "".join(parts), count

    def _redact_e164_spans(self, text: str) -> tuple[str, int]:
        """Redact E.164 international phone numbers with explicit boundary checks.

        Args:
            text: Input string to scan for E.164 phone numbers.

        Returns:
            Tuple of `(redacted_text, replacement_count)`.

        """
        parts: list[str] = []
        last_idx = 0
        count = 0
        text_len = len(text)

        for match in self._E164_PHONE_PATTERN.finditer(text):
            s, e = match.span()
            if s > 0 and text[s - 1] not in " \t\r\n(,:=\"'":
                continue
            if e < text_len and text[e].isalnum():
                continue
            if (
                e + 1 < text_len
                and text[e] in "-."
                and text[e + 1].isdigit()
            ):
                continue

            parts.append(text[last_idx:s])
            parts.append("[REDACTED_PHONE]")
            last_idx = e
            count += 1

        if count == 0:
            return text, 0
        parts.append(text[last_idx:])
        return "".join(parts), count

    def redact_with_stats(self, text: str) -> tuple[str, int]:
        """Redact PII from the provided string and return the redaction count.

        Args:
            text: Input string potentially containing PII.

        Returns:
            Tuple of `(sanitized_text, redaction_count)` where `redaction_count`
            equals the exact number of newly substituted Layer-1 and Layer-2 spans.

        """
        if not text:
            return text, 0

        total_count = 0

        # Layer 1: Deterministic regex substitutions in fixed precedence order
        redacted, c = self._EMAIL_PATTERN.subn("[REDACTED_EMAIL]", text)
        total_count += c

        redacted, c = self._AMEX_PATTERN.subn("[REDACTED_CC]", redacted)
        total_count += c

        redacted, c = self._CC_PATTERN.subn("[REDACTED_CC]", redacted)
        total_count += c

        redacted, c = self._SSN_PATTERN.subn("[REDACTED_SSN]", redacted)
        total_count += c

        redacted, c = self._MAC_PATTERN.subn("[REDACTED_MAC]", redacted)
        total_count += c

        redacted, c = self._redact_ipv6_spans(redacted)
        total_count += c

        redacted, c = self._IPV4_PATTERN.subn("[REDACTED_IP]", redacted)
        total_count += c

        redacted, c = self._redact_e164_spans(redacted)
        total_count += c

        redacted, c = self._PHONE_PATTERN.subn("[REDACTED_PHONE]", redacted)
        total_count += c

        # Layer 2: spaCy NER contextual substitutions
        if self._nlp is not None:
            # Replace oversized non-whitespace tokens (>=500 chars) with equal-length
            # spaces in a temporary view for spaCy so NER stays linear-time without
            # shifting character offsets in `redacted`.
            ner_parts: list[str] = []
            last_idx = 0
            for match in self._OVERSIZED_TOKEN_PATTERN.finditer(redacted):
                start, end = match.span()
                ner_parts.append(redacted[last_idx:start])
                ner_parts.append(" " * (end - start))
                last_idx = end
            ner_input = "".join(ner_parts) + redacted[last_idx:] if ner_parts else redacted

            if ner_input.strip():
                doc = self._nlp(ner_input)
                placeholder_spans = [
                    (m.start(), m.end())
                    for m in self._PLACEHOLDER_PATTERN.finditer(redacted)
                ]
                # Filter entities and avoid re-redacting or overlapping existing placeholders
                ents = [
                    ent
                    for ent in doc.ents
                    if ent.label_ in self._NER_ENTITY_LABELS
                    and "REDACTED_" not in ent.text
                    and not self._HEX_LITERAL_PATTERN.fullmatch(ent.text.strip())
                    and not any(
                        ent.start_char < pe and ent.end_char > ps
                        for ps, pe in placeholder_spans
                    )
                ]
                # Sort in reverse start char order to prevent offset drift
                ents.sort(key=lambda e: e.start_char, reverse=True)

                for ent in ents:
                    placeholder = f"[REDACTED_{ent.label_}]"
                    redacted = (
                        redacted[: ent.start_char]
                        + placeholder
                        + redacted[ent.end_char :]
                    )
                    total_count += 1

        return redacted, total_count

    def redact(self, text: str) -> str:
        """Redact PII from the provided string using dual-layer pipeline.

        Args:
            text: Input string potentially containing PII.

        Returns:
            Sanitized string with PII replaced by redaction placeholders.

        """
        return self.redact_with_stats(text)[0]

    def redact_dict_with_stats(
        self,
        record: Dict[str, Any],
        *,
        max_depth: int = 64,
    ) -> tuple[Dict[str, Any], int]:
        """Redact all string values in a nested dictionary structure iteratively.

        Args:
            record: Mapping of keys to values (can be nested with dicts/lists).
            max_depth: Maximum container nesting depth to traverse before
                truncating deeper containers with `"[TRUNCATED_DEPTH]"`.

        Returns:
            Tuple of `(redacted_dict, total_redaction_count)`. Original is not mutated.

        """
        if max_depth <= 0:
            return {}, 0

        root_out: Dict[str, Any] = {}
        total_count = 0
        stack: list[tuple[dict[str, Any] | list[Any], dict[str, Any] | list[Any], int]] = [
            (record, root_out, 0)
        ]

        while stack:
            src, dst, depth = stack.pop()
            entries = src.items() if isinstance(src, dict) else enumerate(src)
            for key_or_idx, val in entries:
                if isinstance(val, str):
                    redacted_val, count = self.redact_with_stats(val)
                    dst[key_or_idx] = redacted_val  # type: ignore[index]
                    total_count += count
                elif isinstance(val, (dict, list)):
                    if depth + 1 >= max_depth:
                        dst[key_or_idx] = "[TRUNCATED_DEPTH]"  # type: ignore[index]
                    elif isinstance(val, dict):
                        child_dict: Dict[str, Any] = {}
                        dst[key_or_idx] = child_dict  # type: ignore[index]
                        stack.append((val, child_dict, depth + 1))
                    else:
                        child_list: list[Any] = [None] * len(val)
                        dst[key_or_idx] = child_list  # type: ignore[index]
                        stack.append((val, child_list, depth + 1))
                else:
                    dst[key_or_idx] = val  # type: ignore[index]

        return root_out, total_count

    def redact_dict(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """Redact all string values in a dictionary structure iteratively.

        Args:
            record: Mapping of keys to values (can be nested with dicts/lists).

        Returns:
            New dictionary with all string values redacted. Original is not mutated.

        """
        return self.redact_dict_with_stats(record)[0]
