"""Post-parse format-string filter for ASA extractor output."""

import logging
import re2

logger = logging.getLogger(__name__)

_FORMAT_SPECIFIER_PATTERN = re2.compile(r"^%[a-zA-Z]$")

_EXACT_BLOCKLIST = {
    "%s",
    "%d",
    "%i",
    "%x",
    "%u",
    "%p",
    "%f",
    "<key>",
    "public",
    "private",
    "(null)",
    "NULL",
    "none",
    "None",
}


def _is_contaminated(val: str) -> bool:
    """Return True if a string matches a format-string or placeholder pattern.

    Args:
        val: Candidate string value.

    Returns:
        True if contaminated, False otherwise.

    """
    return val in _EXACT_BLOCKLIST or bool(_FORMAT_SPECIFIER_PATTERN.match(val))


def filter_record(record: dict) -> dict:
    """Return new dict with format-string contaminated values sanitized.

    Strings matching the blocklist or format-specifier patterns are replaced
    with ``None``. Lists are copied into a new list with contaminated string
    elements removed (never mutating the caller's list). All other types are
    preserved unchanged.

    Args:
        record: Dictionary of extracted values.

    Returns:
        New dict (original not mutated) with contaminated values sanitized.

    """
    filtered = {}
    for key, val in record.items():
        if isinstance(val, str):
            if _is_contaminated(val):
                logger.debug("Filtered contaminated value for key '%s' (len=%d)", key, len(val))
                filtered[key] = None
            else:
                filtered[key] = val
        elif isinstance(val, list):
            clean_list = []
            for item in val:
                if isinstance(item, str) and _is_contaminated(item):
                    logger.debug(
                        "Filtered contaminated list element for key '%s' (len=%d)",
                        key,
                        len(item),
                    )
                else:
                    clean_list.append(item)
            filtered[key] = clean_list
        else:
            filtered[key] = val
    return filtered
