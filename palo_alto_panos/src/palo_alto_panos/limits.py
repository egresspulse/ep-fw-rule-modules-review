"""The fixed ceilings of OD-SIZE, decided by the Client on 2026-10-11.

Each is a constant the Client may change when it integrates the module. An
answer over a ceiling is `VENDOR_ERROR`: it is never cut and then read. A
string of firewall text that is returned to the caller is cut to the last
ceiling, and only after redaction (A.8), so a cut never leaves part of a
secret behind.
"""

from __future__ import annotations

from typing import List, Optional

# The largest answer the module reads, in bytes. A larger one is refused
# before it is parsed, which also bounds the memory a parse can take
# (security finding F5).
MAX_ANSWER_BYTES = 4 * 1024 * 1024

# The largest number of entries a list answer may hold (the REST list of
# rules, the rule entries of the running configuration).
MAX_LIST_ENTRIES = 10_000

# The longest string of firewall text the module returns to the caller: the
# answer excerpt, the error detail, a name or member read from the firewall,
# and the model, serial and version of the health check.
MAX_RETURNED_CHARACTERS = 1024


def bounded(text: str) -> str:
    """Return a text of firewall origin cut to the returned-string ceiling.

    The caller has already redacted the text; this cut comes after.
    """
    return text[:MAX_RETURNED_CHARACTERS]


def bounded_or_none(text: Optional[str]) -> Optional[str]:
    """Return `bounded(text)`, or None for None."""
    return None if text is None else bounded(text)


def bounded_list(texts: List[str]) -> List[str]:
    """Return a list of firewall strings, each cut to the ceiling."""
    return [bounded(text) for text in texts]
