"""The one redaction function of the module.

Every log line, every result excerpt, every error text and every recorded
exchange passes through `redact` before it leaves the module (A.2.12, A.8).
The function works in two ways at once, so that neither a new field name nor
an unexpected echo of a secret gets through alone:

1. by value: every secret the call knows (the API key, the password, a key
   obtained during the call) is replaced wherever it appears, also in its
   URL-encoded forms;
2. by name: the value of any field, header, form parameter or XML element
   whose name marks it as a credential is replaced, whatever it holds.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, List, Mapping
from urllib.parse import quote, quote_plus

MARKER = "***REDACTED***"

# Names that mark a credential, compared in lower case.
_SECRET_NAMES = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "key",
        "passwd",
        "password",
        "secret",
        "session",
        "session_id",
        "set-cookie",
        "token",
        "x-pan-key",
    }
)

_NAMES = "|".join(sorted(re.escape(name) for name in _SECRET_NAMES))
# name=value in a query string or a form body.
_FORM_PAIR = re.compile(rf"(?i)(?<![A-Za-z0-9_-])({_NAMES})=([^&\s\"'<>]*)")
# "name": "value" in JSON text.
_JSON_PAIR = re.compile(rf'(?i)("(?:{_NAMES})"\s*:\s*)"(?:[^"\\]|\\.)*"')
# Name: value in a header dump.
_HEADER_PAIR = re.compile(rf"(?im)^(\s*(?:{_NAMES})\s*:\s*)(.+)$")
# <name>value</name> in an XML answer (the key request answers this way).
_XML_PAIR = re.compile(rf"(?is)(<({_NAMES})>)(.*?)(</\2>)")


def _known_forms(secrets: Iterable[str]) -> List[str]:
    """Return each secret with its URL-encoded forms, longest first.

    Longest first, so that a secret that contains another is replaced whole.
    """
    forms = set()
    for secret in secrets:
        if not secret:
            continue
        forms.update({secret, quote(secret, safe=""), quote_plus(secret)})
    return sorted(forms, key=len, reverse=True)


def _redact_text(text: str, forms: List[str]) -> str:
    """Redact one string by value and then by name."""
    for form in forms:
        text = text.replace(form, MARKER)
    text = _XML_PAIR.sub(rf"\g<1>{MARKER}\g<4>", text)
    text = _JSON_PAIR.sub(rf'\g<1>"{MARKER}"', text)
    text = _HEADER_PAIR.sub(rf"\g<1>{MARKER}", text)
    return _FORM_PAIR.sub(rf"\g<1>={MARKER}", text)


def _walk(value: Any, forms: List[str]) -> Any:
    """Redact a value of any JSON-like shape, keeping its shape."""
    if isinstance(value, str):
        return _redact_text(value, forms)
    if isinstance(value, (bytes, bytearray)):
        return _redact_text(bytes(value).decode("utf-8", errors="replace"), forms)
    if isinstance(value, Mapping):
        cleaned = {}
        for name, item in value.items():
            if str(name).lower() in _SECRET_NAMES:
                cleaned[name] = MARKER
            else:
                cleaned[name] = _walk(item, forms)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_walk(item, forms) for item in value]
    return value


def redact(value: Any, secrets: Iterable[str] = ()) -> Any:
    """Return `value` with every credential replaced by the fixed marker.

    Parameters:
        value: a string, bytes, mapping, list or tuple (nested as needed);
            any other value is returned unchanged.
        secrets: the secret values the caller knows; each is removed wherever
            it appears, also URL-encoded.

    Returns:
        The same shape with secrets removed. Bytes come back as text and a
        tuple comes back as a list, because the result is meant for a log
        line or a recording, never for a request.
    """
    return _walk(value, _known_forms(secrets))
