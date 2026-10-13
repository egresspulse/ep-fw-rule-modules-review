"""The one redaction function of the module.

Every log line, every result excerpt, every error text and every recorded
exchange passes through `redact` before it leaves the module (A.2.12, A.8).
The function works in two ways at once, so that neither a new field name nor
an unexpected echo of a secret gets through alone:

1. by value: every secret the call knows (the password, a token obtained
   during the call) is replaced wherever it appears, also in the
   forms a firewall answer or a log line may spell it in: URL-encoded,
   JSON-escaped (with or without escaped slashes), XML-escaped, and without
   a white space at its ends;
2. by name: the value of any field, header, form parameter or XML element
   whose name marks it as a credential is replaced, whatever it holds; an
   XML start tag may carry attributes or spaces.

A text is always redacted whole and cut afterwards (A.8, security finding
F4): a cut made first can split a secret so that neither its value nor its
closing tag or quote is left for the two ways above to find.
"""

from __future__ import annotations

import html
import json
import re
from typing import Any, Iterable, List, Mapping, Set
from urllib.parse import quote, quote_plus

MARKER = "***REDACTED***"
_PERCENT = re.compile(r"%[0-9A-F]{2}")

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
        "user",
        "username",
        "x-auth-access-token",
        "x-auth-refresh-token",
    }
)

_NAMES = "|".join(sorted(re.escape(name) for name in _SECRET_NAMES))
# name=value in a query string or a form body.
_FORM_PAIR = re.compile(rf"(?i)(?<![A-Za-z0-9_-])({_NAMES})=([^&\s\"'<>]*)")
# "name": "value" in JSON text.
_JSON_PAIR = re.compile(rf'(?i)("(?:{_NAMES})"\s*:\s*)"(?:[^"\\]|\\.)*"')
# Name: value in a header dump. Only spaces and tabs around the name and the
# colon: a class that also matched line breaks would let every line start of
# a run of blank lines scan the rest of the text (security item S-N1).
_HEADER_PAIR = re.compile(rf"(?im)^([ \t]*(?:{_NAMES})[ \t]*:[ \t]*)(.*)$")
# <name>value</name> in an XML text (A.8 names this form); the
# start tag may carry attributes or spaces, the end tag a space. The value is
# text and any tag other than this element's own start or end tag (so a
# CDATA section stays inside), matched without a lazy scan to the end of the
# text: a start tag with no end tag fails at the next tag of its name instead
# of rescanning the rest for every occurrence (security item S-N1). The
# quantifiers are possessive: the same matches, without backtracking into a
# long run of text (security item R2-S-F1).
_XML_PAIR = re.compile(
    rf"(?is)(<({_NAMES})(?:\s[^<>]*)?>)([^<]*+(?:<(?!/?\2[\s>/])[^<]*+)*+)(</\2\s*>)"
)


def _spellings(secret: str) -> Set[str]:
    """Return the spellings of one secret that redaction looks for.

    As sent; URL-encoded (two ways, each with upper and lower case percent
    escapes); JSON-escaped, also with "/" escaped as
    JSON allows; XML-escaped with the named and the numeric references for
    quotes; and each of these again for the secret without white space at
    its ends, which an echo of a value with a final line break may drop.
    """
    found: Set[str] = set()
    for value in {secret, secret.strip()}:
        if not value:
            continue
        in_json = json.dumps(value)[1:-1]
        in_xml = html.escape(value, quote=False)
        # quote() with its default keeps "/" as it is, the way a URL path
        # and many clients spell a value (security item R2-S-F7).
        encoded = [quote(value, safe=""), quote(value), quote_plus(value)]
        # A server or a proxy may echo percent escapes in lower case
        # ("%2f" for "%2F"); both spellings are looked for (S-N7).
        found.update(_PERCENT.sub(lambda m: m.group(0).lower(), e) for e in encoded)
        found.update(
            {
                value,
                *encoded,
                in_json,
                in_json.replace("/", "\\/"),
                in_xml,
                html.escape(value, quote=True),
                in_xml.replace('"', "&quot;").replace("'", "&apos;"),
                in_xml.replace('"', "&#34;").replace("'", "&#39;"),
            }
        )
    return found


def _known_forms(secrets: Iterable[str]) -> List[str]:
    """Return every spelling of every secret, longest first.

    Longest first, so that a secret that contains another is replaced whole.
    """
    forms: Set[str] = set()
    for secret in secrets:
        if secret:
            forms.update(_spellings(secret))
    return sorted(forms, key=len, reverse=True)


def _redact_text(text: str, forms: List[str]) -> str:
    """Redact one string by value and then by name."""
    for form in forms:
        text = text.replace(form, MARKER)
    # Each pattern needs one character to match at all; a text without it is
    # left alone, which keeps a 4 MiB answer of blank lines cheap (S-N1).
    if "<" in text:
        text = _XML_PAIR.sub(rf"\g<1>{MARKER}\g<4>", text)
    if '"' in text:
        text = _JSON_PAIR.sub(rf'\g<1>"{MARKER}"', text)
    if ":" in text:
        text = _HEADER_PAIR.sub(rf"\g<1>{MARKER}", text)
    if "=" in text:
        text = _FORM_PAIR.sub(rf"\g<1>={MARKER}", text)
    return text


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
            it appears, in every spelling `_spellings` names.

    Returns:
        The same shape with secrets removed. Bytes come back as text and a
        tuple comes back as a list, because the result is meant for a log
        line or a recording, never for a request.
    """
    return _walk(value, _known_forms(secrets))


def redact_and_cut(value: Any, secrets: Iterable[str], limit: int) -> str:
    """Redact a text whole, then cut it to at most `limit` characters.

    The only way the module shortens a text that may hold a secret: the cut
    comes after the redaction, never before (A.8).
    """
    text = value if isinstance(value, str) else str(redact(value, secrets))
    return str(redact(text, secrets))[:limit]
