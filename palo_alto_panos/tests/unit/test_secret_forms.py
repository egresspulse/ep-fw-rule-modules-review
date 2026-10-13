"""A.8: every secret, in every form a text may carry it, stays out.

The firewall answer is the party that echoes a secret here: a hostile or
broken device that repeats the key or the password in its answer. Each test
feeds one secret in one of the forms A.8 lists through a whole public method
and searches the result, every log line (DEBUG included) and any exception
text for the secret and for any piece of it that a cut could leave over.

The forms: as sent; URL-encoded; JSON-escaped; XML-escaped; inside an XML
element whose start tag carries an attribute or a space; inside a text that
is cut to a shorter length (the secret straddles the cut of the result
excerpt and of the DEBUG log line); and with a line break at its end.
"""

from __future__ import annotations

import html
import json
import logging
from typing import Dict, List
from urllib.parse import quote

import pytest
from support import (
    ScriptedWire,
    adapter_with,
    make_context,
    xml_answer,
)

from palo_alto_panos import adapter as adapter_module
from palo_alto_panos import transport
from palo_alto_panos.transport import LOGGER_NAME, WireResponse

# Secrets made of the characters escaping changes. The API key must be safe
# in an HTTP header (no space); the password may hold anything printable.
API_KEY = "Qz7/Kp+Wm&Lx<Rv>Ty\"Hb'Nc=Jd9-api"
PASSWORD = "Pw3/Gh+Xe&Zo<Ub> Fi\"Vk'Ly=Mq8-pw"
ISSUED_KEY = "Ik5/Sd+Aq&Bw<Ce>Rt\"Yu'Op=Lk2-iss"
WINDOW = 8
# The cut of a DEBUG body line; read with a default so that this test also
# runs, and fails, against a module that cut before it redacted.
DEBUG_BODY_CHARACTERS = getattr(transport, "DEBUG_BODY_CHARACTERS", 4096)


def _forms(secret: str) -> Dict[str, str]:
    """Return the spellings of A.8 for one secret."""
    return {
        "as sent": secret,
        "url-encoded": quote(secret, safe=""),
        "json-escaped": json.dumps(secret)[1:-1],
        "json-escaped slashes": json.dumps(secret)[1:-1].replace("/", "\\/"),
        "xml-escaped": html.escape(secret, quote=False),
        "line break at its end": secret + "\n",
    }


def _pieces(secret: str) -> List[str]:
    """Return every run of WINDOW characters of every spelling of a secret."""
    pieces = set()
    for spelling in _forms(secret).values():
        text = spelling.strip()
        for start in range(0, max(1, len(text) - WINDOW + 1)):
            pieces.add(text[start : start + WINDOW])
    return sorted(pieces)


def _json_echo(text: str, at: int = 40) -> str:
    """Return a REST error body whose message holds `text` at offset `at`."""
    prefix = '{"code":3,"message":"'
    return prefix + "x" * max(0, at - len(prefix)) + text + '"}'


def _xml_echo(inner: str) -> str:
    """Return an XML API error answer that holds `inner` in its message."""
    return f"<response status='error'><msg><line>{inner}</line></msg></response>"


def _bodies(spelling: str) -> List[object]:
    """Return answers that hold one spelling literally, in several shapes.

    A REST error body, an XML API error, and an XML answer whose elements
    carry an attribute or a space in the start tag. A spelling that breaks
    the JSON or the XML makes the answer unreadable, and the excerpt and the
    DEBUG line then carry the raw text, which is just as good a test.
    """
    texts = [
        '{"code":3,"message":"echo ' + spelling + '"}',
        f"<response status='error'><msg><line>{spelling}</line></msg></response>",
        "<response status='error'><msg a='1'>refused</msg>"
        f"<key type='api'>{spelling}</key><key >{spelling}</key>"
        f"<line\n>{spelling}</line></response>",
    ]
    return [WireResponse(400, {}, text.encode("utf-8")) for text in texts]


def _cut_bodies(secret: str) -> List[object]:
    """Return answers whose secret straddles the excerpt cut and the log cut.

    The answers are plain text, as a broken device or a proxy page would
    send, so that the secret stands in the body exactly as sent.
    """
    bodies = []
    for cut in (adapter_module.EXCERPT_CHARACTERS, DEBUG_BODY_CHARACTERS):
        text = "x" * (cut - WINDOW // 2) + secret + " tail"
        bodies.append(WireResponse(502, {}, text.encode("utf-8")))
    return bodies


def _assert_clean(secret: str, everything: str) -> None:
    """Fail when the secret or a piece of it is found in the text."""
    found = [piece for piece in _pieces(secret) if piece in everything]
    assert found == []


def _run(context_kind: str, answer: object, caplog: pytest.LogCaptureFixture) -> str:
    """Drive health_check against one echo; return all text that left."""
    if context_kind == "api_key":
        ctx = make_context(credentials={"kind": "api_key", "api_key": API_KEY})
        steps = [answer]
    else:
        ctx = make_context(
            credentials={
                "kind": "user_password",
                "username": "ep-firewall-svc",
                "password": PASSWORD,
            },
            vendor_options={"rest_version": "v11.1"},
        )
        key_answer = xml_answer(
            "<response status='success'><result>"
            f"<key>{html.escape(ISSUED_KEY, quote=False)}</key>"
            "</result></response>"
        )
        steps = [key_answer, answer]
    # The echo answers every retry of the request as well (a 5xx is retried).
    wire = ScriptedWire(steps, repeat_last=True)
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        try:
            result = adapter_with(wire).health_check(ctx)
            text = json.dumps(result.to_dict())
        except Exception as error:  # the text of an escaped exception counts
            text = f"{type(error).__name__}: {error}"
    return text + "\n" + caplog.text


@pytest.mark.parametrize("form", list(_forms(API_KEY)))
def test_api_key_in_every_form_stays_out(
    form: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A.8, finding F4: the API key of the context, echoed in each form."""
    spelling = _forms(API_KEY)[form]
    for answer in _bodies(spelling):
        _assert_clean(API_KEY, _run("api_key", answer, caplog))


@pytest.mark.parametrize("form", list(_forms(PASSWORD)))
def test_password_in_every_form_stays_out(
    form: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A.8: the password of a user_password context, echoed in each form."""
    spelling = _forms(PASSWORD)[form]
    for answer in _bodies(spelling):
        _assert_clean(PASSWORD, _run("user_password", answer, caplog))


@pytest.mark.parametrize("form", list(_forms(ISSUED_KEY)))
def test_issued_key_in_every_form_stays_out(
    form: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A.8: a key the firewall issued during the call, echoed in each form."""
    spelling = _forms(ISSUED_KEY)[form]
    for answer in _bodies(spelling):
        _assert_clean(ISSUED_KEY, _run("user_password", answer, caplog))


@pytest.mark.parametrize(
    "kind, secret",
    [("api_key", API_KEY), ("user_password", PASSWORD)],
)
def test_secret_cut_by_the_excerpt_or_the_log_line_leaves_no_piece(
    kind: str, secret: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A.8, finding F4: a cut made after redaction leaves nothing to find.

    The secret straddles the cut of the result excerpt in one answer and the
    cut of the DEBUG log line in the other. The pilot cut first and left the
    front of the secret in both places.
    """
    for answer in _cut_bodies(secret):
        _assert_clean(secret, _run(kind, answer, caplog))


def test_token_kind_is_refused_and_its_secret_stays_out(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A.5, A.8: the token kind is VALIDATION and the token goes nowhere."""
    token = "Tk1/Zz+Qq&Ww<Ee>Rr-token"
    ctx = make_context(credentials={"kind": "token", "token": token})
    wire = ScriptedWire([])
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        result = adapter_with(wire).health_check(ctx)
    assert result.error_class == "VALIDATION"
    assert wire.sent == []
    _assert_clean(token, json.dumps(result.to_dict()) + caplog.text)
