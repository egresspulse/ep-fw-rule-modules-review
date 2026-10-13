"""Unit tests for the one redaction function (A.2.12, A.8).

Each credential kind of the common contract is fed through the function and
through the module's logger; a test fails if the secret survives anywhere.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List
from urllib.parse import quote, quote_plus

import pytest
from support import (
    FAKE_API_KEY,
    FAKE_PASSWORD,
    FAKE_TOKEN,
    FakeClock,
    ScriptedWire,
    xml_answer,
)

from cisco_fmc.redact import MARKER, redact
from cisco_fmc.transport import (
    LOGGER_NAME,
    Deadline,
    HttpRequest,
    Transport,
)

CREDENTIALS: List[Dict[str, Any]] = [
    {"kind": "api_key", "api_key": FAKE_API_KEY},
    {"kind": "token", "token": FAKE_TOKEN},
    {"kind": "user_password", "username": "ep-firewall-svc", "password": FAKE_PASSWORD},
]
SECRET_OF = {
    "api_key": FAKE_API_KEY,
    "token": FAKE_TOKEN,
    "user_password": FAKE_PASSWORD,
}


@pytest.mark.parametrize("credentials", CREDENTIALS, ids=lambda c: str(c["kind"]))
def test_credential_block_is_redacted_by_field_name(
    credentials: Dict[str, Any],
) -> None:
    """A credential block loses its secret even when no secret is named."""
    cleaned = redact({"credentials": credentials})
    assert SECRET_OF[credentials["kind"]] not in json.dumps(cleaned)
    assert cleaned["credentials"]["kind"] == credentials["kind"]
    assert MARKER in json.dumps(cleaned)


@pytest.mark.parametrize("credentials", CREDENTIALS, ids=lambda c: str(c["kind"]))
def test_secret_is_redacted_by_value_wherever_it_appears(
    credentials: Dict[str, Any],
) -> None:
    """A known secret is removed from free text, nested values and bytes."""
    secret = SECRET_OF[credentials["kind"]]
    value = {
        "note": f"the firewall echoed {secret} in an error",
        "nested": [{"deep": (f"x{secret}y",)}],
        "raw": f"prefix {secret}".encode("utf-8"),
        "count": 3,
    }
    cleaned = redact(value, [secret])
    assert secret not in json.dumps(cleaned)
    assert cleaned["count"] == 3
    assert cleaned["note"] == f"the firewall echoed {MARKER} in an error"


@pytest.mark.parametrize("credentials", CREDENTIALS, ids=lambda c: str(c["kind"]))
def test_each_credential_kind_through_the_logger(
    credentials: Dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    """A.8: a request that carries the secret everywhere logs none of it.

    The secret travels in the key header, in the form body, in the query
    and in the answer; the log is captured at DEBUG, where bodies appear.
    """
    secret = SECRET_OF[credentials["kind"]]
    clock = FakeClock()
    answer = xml_answer(
        f"<response status='success'><result><key>{secret}</key>"
        f"<msg>echo {secret}</msg></result></response>"
    )
    transport = Transport(
        ScriptedWire([answer]),
        "https://fw.lab.example",
        clock=clock,
        sleep=clock.sleep,
        jitter=lambda low, high: high,
        secrets={secret},
        log_fields={"request_id": "r-1", "method": "authenticate"},
    )
    request = HttpRequest(
        "POST",
        "/api/",
        query=(("type", "token"), ("echo", secret)),
        form=(("user", "ep-firewall-svc"), ("password", secret)),
        label="token",
    )
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        transport.send(request, Deadline(clock, 10), {"X-auth-access-token": secret})
    assert len(caplog.records) == 2
    for record in caplog.records:
        line = record.getMessage()
        assert secret not in line
        assert quote_plus(secret) not in line
        fields = json.loads(line)
        assert fields["request_id"] == "r-1"
    assert MARKER in caplog.records[1].getMessage()


def test_password_with_reserved_characters_is_redacted_in_encoded_form() -> None:
    """A form body carries the password URL-encoded; that form goes too."""
    secret = "FAKE pass&word=1/not+real"
    for encoded in (quote(secret, safe=""), quote_plus(secret)):
        text = f"user=ep-firewall-svc&password={encoded}&other=1"
        cleaned = redact(text, [secret])
        assert encoded not in cleaned
        assert cleaned.endswith("&other=1")


def test_field_names_are_enough_without_a_known_secret() -> None:
    """Text in the shapes the module meets is cleaned by name alone."""
    samples = {
        # A.5 lists the user name as a secret field (security item S-N6).
        "user=u&password=FAKE-1&x=1": f"user={MARKER}&password={MARKER}&x=1",
        "/api/?type=token&key=FAKE-2": "/api/?type=token&key=" + MARKER,
        '{"api_key": "FAKE-3", "a": 1}': '{"api_key": "' + MARKER + '", "a": 1}',
        "<result><key>FAKE-4</key></result>": "<result><key>"
        + MARKER
        + "</key></result>",
        "X-auth-access-token: FAKE-5": "X-auth-access-token: " + MARKER,
        "Authorization: Basic RkFLRQ==": "Authorization: " + MARKER,
    }
    for text, expected in samples.items():
        assert redact(text) == expected
    headers = redact({"X-auth-access-token": "FAKE-6", "Accept": "application/json"})
    assert headers == {"X-auth-access-token": MARKER, "Accept": "application/json"}


def test_text_that_only_looks_similar_is_left_alone() -> None:
    """Names of rules and objects are not credentials."""
    text = "/restapi/v11.1/Policies/SecurityRules?location=vsys&name=EP-monkey=1"
    assert redact(text) == text
    assert redact({"name": "EP-token-ring", "limit": 1}) == {
        "name": "EP-token-ring",
        "limit": 1,
    }


def test_empty_secrets_and_other_types_are_harmless() -> None:
    """An empty secret must not shred the text; numbers pass through."""
    assert redact("abc", ["", ""]) == "abc"
    assert redact(None) is None
    assert redact(12.5) == 12.5
    assert redact(("a", "b")) == ["a", "b"]


def test_longer_secret_is_replaced_before_a_secret_it_contains() -> None:
    """A secret that contains another leaves no tail behind."""
    cleaned = redact("value FAKE-ABC-DEF end", ["FAKE-ABC", "FAKE-ABC-DEF"])
    assert cleaned == f"value {MARKER} end"


def test_lower_case_percent_escapes_of_a_secret_are_redacted() -> None:
    """S-N7: "%2f" as well as "%2F", for both URL encodings."""
    secret = "FAKE/key+value=="
    for echoed in ("FAKE%2fkey%2bvalue%3d%3d", "FAKE%2fkey%2bvalue%3d%3d&x=1"):
        assert secret not in redact(echoed, [secret])
        assert "%2f" not in redact(echoed, [secret])
    assert redact("FAKE%2Fkey%2Bvalue%3D%3D", [secret]) == MARKER


def test_a_key_with_a_slash_encoded_with_the_slash_kept_is_redacted() -> None:
    """R2-S-F7: "a/b+c" echoed as "a/b%2Bc" (quote with its default safe)."""
    secret = "FAKE/key+value=="
    echoed = "url=https://fw/api?key=x&echo=FAKE/key%2Bvalue%3D%3D&z=1"
    assert "FAKE/key%2Bvalue" not in redact(echoed, [secret])
    assert redact("FAKE/key%2bvalue%3d%3d", [secret]) == MARKER
