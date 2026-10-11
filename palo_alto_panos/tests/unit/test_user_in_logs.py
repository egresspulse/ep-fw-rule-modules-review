"""Security item S-N6: the user name of a user and password is never logged.

A.5 lists `username` among the secret fields. The pilot logged it at DEBUG
in the key request body (`user`), in the commit target (`<member>`) and in
the job answers (`<user>`). It is now redacted from every log line, by name
(`user`, `username`) and by value; it is not removed from results, where it
is also the commit administrator.
"""

from __future__ import annotations

import json
import logging

import pytest
from fakefw import FakeFirewall
from support import adapter_with, block_payload, make_context

from palo_alto_panos.transport import LOGGER_NAME

USER = "ep-uniq-svc-acct"
PASSWORD = "Pw-123-not-real"


def test_the_user_name_reaches_no_log_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """S-N6: a full apply with a user and password, logged at DEBUG."""
    fw = FakeFirewall()
    fw.passwords[USER] = PASSWORD
    ctx = make_context(
        vendor_options={"rest_version": "v11.1"},
        credentials={"kind": "user_password", "username": USER, "password": PASSWORD},
    )
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        result = adapter_with(fw, proven=False).apply_block_rule(ctx, block_payload())
    assert any(r.is_xml("keygen") for r in fw.received)
    assert any(r.is_xml("commit") for r in fw.received)
    assert caplog.records
    leaked = [r.levelname for r in caplog.records if USER in r.getMessage()]
    assert leaked == []
    assert (result.succeeded, result.state) == (True, "enforced")


def test_the_answer_of_the_key_request_is_never_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """S-N8: no part of the keygen answer appears at DEBUG."""
    fw = FakeFirewall()
    fw.passwords[USER] = PASSWORD
    ctx = make_context(
        vendor_options={"rest_version": "v11.1"},
        credentials={"kind": "user_password", "username": USER, "password": PASSWORD},
    )
    with caplog.at_level(logging.DEBUG, logger=LOGGER_NAME):
        result = adapter_with(fw).authenticate(ctx)
    assert result.verified is True
    bodies = [
        json.loads(r.getMessage())
        for r in caplog.records
        if '"http_body"' in r.getMessage()
    ]
    assert bodies
    for body in bodies:
        assert body["response_body"] == "(omitted: answer of the key request)"
    assert not [r for r in caplog.records if "<result>" in r.getMessage()]
