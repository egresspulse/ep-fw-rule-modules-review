"""Evidence for candidates that were REJECTED: the control holds.

R1 a 3xx answer is not followed; R2 proxy variables of the environment are
not used; R3 a wrong CA bundle is TLS; R4 a DOCTYPE or ENTITY declaration is
refused before parsing, also behind an encoding declaration; R5 deep XML
nesting is parsed without a crash.
"""

import pytest

from conftest import (
    CountingListener,
    TlsServer,
    http_answer,
    make_context,
)

from palo_alto_panos import PaloAltoPanosAdapter
from palo_alto_panos.xmlapi import XmlRefusedError, parse_answer


def test_redirect_is_not_followed(pki):
    target = CountingListener()
    location = f"Location: https://127.0.0.1:{target.port}/\r\n"

    def redirect(conn, head):
        conn.sendall(http_answer("302 Found", b"", location))

    server = TlsServer(pki, redirect)
    try:
        ctx = make_context(
            mgmt_url=f"https://127.0.0.1:{server.port}", ca_pem=pki["ca_pem"]
        )
        result = PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.close()
        target.close()
    assert result.vendor_response.http_status == 302
    assert result.error_class == "VENDOR_ERROR"
    assert target.connections == 0


def test_proxy_environment_is_ignored(pki, monkeypatch):
    proxy = CountingListener()
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)

    def ok(conn, head):
        conn.sendall(http_answer("200 OK", b"{}"))

    server = TlsServer(pki, ok)
    try:
        ctx = make_context(
            mgmt_url=f"https://127.0.0.1:{server.port}", ca_pem=pki["ca_pem"]
        )
        PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.close()
        proxy.close()
    assert proxy.connections == 0
    assert server.connections >= 1


def test_wrong_ca_is_tls(pki, tmp_path):
    import subprocess

    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-256", "-nodes", "-keyout", "o.key", "-out", "o.pem",
         "-days", "2", "-subj", "/CN=other-ca",
         "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
        check=True, capture_output=True, cwd=tmp_path,
    )

    def ok(conn, head):
        conn.sendall(http_answer("200 OK", b"{}"))

    server = TlsServer(pki, ok)
    try:
        ctx = make_context(
            mgmt_url=f"https://127.0.0.1:{server.port}",
            ca_pem=(tmp_path / "o.pem").read_text(),
        )
        result = PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.close()
    assert result.error_class == "TLS"
    assert server.heads == []


@pytest.mark.parametrize(
    "body",
    [
        b'<!DOCTYPE r [<!ENTITY a "aaaa">]><response status="success">&a;</response>',
        b'<?xml version="1.0"?>\n<!doctype response SYSTEM "file:///etc/passwd">'
        b"<response/>",
        b'<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE r><response/>',
        b"<! DOCTYPE r><response/>",
    ],
)
def test_declarations_are_refused(body):
    with pytest.raises(XmlRefusedError):
        parse_answer(body)


def test_deep_nesting_does_not_crash():
    depth = 200000
    body = b"<response>" + b"<a>" * depth + b"</a>" * depth + b"</response>"
    answer = parse_answer(body)
    assert answer.root.tag == "response"


def test_host_name_mismatch_is_tls(pki):
    # The certificate names 127.0.0.1 only; "localhost" is resolved from the
    # local hosts file.
    def ok(conn, head):
        conn.sendall(http_answer("200 OK", b"{}"))

    server = TlsServer(pki, ok)
    try:
        ctx = make_context(
            mgmt_url=f"https://localhost:{server.port}", ca_pem=pki["ca_pem"]
        )
        result = PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.close()
    assert result.error_class == "TLS"
    assert server.heads == []


def test_no_secret_in_object_representations():
    from palo_alto_panos import Credentials, translate
    from palo_alto_panos.xmlapi import keygen_request

    ctx = make_context(
        credentials=Credentials(
            kind="user_password", username="ep-svc", password="dummy-pass-123"
        )
    )
    keyed = make_context()
    texts = [
        repr(ctx),
        repr(keyed),
        repr(translate.settings_from_context(ctx)),
        repr(translate.settings_from_context(keyed)),
        repr(keygen_request("ep-svc", "dummy-pass-123")),
    ]
    for text in texts:
        assert "dummy-pass-123" not in text
        assert "DUMMYKEY" not in text
