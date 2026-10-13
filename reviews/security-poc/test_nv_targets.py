"""Support for two NEEDS VALIDATION items.

NV1: `mgmt_url` may name any address, loopback included, and the first 300
bytes of whatever answers come back in the result.
NV2: `vendor_options.commit_admin` overrides the signed-in user in the
partial commit, so the module can ask for another administrator's commit.
Whether a PAN-OS device carries that commit out is not shown here.
"""

from urllib.parse import parse_qs, urlsplit

from conftest import (
    FakeWire,
    TlsServer,
    fake_factory,
    http_answer,
    make_context,
    xml_answer,
)

from palo_alto_panos import Credentials, PaloAltoPanosAdapter

PAGE = b"INTERNAL-ONLY status page: build=dummy-1.2.3 owner=dummy-team"


def _internal(conn, head):
    conn.sendall(http_answer("200 OK", PAGE, "Content-Type: text/plain\r\n"))


def test_loopback_target_and_answer_reflected(pki):
    server = TlsServer(pki, _internal)
    try:
        ctx = make_context(
            mgmt_url=f"https://127.0.0.1:{server.port}", ca_pem=pki["ca_pem"]
        )
        result = PaloAltoPanosAdapter().health_check(ctx)
    finally:
        server.close()
    print(f"error_class={result.error_class} excerpt={result.vendor_response.excerpt!r}")
    assert result.vendor_response.excerpt == PAGE.decode()
    assert b"x-pan-key:" in server.heads[0].lower()


def test_commit_admin_overrides_the_signed_in_user():
    keygen = '<response status="success"><result><key>DUMMYKEY</key></result></response>'
    nothing = (
        '<response status="success" code="19">'
        "<msg>There are no changes to commit.</msg></response>"
    )
    wire = FakeWire([xml_answer(keygen), xml_answer(nothing)])
    ctx = make_context(
        credentials=Credentials(
            kind="user_password", username="ep-svc", password="dummy-pass"
        ),
        vendor_options={"commit_admin": "admin"},
    )
    result = PaloAltoPanosAdapter(fake_factory(wire)).activate(ctx)
    form = parse_qs(wire.sent[0]["body"].decode())
    cmd = parse_qs(urlsplit(wire.sent[1]["url"]).query)["cmd"][0]
    print(f"signed in as {form['user'][0]!r}; commit cmd {cmd!r}; "
          f"state={result.state}")
    assert form["user"] == ["ep-svc"]
    assert "<member>admin</member>" in cmd
    assert result.succeeded
