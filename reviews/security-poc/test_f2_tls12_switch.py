"""F2: a context value lowers the TLS floor from 1.3 to 1.2.

Lower-trust party: the tenant, who controls `vendor_options`. Control that
should stop it: the house rule "TLS 1.3 only". `tls_min_version` is accepted
from the context (translate.py VENDOR_OPTION_KEYS and settings_from_context)
and handed to `build_tls_context`, which then accepts TLS 1.2.
"""

import ssl

from conftest import TlsServer, http_answer, make_context

from palo_alto_panos import PaloAltoPanosAdapter, translate
from palo_alto_panos.transport import UrllibWire, WireFailure, WireResponse


def _ok(conn, head):
    conn.sendall(http_answer("200 OK", b"{}"))


def test_context_accepts_tls12_floor():
    settings = translate.settings_from_context(
        make_context(vendor_options={"tls_min_version": "1.2"})
    )
    assert settings.tls_floor == "1.2"


def test_module_completes_a_tls12_handshake_when_asked(pki):
    server = TlsServer(pki, _ok, max_version=ssl.TLSVersion.TLSv1_2)
    try:
        url = f"https://127.0.0.1:{server.port}/"
        default = UrllibWire(pki["ca_pem"]).send(url, "GET", {}, None, 5.0)
        lowered = UrllibWire(pki["ca_pem"], "1.2").send(url, "GET", {}, None, 5.0)
    finally:
        server.close()
    print(f"default floor -> {default!r}")
    print(f"floor 1.2 -> status {getattr(lowered, 'status', None)}, "
          f"server saw {server.versions}")
    assert isinstance(default, WireFailure) and default.kind == "tls"
    assert isinstance(lowered, WireResponse) and lowered.status == 200
    assert "TLSv1.2" in server.versions


def test_adapter_passes_the_floor_to_the_wire():
    seen = []

    def factory(ca_pem, floor):
        seen.append(floor)
        raise ssl.SSLError("stop before any request")

    ctx = make_context(vendor_options={"tls_min_version": "1.2"})
    PaloAltoPanosAdapter(factory).health_check(ctx)
    assert seen == ["1.2"]
