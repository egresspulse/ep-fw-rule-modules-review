"""F5: a REST answer far below the 64 MiB read cap costs many times its size.

Lower-trust party: the firewall answer. Control that should stop it: the
read cap `MAX_BODY_BYTES` (64 MiB). The cap bounds bytes, not the objects
`json.loads` builds from them, and `_read_rest` parses every 2xx body whole.
"""

import tracemalloc

from conftest import FakeWire, fake_factory, json_answer, make_context, xml_answer

from palo_alto_panos import PaloAltoPanosAdapter
from palo_alto_panos.transport import MAX_BODY_BYTES

BODY_BYTES = 4 * 1024 * 1024


def test_small_body_large_peak():
    count = BODY_BYTES // 3
    body = '{"result":{"entry":[' + "{}," * count + "{}]}}"
    system = '<response status="success"><result><system/></result></response>'
    wire = FakeWire([json_answer(200, body), xml_answer(system)])
    adapter = PaloAltoPanosAdapter(fake_factory(wire))
    tracemalloc.start()
    adapter.health_check(make_context())
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    ratio = peak / len(body)
    print(f"body={len(body)} bytes peak={peak} bytes ratio={ratio:.1f} "
          f"cap={MAX_BODY_BYTES}")
    assert len(body) < MAX_BODY_BYTES
    assert ratio > 10
