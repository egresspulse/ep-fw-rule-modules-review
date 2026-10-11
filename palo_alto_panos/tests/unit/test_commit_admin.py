"""OD-COMMIT-ADMIN (security item NV2, conformance finding 12).

The partial commit names one administrator, and the pilot took that name
from `vendor_options.commit_admin` unchecked, also overriding the user of a
user and password. A wrong name could commit another administrator's
pending changes (A.2.7). Now: `commit_admin` is required with an API key;
with a user and password it must equal the user name; and before its first
commit in a process the module proves by a read (V1.21, a candidate held in
`assumptions.py`) that the key belongs to that administrator, failing closed
when the read does not prove it.
"""

from __future__ import annotations

from fakefw import ADMIN, FakeFirewall, xml_answer
from support import (
    FAKE_PASSWORD,
    adapter_with,
    block_payload,
    make_context,
    password_context,
)

PROOF = "<show><admins></admins></show>"


def _proofs(fw: FakeFirewall) -> int:
    """Count the V1.21 reads the firewall received."""
    return sum(1 for r in fw.received if r.is_xml("op", PROOF))


def test_user_password_with_another_commit_admin_is_validation_unsent() -> None:
    """OD-COMMIT-ADMIN: with a user and password it must equal the user."""
    fw = FakeFirewall()
    ctx = make_context(
        credentials={
            "kind": "user_password",
            "username": ADMIN,
            "password": FAKE_PASSWORD,
        },
        vendor_options={"rest_version": "v11.1", "commit_admin": "admin"},
    )
    result = adapter_with(fw).activate(ctx)
    assert result.error_class == "VALIDATION"
    assert "commit_admin" in (result.error_detail or "")
    assert fw.received == []


def test_api_key_of_another_administrator_fails_closed_before_any_write() -> None:
    """OD-COMMIT-ADMIN: the proof fails, so no write and no commit happen.

    The key belongs to ep-firewall-svc; the context names `admin`. The pilot
    sent the partial commit for `admin`.
    """
    fw = FakeFirewall()
    fw.passwords["admin"] = "other"
    ctx = make_context(
        vendor_options={"rest_version": "v11.1", "commit_admin": "admin"}
    )
    result = adapter_with(fw, proven=False).apply_block_rule(ctx, block_payload())
    assert result.error_class == "VALIDATION"
    assert "V1.21" in (result.error_detail or "")
    assert fw.writes() == []
    assert _proofs(fw) == 1


def test_proof_is_read_once_per_process_and_before_the_first_commit() -> None:
    """OD-COMMIT-ADMIN: one proof for the adapter's life, ahead of writes."""
    fw = FakeFirewall()
    adapter = adapter_with(fw, proven=False)
    first = adapter.apply_block_rule(make_context(), block_payload())
    assert (first.succeeded, first.state) == (True, "enforced")
    proof_index = next(i for i, r in enumerate(fw.received) if r.is_xml("op", PROOF))
    first_write = next(
        i
        for i, r in enumerate(fw.received)
        if r.path.startswith("/restapi/") and r.method != "GET"
    )
    assert proof_index < first_write
    adapter.remove_block_rule(make_context(), first.rule_id or "")
    adapter.activate(make_context())
    assert _proofs(fw) == 1


def test_proof_read_that_fails_is_its_fault_and_commits_nothing() -> None:
    """Fail closed: a refused proof read ends the call before any write."""
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("op", PROOF),
        xml_answer("API Error: Type [op] not authorized for user role.", 403),
    )
    result = adapter_with(fw, proven=False).activate(make_context())
    assert result.error_class == "PERMISSION_DENIED"
    assert "V1.21" in (result.error_detail or "")
    assert fw.commits() == []


def test_user_password_needs_no_proof_read() -> None:
    """The key the module obtained with the user's password is that user's."""
    fw = FakeFirewall()
    result = adapter_with(fw, proven=False).apply_block_rule(
        password_context(), block_payload()
    )
    assert (result.succeeded, result.state) == (True, "enforced")
    assert _proofs(fw) == 0
    commit = fw.commits()[0]
    assert f"<member>{ADMIN}</member>" in commit


def test_read_only_methods_need_no_proof() -> None:
    """The proof precedes a commit only; reads send none."""
    fw = FakeFirewall()
    adapter = adapter_with(fw, proven=False)
    adapter.verify_status(make_context(), block_payload())
    adapter.health_check(make_context())
    adapter.apply_block_rule(make_context(), block_payload(activate=False))
    assert _proofs(fw) == 0


def _admins_answer(entries: str) -> object:
    """Return a `show admins` answer with the given entries."""
    return xml_answer(
        "<response status='success'><result><admins>"
        f"{entries}</admins></result></response>"
    )


def test_a_person_signed_in_on_the_web_is_not_proved_to_own_the_key() -> None:
    """S-N2: naming a signed-in person must fail closed, nothing committed.

    The key belongs to ADMIN (an API session); the context names admin2, who
    is signed in to the web interface. The pilot's proof accepted any name
    the list held, and the partial commit then named admin2.
    """
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("op", PROOF),
        _admins_answer(
            f"<entry><admin>{ADMIN}</admin><type>XML API</type></entry>"
            "<entry><admin>admin2</admin><from>10.0.0.9</from><type>Web</type>"
            "</entry>"
        ),
    )
    options = {"rest_version": "v11.1", "commit_admin": "admin2"}
    adapter = adapter_with(fw, proven=False)
    result = adapter.apply_block_rule(
        make_context(vendor_options=options), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")
    assert "V1.21" in (result.error_detail or "")
    assert fw.commits() == [] and fw.writes() == []


def test_an_entry_without_a_session_type_fails_the_proof() -> None:
    """S-N2: an answer that does not say the session type proves nothing."""
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("op", PROOF),
        _admins_answer(f"<entry><admin>{ADMIN}</admin></entry>"),
    )
    result = adapter_with(fw, proven=False).apply_block_rule(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.error_class) == (False, "VALIDATION")
    assert "V1.21" in (result.error_detail or "")
    assert fw.commits() == [] and fw.writes() == []


def test_an_api_session_of_the_named_administrator_proves_it() -> None:
    """S-N2: the proof still holds for the key's own API session."""
    fw = FakeFirewall()
    fw.fail(
        lambda r: r.is_xml("op", PROOF),
        _admins_answer(
            f"<entry><admin>{ADMIN}</admin><type>XML API</type></entry>"
            "<entry><admin>admin2</admin><type>Web</type></entry>"
        ),
    )
    result = adapter_with(fw, proven=False).apply_block_rule(
        make_context(), block_payload()
    )
    assert (result.succeeded, result.state) == (True, "enforced")
