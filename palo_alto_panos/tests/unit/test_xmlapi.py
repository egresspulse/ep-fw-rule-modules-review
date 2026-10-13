"""Unit tests for the XML API requests and the guarded parsing."""

from __future__ import annotations

import pytest

from palo_alto_panos import xmlapi
from palo_alto_panos.xmlapi import XmlRefusedError, parse_answer

JOB = (
    "<response status='success'><result><job><tenq>2026/10/09 10:00:00</tenq>"
    "<id>4</id><user>ep-firewall-svc</user><type>Commit</type><status>ACT</status>"
    "<result>PEND</result><progress>55</progress>"
    "<details><line>first</line><line>second</line></details></job></result></response>"
)


@pytest.mark.parametrize(
    "body",
    [
        b'<!DOCTYPE response [<!ENTITY a "b">]>'
        b'<response status="success">&a;</response>',
        b'<?xml version="1.0"?><!DOCTYPE response SYSTEM "http://192.0.2.1/x.dtd">'
        b'<response status="success"/>',
        b'<!doctype response><response status="success"/>',
        b'<response status="success"><!ENTITY x "y"></response>',
        b'<! DOCTYPE response><response status="success"/>',
    ],
)
def test_answer_with_a_doctype_or_entity_declaration_is_refused(body: bytes) -> None:
    """Section 1.5: refused before the parser sees it."""
    with pytest.raises(XmlRefusedError, match="DOCTYPE or ENTITY"):
        parse_answer(body)


def test_answer_that_hides_a_declaration_in_another_encoding_is_refused() -> None:
    """The guard reads what the parser would read: UTF-16 is not accepted."""
    hidden = '<!DOCTYPE r [<!ENTITY a "b">]><response status="success"/>'
    with pytest.raises(XmlRefusedError, match="NUL"):
        parse_answer(hidden.encode("utf-16"))


@pytest.mark.parametrize("encoding", ["utf-16-le", "utf-16-be", "utf-32-le"])
def test_utf16_answer_without_a_byte_order_mark_is_refused(encoding: str) -> None:
    """OD-XML, security item N1: no BOM, entities declared, still refused.

    The pilot decoded a UTF-16-LE answer without a byte order mark as UTF-8
    (every other byte NUL), the declaration guard did not see the spaced
    out keywords, and the parser expanded the entity.
    """
    hidden = (
        '<?xml version="1.0" encoding="utf-16"?>'
        '<!DOCTYPE r [<!ENTITY e "X">]>'
        '<response status="success"><msg>&e;</msg></response>'
    )
    with pytest.raises(XmlRefusedError, match="NUL"):
        parse_answer(hidden.encode(encoding))


@pytest.mark.parametrize(
    "body",
    [
        b"API Error: Type [config] not authorized for user role.",
        b"\xef\xbb\xbf<response status='success'/>",
        b"x<response status='success'/>",
        b"",
    ],
)
def test_answer_that_does_not_begin_with_a_tag_is_refused(body: bytes) -> None:
    """OD-XML: only white space may precede the first '<'."""
    with pytest.raises(XmlRefusedError, match="begin"):
        parse_answer(body)


def test_nul_byte_in_an_otherwise_utf8_answer_is_refused() -> None:
    """OD-XML: a NUL byte is refused before the encoding is even read."""
    with pytest.raises(XmlRefusedError, match="NUL"):
        parse_answer(b"<response status='success'>\x00</response>")


def test_leading_white_space_is_accepted() -> None:
    """OD-XML: white space before the first '<' is allowed."""
    answer = parse_answer(b" \r\n\t<response status='success'/>")
    assert answer.status == "success"


def test_other_unusable_answers_are_refused() -> None:
    """Not well-formed, the wrong root, or far too large."""
    with pytest.raises(XmlRefusedError, match="well-formed"):
        parse_answer(b"<response status='success'>")
    with pytest.raises(XmlRefusedError, match="well-formed"):
        parse_answer(b"<html><body>502</body>")
    with pytest.raises(XmlRefusedError, match="response element"):
        parse_answer(b"<html><body>502</body></html>")
    with pytest.raises(XmlRefusedError, match="larger"):
        parse_answer(b"<response>" + b" " * xmlapi.MAX_XML_BYTES + b"</response>")


def test_undeclared_entity_is_not_expanded() -> None:
    """Without a declaration an entity reference is a parse error."""
    with pytest.raises(XmlRefusedError):
        parse_answer(b"<response status='success'>&xxe;</response>")


def test_documented_answers_are_parsed() -> None:
    """The vendor's published key, commit and no-changes answers."""
    key = parse_answer(
        b'<response status="success"><result><key>FAKE-KEY-1</key></result></response>'
    )
    assert xmlapi.extract_key(key) == "FAKE-KEY-1"
    commit = parse_answer(
        b'<response status="success" code="19"><result><msg><line>Commit job '
        b"enqueued with jobid 4</line></msg><job>4</job></result></response>"
    )
    assert (commit.status, commit.code) == ("success", "19")
    assert xmlapi.extract_job_id(commit) == "4"
    assert xmlapi.nothing_to_commit(commit) is False
    nothing = parse_answer(
        b'<response status="success" code="19"><msg>There are no changes to '
        b"commit.</msg></response>"
    )
    assert xmlapi.nothing_to_commit(nothing) is True
    assert xmlapi.extract_job_id(nothing) is None
    assert xmlapi.extract_key(nothing) is None
    empty = parse_answer(
        b'<response status="success"><result><key> </key></result></response>'
    )
    assert xmlapi.extract_key(empty) is None


def test_error_text_is_collected_from_msg_and_line() -> None:
    """The text of an error is what the classifier reads."""
    answer = parse_answer(
        b'<response status="error" code="13"><msg><line>first</line>'
        b"<line>second</line></msg></response>"
    )
    assert answer.text == "first; second"
    assert answer.code == "13"


def test_error_that_says_no_changes_is_not_a_no_op_commit() -> None:
    """Only a success answer counts as "nothing to commit"."""
    answer = parse_answer(
        b'<response status="error">'
        b"<msg>There are no changes to commit.</msg></response>"
    )
    assert xmlapi.nothing_to_commit(answer) is False


def test_keygen_request_keeps_the_password_out_of_the_url() -> None:
    """Section 1.3: user and password travel in the form body."""
    request = xmlapi.keygen_request("ep-firewall-svc", "FAKE-PASSWORD-not-real")
    assert request.method == "POST"
    assert request.target() == "/api/?type=keygen"
    body, content_type = request.encoded_body()
    assert body == b"user=ep-firewall-svc&password=FAKE-PASSWORD-not-real"
    assert content_type == "application/x-www-form-urlencoded"


def test_commit_request_is_partial_for_one_administrator() -> None:
    """Section 1.5: partial, by administrator, never full and never forced."""
    request = xmlapi.commit_request("ep-firewall-svc")
    assert dict(request.query) == {
        "type": "commit",
        "action": "partial",
        "cmd": "<commit><partial><admin><member>ep-firewall-svc</member>"
        "</admin></partial></commit>",
    }
    assert request.retry_ambiguous is False
    assert "force" not in request.target()


def test_commit_request_escapes_the_administrator_name() -> None:
    """Defensive: a name can never add an element to the command."""
    request = xmlapi.commit_request("a<force/>&b")
    cmd = dict(request.query)["cmd"]
    assert "<force/>" not in cmd
    assert "a&lt;force/&gt;&amp;b" in cmd


def test_job_and_read_requests() -> None:
    """Section 1.3 and the assumed read requests."""
    job = xmlapi.job_request("4")
    assert dict(job.query) == {
        "type": "op",
        "cmd": "<show><jobs><id>4</id></jobs></show>",
    }
    assert job.retry_ambiguous is True
    jobs = dict(xmlapi.jobs_request().query)
    assert jobs == {"type": "op", "cmd": "<show><jobs><all></all></jobs></show>"}
    info = dict(xmlapi.system_info_request().query)
    assert info == {"type": "op", "cmd": "<show><system><info></info></system></show>"}


RULES = (
    "devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"
    "/rulebase/security/rules"
)


def test_running_reads_are_operational_commands_without_config_prefix() -> None:
    """Decision D1, V1.4 VERIFIED: `type=op`, `show config running`, no /config/.

    Conformance finding 6: the pilot sent `type=config&action=show`, which
    the narrow role is refused with HTTP 403.
    """
    running = dict(xmlapi.running_rule_request("vsys1", "EP-r").query)
    assert running == {
        "type": "op",
        "cmd": "<show><config><running><xpath>"
        + RULES
        + "/entry[@name='EP-r']</xpath></running></config></show>",
    }
    node = dict(xmlapi.rules_node_request("vsys1").query)
    assert node == {
        "type": "op",
        "cmd": "<show><config><running><xpath>"
        + RULES
        + "</xpath></running></config></show>",
    }


def test_job_parsing() -> None:
    """The documented running job, and answers without the job."""
    answer = parse_answer(JOB.encode("ascii"))
    view = xmlapi.parse_job(answer, "4")
    assert view is not None
    assert (view.status, view.result, view.user, view.job_type) == (
        "ACT",
        "PEND",
        "ep-firewall-svc",
        "Commit",
    )
    assert view.details == "first second"
    assert xmlapi.parse_job(answer, "5") is None
    no_id = parse_answer(
        b"<response status='success'><result><job/></result></response>"
    )
    assert xmlapi.parse_jobs(no_id) == []


def test_system_info_parsing() -> None:
    """V1.11 (assumed fields): model, serial and software version."""
    answer = parse_answer(
        b"<response status='success'><result><system><model>PA-VM</model>"
        b"<serial>000000000000001</serial><sw-version>11.1.4</sw-version>"
        b"</system></result></response>"
    )
    assert xmlapi.parse_system_info(answer) == {
        "model": "PA-VM",
        "serial": "000000000000001",
        "software_version": "11.1.4",
    }
    bare = parse_answer(b"<response status='success'><result/></response>")
    assert xmlapi.parse_system_info(bare) == {
        "model": None,
        "serial": None,
        "software_version": None,
    }


def test_running_rule_parsing() -> None:
    """V1.4 (assumed answer): the rule entry of the running configuration."""
    answer = parse_answer(
        b"<response status='success'><result><entry name='EP-r'>"
        b"<source><member>EP-s</member></source>"
        b"<destination><member>EP-d</member></destination>"
        b"<service><member>EP-v</member></service><action>drop</action>"
        b"<disabled>yes</disabled><negate-source>yes</negate-source>"
        b"</entry></result></response>"
    )
    view = xmlapi.parse_running_rule(answer, "EP-r")
    assert view is not None
    assert (view.sources, view.destinations, view.services) == (
        ("EP-s",),
        ("EP-d",),
        ("EP-v",),
    )
    assert (view.action, view.enabled) == ("drop", False)
    assert (view.negate_source, view.negate_destination) == (True, False)
    assert xmlapi.parse_running_rule(answer, "EP-other") is None


def test_no_such_node_is_recognised_and_never_read_as_absence() -> None:
    """V1.4: "No such node" is the answer to a missing rule and a wrong path."""
    by_text = parse_answer(
        b"<response status='error'><msg><line>No such node</line></msg></response>"
    )
    by_code = parse_answer(b"<response status='error' code='7'/>")
    assert xmlapi.no_such_node(by_text) is True
    assert xmlapi.no_such_node(by_code) is False
    assert not hasattr(xmlapi, "running_rule_absent")


def test_rules_node_parsing() -> None:
    """V1.16 (assumed): the rules under result/rules, in order."""
    answer = parse_answer(
        b"<response status='success'><result total-count='2' count='2'><rules>"
        b"<entry name='b'><action>allow</action></entry>"
        b"<entry name='a'><action>drop</action><disabled>yes</disabled></entry>"
        b"</rules></result></response>"
    )
    rules = xmlapi.parse_rules_node(answer)
    assert rules is not None
    assert [(r.name, r.action, r.enabled) for r in rules] == [
        ("b", "allow", True),
        ("a", "drop", False),
    ]
    bare = parse_answer(b"<response status='success'><result/></response>")
    assert xmlapi.parse_rules_node(bare) is None
