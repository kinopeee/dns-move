"""Offline verification tests: every DNS transport is denied unless mocked."""

import json

import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset
import pytest

from dns_move import aws
from dns_move.cli import main
from dns_move.model import RecordSet, canonical_value
from dns_move.planning import make_plan
from dns_move.verification import verify_records


@pytest.fixture(autouse=True)
def deny_network(monkeypatch):
    def unmocked(*args, **kwargs):
        pytest.fail("An offline verification test attempted an unmocked DNS operation")

    monkeypatch.setattr("dns_move.verification.dns.query.udp", unmocked)
    monkeypatch.setattr("dns_move.verification.dns.query.tcp", unmocked)
    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", unmocked)


def record(name="example.test.", rdtype="A", values=("192.0.2.10",), ttl=300):
    return RecordSet(
        name=name,
        type=rdtype,
        ttl=ttl,
        values=tuple(sorted(canonical_value(rdtype, value, ".") for value in values)),
    )


def rrset(name="example.test.", rdtype="A", values=("192.0.2.10",), ttl=300, rdclass="IN"):
    return dns.rrset.from_text(name, ttl, rdclass, rdtype, *values)


def reply(query, *answers, aa=True, rcode=dns.rcode.NOERROR, truncated=False):
    response = dns.message.make_response(query)
    if aa:
        response.flags |= dns.flags.AA
    else:
        response.flags &= ~dns.flags.AA
    if truncated:
        response.flags |= dns.flags.TC
    response.set_rcode(rcode)
    response.answer.extend(answers)
    return response


def matching_transport(monkeypatch, *, answers=None, aa=True, rcode=dns.rcode.NOERROR):
    calls = []
    if answers is None:
        answers = [rrset()]

    def udp(query, address, **kwargs):
        calls.append((query, address, kwargs))
        return reply(query, *answers, aa=aa, rcode=rcode)

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    return calls


def address_records(rdtype, values):
    return [dns.rdata.from_text(dns.rdataclass.IN, rdtype, value) for value in values]


def test_match_is_direct_authoritative_and_json_serializable(monkeypatch):
    expected = record(values=("192.0.2.10", "192.0.2.11"))
    calls = matching_transport(
        monkeypatch,
        answers=[rrset(name="EXAMPLE.TEST.", values=("192.0.2.11", "192.0.2.10"))],
    )

    report = verify_records([expected], ["198.51.100.53"], timeout=1.25)

    assert report["status"] == "PASS"
    assert report["summary"] == {
        "total": 1, "matched": 1, "mismatched": 0, "errors": 0, "warnings": 0
    }
    row = report["results"][0]
    assert row["authority_ip"] == "198.51.100.53"
    assert row["authoritative"] is True
    assert row["observed"] == ["192.0.2.10", "192.0.2.11"]
    assert row["observed_ttl"] == 300
    assert report["timestamp_utc"].endswith("Z")
    assert row["timestamp_utc"].endswith("Z")
    assert report["servers"][0]["addresses"] == ["198.51.100.53"]
    assert "zone completeness" in report["scope"]
    assert "DNSSEC" in report["scope"]
    assert len(calls) == 1
    query, address, options = calls[0]
    assert address == "198.51.100.53"
    assert query.flags & dns.flags.RD == 0
    assert query.question[0].name.to_text() == expected.name
    assert query.question[0].rdtype == dns.rdatatype.A
    assert options["timeout"] == 1.25
    assert options["ignore_unexpected"] is False
    json.dumps(report)


@pytest.mark.parametrize(
    "records,servers",
    [([], ["198.51.100.53"]), ([record()], []), ([record()], [""]), ([record()], ["  "])],
)
def test_empty_inputs_are_rejected(records, servers):
    with pytest.raises(ValueError):
        verify_records(records, servers)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan"), True, "3"])
def test_timeout_must_be_finite_positive_number(timeout):
    with pytest.raises(ValueError, match="finite positive"):
        verify_records([record()], ["198.51.100.53"], timeout=timeout)


@pytest.mark.parametrize(
    "error",
    [dns.exception.Timeout(), OSError("Network is unreachable"), dns.exception.FormError()],
)
def test_query_errors_are_incomplete(monkeypatch, error):
    def udp(*args, **kwargs):
        raise error

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["errors"] == 1
    assert report["summary"]["matched"] == 0
    row = report["results"][0]
    assert row["status"] == "error"
    assert row["observed"] is None
    assert row["error_type"] == type(error).__name__
    assert "UDP" in row["details"]


@pytest.mark.parametrize("rcode", [dns.rcode.REFUSED, dns.rcode.SERVFAIL, dns.rcode.FORMERR, dns.rcode.NOTAUTH])
def test_dns_error_rcodes_never_match(monkeypatch, rcode):
    matching_transport(monkeypatch, rcode=rcode)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["errors"] == 1
    assert report["results"][0]["response_code"] == dns.rcode.to_text(rcode)


def test_matching_but_non_authoritative_answer_is_incomplete(monkeypatch):
    matching_transport(monkeypatch, aa=False)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["matched"] == 0
    assert report["results"][0]["authoritative"] is False
    assert "AA flag absent" in report["results"][0]["details"]


@pytest.mark.parametrize("rcode", [dns.rcode.NXDOMAIN, dns.rcode.NOERROR])
def test_authoritative_negative_answers_mismatch(monkeypatch, rcode):
    matching_transport(monkeypatch, answers=[], rcode=rcode)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "FAIL"
    assert report["summary"]["mismatched"] == 1
    assert report["results"][0]["observed"] == []
    assert ("NXDOMAIN" if rcode == dns.rcode.NXDOMAIN else "NODATA") in report["results"][0]["details"]


def test_non_authoritative_nxdomain_is_an_error(monkeypatch):
    matching_transport(monkeypatch, answers=[], aa=False, rcode=dns.rcode.NXDOMAIN)
    report = verify_records([record()], ["198.51.100.53"])
    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["mismatched"] == 0


@pytest.mark.parametrize(
    "answer",
    [
        rrset(name="other.example.test."),
        rrset(rdtype="AAAA", values=("2001:db8::10",)),
        rrset(rdtype="TXT", values=('"192.0.2.10"',)),
    ],
)
def test_matching_requires_exact_owner_and_type(monkeypatch, answer):
    matching_transport(monkeypatch, answers=[answer])
    report = verify_records([record()], ["198.51.100.53"])
    assert report["status"] == "FAIL"
    assert report["results"][0]["observed"] == []


def test_cname_and_target_address_do_not_satisfy_a_query(monkeypatch):
    calls = matching_transport(
        monkeypatch,
        answers=[
            rrset(rdtype="CNAME", values=("destination.example.test.",)),
            rrset(name="destination.example.test."),
        ],
    )
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "FAIL"
    row = report["results"][0]
    assert row["observed"] == []
    assert "CNAME target was not followed" in row["details"]
    assert row["answer"][0]["type"] == "CNAME"
    assert len(calls) == 1
    assert calls[0][0].question[0].name.to_text() == "example.test."


def test_cname_rdata_domain_case_is_normalized(monkeypatch):
    expected = record(rdtype="CNAME", values=("destination.example.test.",))
    matching_transport(
        monkeypatch,
        answers=[rrset(rdtype="CNAME", values=("DESTINATION.EXAMPLE.TEST.",))],
    )
    report = verify_records([expected], ["198.51.100.53"])
    assert report["status"] == "PASS"
    assert report["results"][0]["observed"] == ["destination.example.test."]


@pytest.mark.parametrize("mode", ["flag", "exception"])
def test_truncated_udp_retries_identical_query_over_tcp(monkeypatch, mode):
    calls = []

    def udp(query, address, **kwargs):
        calls.append(("udp", query, address))
        response = reply(query, truncated=True)
        if mode == "exception":
            raise dns.message.Truncated(message=response)
        return response

    def tcp(query, address, **kwargs):
        calls.append(("tcp", query, address))
        return reply(query, rrset())

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    monkeypatch.setattr("dns_move.verification.dns.query.tcp", tcp)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "PASS"
    assert report["results"][0]["transport"] == "tcp"
    assert report["results"][0]["udp_truncated"] is True
    assert [call[0] for call in calls] == ["udp", "tcp"]
    assert calls[0][1] is calls[1][1]
    assert calls[0][2] == calls[1][2] == "198.51.100.53"
    assert calls[1][1].flags & dns.flags.RD == 0


@pytest.mark.parametrize("mode", ["timeout", "truncated", "eof"])
def test_tcp_fallback_failures_remain_incomplete(monkeypatch, mode):
    def udp(query, address, **kwargs):
        return reply(query, truncated=True)

    def tcp(query, address, **kwargs):
        if mode == "timeout":
            raise dns.exception.Timeout()
        if mode == "eof":
            raise EOFError("peer closed the stream before a DNS length header")
        return reply(query, rrset(), truncated=True)

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    monkeypatch.setattr("dns_move.verification.dns.query.tcp", tcp)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "INCOMPLETE"
    assert report["results"][0]["transport"] == "tcp"
    assert "TCP" in report["results"][0]["details"]


@pytest.mark.parametrize("server", ["bücher.example", "faß.de", "example\u3002com"])
def test_unicode_authority_hostnames_are_rejected_without_idna_rewriting(server):
    with pytest.raises(ValueError, match="ASCII/Punycode"):
        verify_records([record()], [server], timeout=0.01)


@pytest.mark.parametrize(
    "expected_value,observed_value,status",
    [
        ('"alpha" "beta"', '"alphabeta"', "PASS"),
        ('"CaseSensitive"', '"casesensitive"', "FAIL"),
        ('"a\\000" "b"', '"a" "\\000b"', "PASS"),
        ('"a\\255b"', '"a" "\\255" "b"', "PASS"),
        ('"a\\000b"', '"ab"', "FAIL"),
    ],
)
def test_txt_compares_concatenated_octets_preserving_case(monkeypatch, expected_value, observed_value, status):
    expected = record(rdtype="TXT", values=(expected_value,))
    matching_transport(monkeypatch, answers=[rrset(rdtype="TXT", values=(observed_value,))])
    report = verify_records([expected], ["198.51.100.53"])

    assert report["status"] == status
    assert report["results"][0]["observed"] is not None
    json.dumps(report)  # Byte comparison keys must not leak into JSON output.


@pytest.mark.parametrize("strict,status", [(False, "PASS"), (True, "FAIL")])
def test_ttl_difference_warns_or_fails_as_requested(monkeypatch, strict, status):
    matching_transport(monkeypatch, answers=[rrset(ttl=60)])
    report = verify_records([record()], ["198.51.100.53"], strict_ttl=strict)

    assert report["status"] == status
    row = report["results"][0]
    assert row["expected_ttl"] == 300
    assert row["observed_ttl"] == 60
    assert row["ttl_match"] is False
    assert "TTL differs" in row["details"]
    if strict:
        assert row["status"] == "mismatched"
    else:
        assert row["status"] == "matched"
        assert report["summary"]["warnings"] == 1
        assert len(row["warnings"]) == 1


def test_every_supplied_authority_and_resolved_ip_is_checked(monkeypatch):
    resolutions = []
    queries = []
    expected_records = [record(), record(name="www.example.test.")]

    def resolve(hostname, rdtype, **kwargs):
        resolutions.append((hostname, rdtype, kwargs))
        values = ["198.51.100.1", "198.51.100.1", "198.51.100.2"] if rdtype == "A" else ["2001:db8::1"]
        return address_records(rdtype, values)

    def udp(query, address, **kwargs):
        name = query.question[0].name.to_text()
        queries.append((name, address))
        return reply(query, rrset(name=name))

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    report = verify_records(expected_records, ["NS.EXAMPLE.TEST", "2001:db8::2"], timeout=1.5)

    assert report["status"] == "PASS"
    assert report["summary"]["total"] == 8
    assert report["servers"][0]["addresses"] == ["198.51.100.1", "198.51.100.2", "2001:db8::1"]
    assert [(name, rdtype) for name, rdtype, _ in resolutions] == [
        ("ns.example.test.", "A"), ("ns.example.test.", "AAAA")
    ]
    assert all(options["search"] is False and options["lifetime"] == 1.5 for _, _, options in resolutions)
    assert set(queries) == {
        (name, address)
        for name in ["example.test.", "www.example.test."]
        for address in ["198.51.100.1", "198.51.100.2", "2001:db8::1", "2001:db8::2"]
    }


@pytest.mark.parametrize("first_matches", [True, False])
def test_partial_ip_error_cannot_hide_behind_another_ip(monkeypatch, first_matches):
    def resolve(hostname, rdtype, **kwargs):
        return address_records(rdtype, ["198.51.100.1", "198.51.100.2"] if rdtype == "A" else [])

    def udp(query, address, **kwargs):
        if address == "198.51.100.2":
            raise dns.exception.Timeout()
        values = ("192.0.2.10",) if first_matches else ("192.0.2.99",)
        return reply(query, rrset(values=values))

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == ("INCOMPLETE" if first_matches else "FAIL")
    assert report["summary"]["errors"] == 1
    assert report["summary"]["matched"] == int(first_matches)
    assert report["summary"]["mismatched"] == int(not first_matches)
    assert {row["authority_ip"] for row in report["results"]} == {"198.51.100.1", "198.51.100.2"}


def test_authority_resolution_eof_is_incomplete(monkeypatch):
    def resolve(*args, **kwargs):
        raise EOFError("recursive resolver closed the TCP stream")

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["errors"] == 2
    assert {row["error_type"] for row in report["results"]} == {"EOFError"}


def test_partial_family_resolution_error_is_explicit(monkeypatch):
    def resolve(hostname, rdtype, **kwargs):
        if rdtype == "AAAA":
            raise dns.exception.Timeout()
        return address_records(rdtype, ["198.51.100.1"])

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    calls = matching_transport(monkeypatch)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["matched"] == 1
    assert report["summary"]["errors"] == 1
    error_row = next(row for row in report["results"] if row["status"] == "error")
    assert error_row["stage"] == "resolution"
    assert error_row["address_family"] == "AAAA"
    assert error_row["authority_ip"] is None
    assert report["servers"][0]["resolution_errors"][0]["type"] == "AAAA"
    assert calls[0][1] == "198.51.100.1"


def test_missing_family_without_dns_failure_is_normal(monkeypatch):
    def resolve(hostname, rdtype, **kwargs):
        if rdtype == "AAAA":
            raise dns.resolver.NoAnswer()
        return address_records(rdtype, ["198.51.100.1"])

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    matching_transport(monkeypatch)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "PASS"
    assert report["servers"][0]["resolution_errors"] == []


def test_hostname_without_any_address_is_incomplete(monkeypatch):
    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", lambda *args, **kwargs: [])
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["errors"] == 1
    assert report["servers"][0]["addresses"] == []
    assert report["results"][0]["error_type"] == "NoUsableAddresses"


def test_hostname_resolution_nxdomain_is_not_a_record_mismatch(monkeypatch):
    def resolve(*args, **kwargs):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["mismatched"] == 0
    assert report["summary"]["errors"] == 2
    assert {row["address_family"] for row in report["results"]} == {"A", "AAAA"}


def test_unusable_address_does_not_skip_later_usable_addresses(monkeypatch):
    def resolve(hostname, rdtype, **kwargs):
        return address_records(rdtype, ["0.0.0.0", "198.51.100.1"] if rdtype == "A" else [])

    monkeypatch.setattr("dns_move.verification.dns.resolver.resolve", resolve)
    calls = matching_transport(monkeypatch)
    report = verify_records([record()], ["ns.example.test."])

    assert report["status"] == "INCOMPLETE"
    assert report["summary"]["matched"] == 1
    assert report["summary"]["errors"] == 1
    assert calls[0][1] == "198.51.100.1"


@pytest.mark.parametrize("server", ["2001:0db8:0:0::53", "[2001:db8::53]"])
def test_ipv6_literals_bypass_hostname_resolution(monkeypatch, server):
    calls = matching_transport(monkeypatch)
    report = verify_records([record()], [server])

    assert report["status"] == "PASS"
    assert report["results"][0]["authority_ip"] == "2001:db8::53"
    assert calls[0][1] == "2001:db8::53"


@pytest.mark.parametrize("mode", ["id", "question", "qr"])
def test_malformed_response_identity_is_incomplete(monkeypatch, mode):
    def udp(query, address, **kwargs):
        response = reply(query, rrset())
        if mode == "id":
            response.id ^= 1
        elif mode == "question":
            response.question = dns.message.make_query("different.example.test.", "A").question
        else:
            response.flags &= ~dns.flags.QR
        return response

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)
    report = verify_records([record()], ["198.51.100.53"])

    assert report["status"] == "INCOMPLETE"
    assert "does not match the query" in report["results"][0]["details"]


def parent_soa(name="example.test."):
    return rrset(name=name, rdtype="SOA", values=("ns.example.test. hostmaster.example.test. 1 2 3 4 5",))


def referral_transport(monkeypatch, *authority, flags=0, rcode=dns.rcode.NOERROR, answers=(), soa=None):
    def udp(query, address, **kwargs):
        if query.question[0].rdtype == dns.rdatatype.SOA:
            assert query.question[0].name.to_text() == "example.test."
            assert not query.flags & dns.flags.RD
            assert address == "198.51.100.53"
            return soa(query) if soa else reply(query, parent_soa())
        response = reply(query, *answers, aa=False, rcode=rcode)
        response.flags |= flags
        response.authority.extend(authority)
        return response

    monkeypatch.setattr("dns_move.verification.dns.query.udp", udp)


CHILD = "child.example.test."
CHILD_NS = ("ns1.example.net.", "ns2.example.net.")


def child_ns(name=CHILD, values=CHILD_NS, ttl=300):
    return rrset(name=name, rdtype="NS", values=values, ttl=ttl)


def test_cli_checks_plan_zone_for_nested_delegation(monkeypatch, tmp_path):
    name = "child.branch.example.test."
    expected = record(name=name, rdtype="NS", values=CHILD_NS)
    plan = make_plan([expected], "example.test.")
    source = tmp_path / "plan.json"
    plan.update(phase="plan", allow_update=False, source_inventory_confirmed=True)
    source.write_text(json.dumps(aws.seal(plan)))
    output = tmp_path / "report.json"
    referral_transport(monkeypatch, child_ns(name=name), soa=lambda q: reply(q, truncated=True))

    def tcp(query, address, **kwargs):
        assert address == "198.51.100.53"
        assert query.question[0].name.to_text() == "example.test."
        assert query.question[0].rdtype == dns.rdatatype.SOA
        assert not query.flags & dns.flags.RD
        return reply(query, parent_soa())

    monkeypatch.setattr("dns_move.verification.dns.query.tcp", tcp)
    assert main(["verify", "--plan", str(source), "--server", "198.51.100.53", "--out", str(output)]) == 0
    report = json.loads(output.read_text())
    assert report["status"] == "PASS"
    assert report["results"][0]["transport"] == "udp"


def test_referral_requires_explicit_parent_zone(monkeypatch):
    referral_transport(monkeypatch, child_ns())
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"])
    assert report["status"] == "INCOMPLETE"


def test_soa_in_authority_disqualifies_referral(monkeypatch):
    def unexpected_query(query):
        pytest.fail("NODATA must be rejected before the parent SOA lookup")

    referral_transport(monkeypatch, child_ns(), parent_soa(), soa=unexpected_query)
    expected = record(name=CHILD, rdtype="NS", values=CHILD_NS)
    report = verify_records([expected], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "INCOMPLETE"
    assert report["results"][0]["observed"] is None


@pytest.mark.parametrize("soa", [
    lambda q: reply(q, parent_soa(), aa=False),
    lambda q: reply(q, parent_soa("test.")),
    lambda q: reply(q),
    lambda q: reply(q, parent_soa(), rcode=dns.rcode.SERVFAIL),
], ids=["cached", "other-zone", "empty", "servfail"])
def test_referral_requires_authoritative_parent_soa(monkeypatch, soa):
    referral_transport(monkeypatch, child_ns(), soa=soa)
    expected = record(name=CHILD, rdtype="NS", values=CHILD_NS)
    report = verify_records([expected], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "INCOMPLETE"
    assert "SOA" in report["results"][0]["details"]


def test_parent_soa_timeout_is_incomplete(monkeypatch):
    def timeout(query):
        raise dns.exception.Timeout()

    referral_transport(monkeypatch, child_ns(), soa=timeout)
    expected = record(name=CHILD, rdtype="NS", values=CHILD_NS)
    report = verify_records([expected], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "INCOMPLETE"
    assert "SOA" in report["results"][0]["details"]
    assert "Timeout" in report["results"][0]["details"]


def test_child_ns_matches_the_parent_side_delegation_referral(monkeypatch):
    referral_transport(monkeypatch, child_ns(name="CHILD.example.test.", values=CHILD_NS[::-1]))
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"], zone="example.test.", strict_ttl=True)

    row = report["results"][0]
    assert report["status"] == "PASS"
    assert row["observed"] == list(CHILD_NS)
    assert row["delegation_referral"] is True and row["authoritative"] is False
    assert "Delegation referral" in row["details"]


@pytest.mark.parametrize("values", [CHILD_NS[:1], (*CHILD_NS, "ns3.example.net."), ("old1.example.net.", "old2.example.net.")])
def test_child_ns_referral_with_different_values_fails(monkeypatch, values):
    referral_transport(monkeypatch, child_ns(values=values))
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "FAIL"


@pytest.mark.parametrize("strict,status", [(False, "PASS"), (True, "FAIL")])
def test_child_ns_referral_ttl_follows_strict_ttl(monkeypatch, strict, status):
    referral_transport(monkeypatch, child_ns(ttl=600))
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"], zone="example.test.", strict_ttl=strict)
    assert report["status"] == status


@pytest.mark.parametrize(
    "authority,options",
    [
        (child_ns(name="example.test."), {}),
        (child_ns(name="test."), {}),
        (child_ns(), {"rcode": dns.rcode.SERVFAIL}),
        (child_ns(), {"answers": (child_ns(),)}),
    ],
    ids=["other-owner", "upward", "servfail", "non-authoritative-answer"],
)
def test_other_non_authoritative_ns_responses_stay_incomplete(monkeypatch, authority, options):
    referral_transport(monkeypatch, authority, **options)
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "INCOMPLETE"


@pytest.mark.parametrize("values", [CHILD_NS, ("old1.example.net.",)])
def test_referral_from_a_server_offering_recursion_is_incomplete_and_explained(monkeypatch, values):
    referral_transport(monkeypatch, child_ns(values=values), flags=dns.flags.RA)
    report = verify_records([record(name=CHILD, rdtype="NS", values=CHILD_NS)], ["198.51.100.53"], zone="example.test.")
    assert report["status"] == "INCOMPLETE"
    assert "offers recursion (RA flag)" in report["results"][0]["details"]


@pytest.mark.parametrize("rdtype,value", [("A", "192.0.2.10"), ("TXT", '"text"')])
def test_referral_never_establishes_a_match_for_other_types(monkeypatch, rdtype, value):
    referral_transport(monkeypatch, child_ns())
    report = verify_records([record(name=CHILD, rdtype=rdtype, values=(value,))], ["198.51.100.53"])
    assert report["status"] == "INCOMPLETE"
    assert "delegation referral" in report["results"][0]["details"]


def test_wildcard_is_queried_only_as_the_supplied_literal_owner(monkeypatch):
    expected = record(name="*.example.test.")
    calls = matching_transport(monkeypatch, answers=[rrset(name="*.example.test.")])
    report = verify_records([expected], ["198.51.100.53"])

    assert report["status"] == "PASS"
    assert len(calls) == 1
    assert calls[0][0].question[0].name.to_text() == "*.example.test."
    assert "wildcard expansion" in report["scope"]


def test_txt_at_dkim_owner_with_underscores_is_verified(monkeypatch):
    owner = "selector._domainkey.example.test."
    expected = record(name=owner, rdtype="TXT", values=('"v=DKIM1; p=" "CaseSensitiveKey"',))
    matching_transport(
        monkeypatch,
        answers=[rrset(name=owner, rdtype="TXT", values=('"v=DKIM1; p=CaseSensitiveKey"',))],
    )
    report = verify_records([expected], ["198.51.100.53"])

    assert report["status"] == "PASS"
    assert report["results"][0]["name"] == owner
