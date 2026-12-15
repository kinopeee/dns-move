"""Offline regressions for lossless input handling and conservative planning."""

from __future__ import annotations

import copy
import csv
from pathlib import Path

import pytest

from dns_move.model import RecordSet, canonical_name, canonical_value, normalize_domain, validate_records
from dns_move.parsing import load_records
from dns_move.planning import make_plan


DOMAIN = "example.com."
DS = "12345 13 2 " + "AB" * 32


def record(
    name: str = "www", rdtype: str = "A", ttl: int = 300, values: tuple[str, ...] = ("192.0.2.1",)
) -> RecordSet:
    return RecordSet(
        canonical_name(name, DOMAIN),
        rdtype,
        ttl,
        tuple(canonical_value(rdtype, value, DOMAIN) for value in values),
    )


def bind_file(tmp_path: Path, text: str) -> Path:
    source = tmp_path / "records.zone"
    source.write_text(text, encoding="utf-8")
    return source


def csv_file(tmp_path: Path, rows: list[list[str]]) -> Path:
    source = tmp_path / "records.csv"
    with source.open("w", encoding="utf-8", newline="") as destination:
        writer = csv.writer(destination)
        writer.writerow(["name", "type", "ttl", "value"])
        writer.writerows(rows)
    return source


@pytest.mark.parametrize(
    ("value", "expected"),
    [(" Example.COM ", DOMAIN), ("example.com.", DOMAIN), ("xn--bcher-kva.example", "xn--bcher-kva.example.")],
)
def test_domain_normalizes_case_dot_and_explicit_punycode(value, expected):
    assert normalize_domain(value) == expected


@pytest.mark.parametrize("value", ["", ".", "https://example.com", "*.example.com", "bad..example.com", "-bad.example", "bad_.example"])
def test_invalid_migration_domains_are_rejected(value):
    with pytest.raises(ValueError):
        normalize_domain(value)


@pytest.mark.parametrize("name", ["faß.de", "bücher.example", "example\u3002com"])
def test_unicode_domain_identity_requires_explicit_punycode(name):
    with pytest.raises(ValueError, match="ASCII/Punycode"):
        normalize_domain(name)


@pytest.mark.parametrize("text", ["faß 300 IN A 192.0.2.1", "www 300 IN CNAME faß.example.net.", "$ORIGIN example\u3002com.\nwww 300 IN A 192.0.2.1"])
def test_bind_never_implicitly_rewrites_unicode_dns_names(tmp_path, text):
    with pytest.raises(ValueError, match="ASCII/Punycode"):
        load_records(bind_file(tmp_path, text + "\n"), DOMAIN)


@pytest.mark.parametrize(
    ("rdtype", "value", "expected"),
    [
        ("A", "192.0.2.1", "192.0.2.1"),
        ("AAAA", "2001:0DB8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
        ("MX", "0010 MAIL.Example.COM.", "10 mail.example.com."),
        ("CNAME", "Target", "target.example.com."),
        ("NS", "NS.Example.NET.", "ns.example.net."),
        ("SRV", "0 5 443 Server.EXAMPLE.COM.", "0 5 443 server.example.com."),
        ("TXT", '"Case Sensitive" "Chunk Two"', '"Case Sensitive" "Chunk Two"'),
        ("CAA", '0 issue "LetsEncrypt.org; Account=ABC"', '0 issue "LetsEncrypt.org; Account=ABC"'),
        ("MX", "0 .", "0 ."),
    ],
)
def test_rdata_normalizes_only_protocol_name_and_number_fields(rdtype, value, expected):
    assert canonical_value(rdtype, value, DOMAIN) == expected


@pytest.mark.parametrize("origin", ["_dmarc.example.com.", "selector._domainkey.example.com.", "*.example.com.", "."])
def test_canonical_value_accepts_dns_owner_origins(origin):
    assert canonical_value("TXT", '"KeepCase"', origin) == '"KeepCase"'
    assert canonical_value("CNAME", "Target.EXAMPLE.NET.", origin) == "target.example.net."


def test_record_model_canonicalizes_sorts_and_round_trips():
    value = RecordSet("WWW.EXAMPLE.COM.", "a", 0, ("192.0.2.2", "192.0.2.1"))
    assert value.name == "www.example.com."
    assert value.type == "A"
    assert value.values == ("192.0.2.1", "192.0.2.2")
    assert RecordSet.from_dict(value.to_dict()) == value
    assert value.to_route53()["ResourceRecords"] == [{"Value": "192.0.2.1"}, {"Value": "192.0.2.2"}]


@pytest.mark.parametrize("ttl", [-1, 2_147_483_648, 1.5, "300", True])
def test_record_model_rejects_invalid_ttls(ttl):
    with pytest.raises(ValueError, match="TTL"):
        record(ttl=ttl)


def test_record_model_requires_absolute_owners_and_targets():
    with pytest.raises(ValueError, match="absolute"):
        RecordSet("www", "A", 300, ("192.0.2.1",))
    with pytest.raises(ValueError, match="Relative host targets"):
        RecordSet("www.example.com.", "CNAME", 300, ("relative",))


@pytest.mark.parametrize("rdtype", ["PTR", "SPF", "HTTPS", "SVCB", "ANAME", "TYPE65280"])
def test_unsupported_types_fail_explicitly(rdtype):
    with pytest.raises(ValueError, match="Unsupported record type"):
        canonical_value(rdtype, "value", DOMAIN)


def test_record_limits_and_ambiguous_json_are_rejected():
    with pytest.raises(ValueError, match="at most 400"):
        record(rdtype="TXT", values=tuple(f'"value{index}"' for index in range(401)))
    with pytest.raises(ValueError, match="4000-character"):
        record(rdtype="TXT", values=(" ".join('"' + "x" * 250 + '"' for _ in range(16)),))
    value = record().to_dict()
    value["extra"] = "unreviewed"
    with pytest.raises(ValueError, match="exactly"):
        RecordSet.from_dict(value)


@pytest.mark.parametrize("value", ["192.0.2.1\n192.0.2.2", "192.0.2.1 ;ignored comment", "192.0.2.1 192.0.2.2"])
def test_rdata_never_silently_ignores_extra_input(value):
    with pytest.raises(ValueError):
        canonical_value("A", value, DOMAIN)


def test_bind_supports_origin_ttl_units_inherited_owner_and_txt_chunks(tmp_path):
    path = bind_file(tmp_path, '$ORIGIN EXAMPLE.COM.\n$TTL 1h\nwww IN A 192.0.2.2\n    IN A 192.0.2.1\n$ORIGIN sub\nMX 300 IN MX 10 Mail.EXAMPLE.NET.\n_dmarc IN TXT ( "v=DMARC1; " "p=none" )\n')
    records = load_records(path, DOMAIN)
    by_key = {(item.name, item.type): item for item in records}
    assert by_key[("www.example.com.", "A")].values == ("192.0.2.1", "192.0.2.2")
    assert by_key[("www.example.com.", "A")].ttl == 3600
    assert by_key[("mx.sub.example.com.", "MX")].values == ("10 mail.example.net.",)
    assert by_key[("_dmarc.sub.example.com.", "TXT")].values == ('"v=DMARC1; " "p=none"',)


@pytest.mark.parametrize("ttls", [(300, 900), (900, 300)])
@pytest.mark.parametrize("format", ["bind", "csv"])
def test_mixed_ttl_is_rejected_before_a_parser_can_pick_minimum(tmp_path, ttls, format):
    if format == "bind":
        path = bind_file(tmp_path, f"www {ttls[0]} IN A 192.0.2.1\nwww {ttls[1]} IN A 192.0.2.2\n")
    else:
        path = csv_file(tmp_path, [["www", "A", str(ttls[0]), "192.0.2.1"], ["www", "A", str(ttls[1]), "192.0.2.2"]])
    with pytest.raises(ValueError, match="Mixed TTLs"):
        load_records(path, DOMAIN)


@pytest.mark.parametrize("format", ["bind", "csv"])
def test_second_cname_is_not_silently_replaced(tmp_path, format):
    if format == "bind":
        path = bind_file(tmp_path, "$TTL 300\nwww IN CNAME first.example.net.\nwww IN CNAME second.example.net.\n")
    else:
        path = csv_file(tmp_path, [["www", "CNAME", "300", "first.example.net."], ["www", "CNAME", "300", "second.example.net."]])
    with pytest.raises(ValueError, match="exactly one"):
        load_records(path, DOMAIN)


@pytest.mark.parametrize(
    "text",
    [
        "$TTL 300\nwww IN A 192.0.2.1\nother.example.net. IN A 192.0.2.2\n",
        "$ORIGIN other.example.net.\n$TTL 300\n@ IN A 192.0.2.1\n",
        "$TTL 300\nother.example.net. IN A 192.0.2.1\n",
    ],
)
def test_bind_rejects_out_of_zone_rows_and_origin_changes(tmp_path, text):
    with pytest.raises(ValueError, match="[Oo]ut-of-zone|outside zone"):
        load_records(bind_file(tmp_path, text), DOMAIN)


@pytest.mark.parametrize("directive", ["$INCLUDE /definitely/not/read", "$GENERATE 1-2 host$ A 192.0.2.$", "$UNICODE 2008"])
def test_bind_disallows_includes_generation_and_other_directives(tmp_path, directive):
    with pytest.raises(ValueError, match="directive .* is not allowed"):
        load_records(bind_file(tmp_path, "$TTL 300\n" + directive + "\nwww IN A 192.0.2.1\n"), DOMAIN)


def test_bind_comments_do_not_become_record_data(tmp_path):
    records = load_records(bind_file(tmp_path, '$TTL 300\nwww IN A 192.0.2.1 ; comment\n@ IN TXT "x;y" ; another comment\n'), DOMAIN)
    assert {item.type: item.values for item in records} == {"A": ("192.0.2.1",), "TXT": ('"x;y"',)}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("www IN A 192.0.2.1\n", "Missing default TTL"),
        ("www 300 CH A 192.0.2.1\n", "class"),
        ("www 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.1\n", "Duplicate"),
        ("www 300 IN CNAME target.example.net.\nwww 300 IN A 192.0.2.1\n", "CNAME|compatible"),
        ("@ 300 IN CNAME target.example.net.\n", "apex CNAME"),
        ("www 300 IN HTTPS 1 .\n", "Unsupported record type"),
        ("", "no DNS record sets"),
    ],
)
def test_bind_rejects_lossy_or_invalid_input(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        load_records(bind_file(tmp_path, text), DOMAIN)


def test_csv_preserves_explicit_names_mx_priority_and_txt_quotes(tmp_path):
    path = csv_file(tmp_path, [
        ["@", "MX", "300", "10 Mail.EXAMPLE.NET."],
        ["selector._domainkey", "TXT", "3600", '"v=DKIM1; p=AbC" "DeF"'],
        ["www.example.com.", "A", "300", "192.0.2.1"],
        ["*", "CNAME", "300", "www"],
    ])
    by_name = {item.name: item for item in load_records(path, DOMAIN)}
    assert by_name[DOMAIN].values == ("10 mail.example.net.",)
    assert by_name["selector._domainkey.example.com."].values == ('"v=DKIM1; p=AbC" "DeF"',)
    assert by_name["*.example.com."].values == ("www.example.com.",)


def test_csv_relative_names_follow_bind_rules_without_fqdn_guessing(tmp_path):
    path = csv_file(tmp_path, [["www.sub", "CNAME", "300", "target.example.net"]])
    value = load_records(path, DOMAIN)[0]
    assert value.name == "www.sub.example.com."
    assert value.values == ("target.example.net.example.com.",)


@pytest.mark.parametrize(
    ("name", "rdtype", "value"),
    [
        ("www.example.com", "A", "192.0.2.1"),
        ("WWW.Example.COM", "A", "192.0.2.1"),
        ("example.com", "A", "192.0.2.1"),
        ("www", "CNAME", "web.example.com"),
        ("@", "MX", "10 mail.example.com"),
        ("_sip._tcp", "SRV", "10 5 5060 sip.example.com"),
        ("child", "NS", "ns.example.com"),
    ],
)
@pytest.mark.parametrize("format", ["bind", "csv"])
def test_dotless_name_ending_with_the_zone_is_refused(tmp_path, name, rdtype, value, format):
    if format == "bind":
        path = bind_file(tmp_path, f"{name} 300 IN {rdtype} {value}\n")
    else:
        path = csv_file(tmp_path, [[name, rdtype, "300", value]])
    with pytest.raises(ValueError, match="no trailing dot"):
        load_records(path, DOMAIN)


def test_dotless_zone_name_is_refused_under_a_nested_origin_and_as_origin(tmp_path):
    for text in ("$ORIGIN sub.example.com.\nwww.example.com 300 IN A 192.0.2.1\n",
                 "$ORIGIN example.com\nwww 300 IN A 192.0.2.1\n"):
        with pytest.raises(ValueError, match="no trailing dot"):
            load_records(bind_file(tmp_path, text), DOMAIN)


@pytest.mark.parametrize("name", ["notexample.com", "www.example.com.example.com."])
def test_similar_suffix_and_explicit_doubled_names_are_still_accepted(tmp_path, name):
    record_ = load_records(bind_file(tmp_path, f"{name} 300 IN A 192.0.2.1\n"), DOMAIN)[0]
    assert record_.name.endswith(".example.com.")


@pytest.mark.parametrize("value", ["v=spf1 include:_spf.example.net -all", "v=DMARC1; p=none", "token", '"first" second'])
def test_bind_refuses_unquoted_txt(tmp_path, value):
    with pytest.raises(ValueError, match="TXT values must be quoted"):
        load_records(bind_file(tmp_path, f"@ 300 IN TXT {value}\n"), DOMAIN)


def test_overlong_txt_string_explains_how_to_split_it(tmp_path):
    with pytest.raises(ValueError, match="at most 255 bytes"):
        load_records(bind_file(tmp_path, '@ 300 IN TXT "' + "x" * 256 + '"\n'), DOMAIN)
    path = bind_file(tmp_path, '@ 300 IN TXT "' + "x" * 255 + '" "' + "x" * 255 + '"\n')
    assert len(load_records(path, DOMAIN)) == 1


ONAMAE = Path(__file__).parents[1] / "examples" / "onamae.zone"
ONAMAE_SOA = "example.com. 86400 IN SOA 01.dnsv.jp. hostmaster.dnsv.jp. 86400 3600 900 604800 300\n"


@pytest.mark.parametrize("format", ["auto", "bind", "onamae"])
def test_onamae_published_layout_is_planned_without_its_authority_records(format):
    records = load_records(ONAMAE, DOMAIN, format)
    plan = make_plan(records, DOMAIN, existing=[])
    assert {(item["name"], item["type"]) for item in plan["skipped"]} == {(DOMAIN, "NS"), (DOMAIN, "SOA")}
    assert not plan["conflicts"] and len(plan["changes"]) == len(plan["desired"]) == 11
    assert not any("dnsv.jp" in value for item in plan["desired"] for value in item["values"])


@pytest.mark.parametrize("row", ["www 300 IN A 192.0.2.1", "www.example.com. 300 IN CNAME web.example.net", "example.com. 300 IN MX 10 mail.example.net"])
def test_onamae_requires_absolute_names_when_selected_or_detected(tmp_path, row):
    with pytest.raises(ValueError, match="Onamae.com zone files must use full names"):
        load_records(bind_file(tmp_path, ONAMAE_SOA + row + "\n"), DOMAIN)
    with pytest.raises(ValueError, match="Onamae.com zone files must use full names"):
        load_records(bind_file(tmp_path, row + "\n"), DOMAIN, "onamae")
    # Explicit BIND keeps standard relative-name rules.
    assert load_records(bind_file(tmp_path, ONAMAE_SOA + row + "\n"), DOMAIN, "bind")


def test_onamae_is_not_detected_from_a_comment_or_child_delegation(tmp_path):
    text = "; " + ONAMAE_SOA + "www 300 IN A 192.0.2.1\nchild 300 IN NS 01.dnsv.jp.\n"
    assert len(load_records(bind_file(tmp_path, text), DOMAIN)) == 2


@pytest.mark.parametrize("value", ["v=spf1 -all", '"first" second', '"first"\n"second"', '"first" ; comment'])
def test_csv_requires_entire_txt_value_to_be_quoted_bind_strings(tmp_path, value):
    with pytest.raises(ValueError):
        load_records(csv_file(tmp_path, [["@", "TXT", "300", value]]), DOMAIN)


def test_csv_empty_quoted_txt_is_valid_and_case_is_preserved(tmp_path):
    records = load_records(csv_file(tmp_path, [["empty", "TXT", "300", '""'], ["case", "TXT", "300", '"ABCdef"']]), DOMAIN)
    assert {item.name: item.values for item in records} == {
        "empty.example.com.": ('""',), "case.example.com.": ('"ABCdef"',)
    }


@pytest.mark.parametrize("header", ["name\ttype\tttl\tvalue", "Name,Type,TTL,Value", "name,type,value,ttl", "name,type,ttl,value,priority"])
def test_csv_never_guesses_table_columns_or_delimiters(tmp_path, header):
    path = tmp_path / "bad.csv"
    path.write_text(header + "\nwww,A,300,192.0.2.1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="header must be exactly"):
        load_records(path, DOMAIN)


@pytest.mark.parametrize("ttl", ["1h", "-1", "+300", "1.0", "2147483648", ""])
def test_csv_requires_bounded_integer_ttl(tmp_path, ttl):
    with pytest.raises(ValueError, match="TTL"):
        load_records(csv_file(tmp_path, [["www", "A", ttl, "192.0.2.1"]]), DOMAIN)


def test_model_rejects_outside_zone_duplicate_sets_and_apex_ds():
    with pytest.raises(ValueError, match="outside zone"):
        validate_records([RecordSet("other.net.", "A", 300, ("192.0.2.1",))], DOMAIN)
    with pytest.raises(ValueError, match="Duplicate record set"):
        validate_records([record(), record()], DOMAIN)
    with pytest.raises(ValueError, match="apex DS"):
        validate_records([record("@", "DS", values=(DS,))], DOMAIN)


def test_child_delegation_ds_and_exact_nameserver_glue_are_supported():
    records = [record("child", "NS", values=("ns.child.example.com.",)), record("child", "DS", values=(DS,)), record("ns.child", values=("192.0.2.53",))]
    validate_records(records, DOMAIN)
    plan = make_plan(records, DOMAIN, existing=[])
    assert not plan["conflicts"]
    assert {(item["ResourceRecordSet"]["Name"], item["ResourceRecordSet"]["Type"]) for item in plan["changes"]} == {
        ("child.example.com.", "NS"), ("child.example.com.", "DS"), ("ns.child.example.com.", "A")
    }


@pytest.mark.parametrize("hidden", [record("www.child"), record("ns.child", "TXT", values=('"not glue"',)), record("child", "MX", values=("10 mail.example.net.",))])
def test_source_data_hidden_by_child_delegation_is_rejected(hidden):
    with pytest.raises(ValueError, match="delegated subzone"):
        validate_records([record("child", "NS", values=("ns.child.example.com.",)), hidden], DOMAIN)


def test_plan_skips_source_apex_authority_keeps_counts_and_never_deletes():
    records = [
        record("@", "NS", values=("ns1.source.example.", "ns2.source.example.")),
        record("@", "SOA", values=("ns1.source.example. hostmaster.example.com. 1 3600 600 86400 300",)),
        record(),
        record("retired"),
    ]
    existing = [record("untouched", values=("192.0.2.20",)).to_route53()]
    untouched_copy = copy.deepcopy(existing)
    plan = make_plan(records, DOMAIN, existing=existing, exclude_names=["retired"])
    assert plan["source_record_sets"] == 4
    assert plan["source_records"] == 5
    assert [entry["name"] for entry in plan["desired"]] == ["www.example.com."]
    assert len(plan["skipped"]) == 3
    assert [entry["Action"] for entry in plan["changes"]] == ["CREATE"]
    assert existing == untouched_copy


def test_plan_warns_about_missing_snapshot_and_unmatched_exclusion():
    plan = make_plan([record()], DOMAIN, exclude_names=["typo"])
    assert len(plan["warnings"]) == 2
    assert "No destination snapshot" in plan["warnings"][0]
    assert "matches no source" in plan["warnings"][1]


def test_plan_ignores_existing_value_order_case_and_ipv6_spelling():
    wanted = record("mail", "MX", values=("20 backup.example.net.", "10 primary.example.net."))
    raw = wanted.to_route53()
    raw["ResourceRecords"] = [{"Value": "20 BACKUP.EXAMPLE.NET."}, {"Value": "10 PRIMARY.EXAMPLE.NET."}]
    raw["MultiValueAnswer"] = False
    plan = make_plan([wanted], DOMAIN, existing=[raw])
    assert not plan["changes"] and not plan["conflicts"]
    assert plan["unchanged"] == [{"name": wanted.name, "type": "MX"}]


@pytest.mark.parametrize("changed", [record(ttl=600), record(values=("192.0.2.2",)), record(ttl=600, values=("192.0.2.2",))])
def test_value_or_ttl_update_requires_explicit_authorization(changed):
    existing = [record().to_route53()]
    blocked = make_plan([changed], DOMAIN, existing=existing)
    assert len(blocked["conflicts"]) == 1 and not blocked["changes"]
    allowed = make_plan([changed], DOMAIN, existing=existing, allow_update=True)
    assert not allowed["conflicts"]
    assert [entry["Action"] for entry in allowed["changes"]] == ["UPSERT"]


@pytest.mark.parametrize(
    "extra",
    [
        {"AliasTarget": {"HostedZoneId": "ZALIAS", "DNSName": "target.example.net.", "EvaluateTargetHealth": False}},
        {"SetIdentifier": "weighted", "Weight": 0},
        {"Region": "us-east-1"},
        {"GeoLocation": {"CountryCode": "US"}},
        {"Failover": "PRIMARY"},
        {"GeoProximityLocation": {"AWSRegion": "us-east-1"}},
        {"TrafficPolicyInstanceId": "traffic-id"},
        {"CidrRoutingConfig": {"CollectionId": "collection", "LocationName": "*"}},
        {"MultiValueAnswer": True},
        {"HealthCheckId": "health-id"},
    ],
)
def test_alias_routing_and_health_checks_are_never_normalized_away(extra):
    raw = record().to_route53()
    raw.update(extra)
    for allow_update in (False, True):
        plan = make_plan([record()], DOMAIN, existing=[raw], allow_update=allow_update)
        assert plan["conflicts"] and not plan["changes"] and not plan["unchanged"]


@pytest.mark.parametrize(
    ("wanted", "current"),
    [(record("www", "CNAME", values=("target.example.net.",)), record()), (record(), record("www", "CNAME", values=("target.example.net.",)))],
)
def test_cname_conflicts_with_existing_data_in_both_directions(wanted, current):
    plan = make_plan([wanted], DOMAIN, existing=[current.to_route53()], allow_update=True)
    assert plan["conflicts"] and not plan["changes"]
    assert "CNAME" in plan["conflicts"][0]["reason"]


def test_multiple_routing_records_and_malformed_values_block_replacement():
    raw = record().to_route53()
    plan = make_plan([record()], DOMAIN, existing=[raw, raw], allow_update=True)
    assert "Multiple destination" in plan["conflicts"][0]["reason"]
    raw["ResourceRecords"] = [{"Value": "not-an-ip"}]
    plan = make_plan([record()], DOMAIN, existing=[raw], allow_update=True)
    assert "Cannot compare" in plan["conflicts"][0]["reason"]


def test_plan_warns_before_skipping_dnssec_artifacts(tmp_path):
    source = bind_file(tmp_path, "$TTL 300\nwww IN A 192.0.2.1\n@ IN DNSKEY 256 3 13 AQIDBA==\nwww IN RRSIG A 13 3 300 20270101000000 20260101000000 12345 example.com. AQID\n")
    records = load_records(source, DOMAIN)
    plan = make_plan(records, DOMAIN, existing=[])
    assert len(plan["desired"]) == 1
    assert {item["type"] for item in plan["skipped"]} == {"DNSKEY", "RRSIG"}
    assert any("DNSSEC" in warning and "registrar DS" in warning for warning in plan["warnings"])


def test_destination_delegation_blocks_new_hidden_data():
    raw_ns = record("child", "NS", values=("ns.external.net.",)).to_route53()
    plan = make_plan([record("www.child")], DOMAIN, existing=[raw_ns])
    assert plan["conflicts"] and not plan["changes"]
    assert "Destination delegation conflict" in plan["conflicts"][0]["reason"]


def test_new_delegation_cannot_hide_existing_destination_data():
    wanted_ns = record("child", "NS", values=("ns.external.net.",))
    retained = record("www.child").to_route53()
    plan = make_plan([wanted_ns], DOMAIN, existing=[retained], allow_update=True)
    assert plan["conflicts"] and not plan["changes"]
    assert "would hide existing" in plan["conflicts"][0]["reason"]


def test_new_delegation_can_retain_its_existing_glue():
    wanted_ns = record("child", "NS", values=("ns.child.example.com.",))
    glue = record("ns.child").to_route53()
    plan = make_plan([wanted_ns], DOMAIN, existing=[glue])
    assert not plan["conflicts"]
    assert len(plan["changes"]) == 1


def test_child_ds_requires_a_matching_source_or_destination_delegation():
    wanted_ds = record("child", "DS", values=(DS,))
    blocked = make_plan([wanted_ds], DOMAIN, existing=[])
    assert "requires an NS delegation" in blocked["conflicts"][0]["reason"]
    existing_ns = record("child", "NS", values=("ns.external.net.",)).to_route53()
    allowed = make_plan([wanted_ds], DOMAIN, existing=[existing_ns])
    assert not allowed["conflicts"]


def test_changing_child_ns_requires_review_of_retained_ds():
    existing = [record("child", "NS", values=("old.example.net.",)).to_route53(), record("child", "DS", values=(DS,)).to_route53()]
    wanted_ns = record("child", "NS", values=("new.example.net.",))
    blocked = make_plan([wanted_ns], DOMAIN, existing=existing, allow_update=True)
    assert "Existing child DS" in blocked["conflicts"][0]["reason"]
    reviewed = make_plan([wanted_ns, record("child", "DS", values=(DS,))], DOMAIN, existing=existing, allow_update=True)
    assert not reviewed["conflicts"]
    ttl_only = make_plan([record("child", "NS", ttl=600, values=("old.example.net.",))], DOMAIN, existing=existing, allow_update=True)
    assert not ttl_only["conflicts"]


@pytest.mark.parametrize(
    ("bind_value", "provider_value"),
    [
        (r'"\255"', r'"\377"'),
        (r'"\000\010\128" "Case"', r'"\000\012\200" "Case"'),
        (r'"\\255"', r'"\\255"'),
        (r'"backslash\\ then \255"', r'"backslash\\ then \377"'),
        (r'"quote\"\255"', r'"quote\"\377"'),
        ('"é"', r'"\303\251"'),
    ],
)
def test_txt_byte_escapes_convert_between_bind_decimal_and_route53_octal(bind_value, provider_value):
    desired = record("txt", "TXT", values=(bind_value,))
    raw = desired.to_route53()
    assert raw["ResourceRecords"] == [{"Value": provider_value}]
    plan = make_plan([desired], DOMAIN, existing=[raw])
    assert plan["unchanged"] and not plan["conflicts"] and not plan["changes"]


def test_same_numeric_escape_in_bind_and_route53_is_not_false_equality():
    wanted = record("txt", "TXT", values=(r'"\255"',))
    different = wanted.to_route53()
    different["ResourceRecords"] = [{"Value": r'"\255"'}]
    plan = make_plan([wanted], DOMAIN, existing=[different])
    assert plan["conflicts"] and not plan["unchanged"]


def test_provider_wildcard_name_uses_octal_instead_of_bind_decimal():
    wanted = record("*")
    raw = wanted.to_route53()
    raw["Name"] = r"\052.example.com."
    plan = make_plan([wanted], DOMAIN, existing=[raw])
    assert plan["unchanged"] == [{"name": "*.example.com.", "type": "A"}]
    assert not plan["changes"]


def test_provider_dotless_domain_targets_are_always_absolute():
    wanted = record("www", "CNAME", values=("target.example.net.",))
    raw = wanted.to_route53()
    raw["ResourceRecords"] = [{"Value": "TARGET.EXAMPLE.NET"}]
    assert make_plan([wanted], DOMAIN, existing=[raw])["unchanged"]
    # A single-label AWS target is not relative to the migrated domain.
    raw["ResourceRecords"] = [{"Value": "target"}]
    relative_source = record("www", "CNAME", values=("target",))
    assert make_plan([relative_source], DOMAIN, existing=[raw])["conflicts"]


def test_exotic_non_txt_byte_escapes_are_explicitly_unsupported():
    with pytest.raises(ValueError, match="non-TXT"):
        record("@", "CAA", values=(r'0 issue "\255"',))


@pytest.mark.parametrize("raw_name", ["other.net.", "www.example.com.."])
def test_existing_snapshot_must_belong_to_this_zone_and_have_valid_names(raw_name):
    raw = record().to_route53()
    raw["Name"] = raw_name
    with pytest.raises(ValueError):
        make_plan([record()], DOMAIN, existing=[raw])


@pytest.mark.parametrize("records,exclusions", [([record()], ["www"]), ([record("@", "NS", values=("ns.external.net.",))], [])])
def test_empty_effective_migration_is_an_error(records, exclusions):
    with pytest.raises(ValueError, match="No effective migration"):
        make_plan(records, DOMAIN, exclude_names=exclusions)
