import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from dns_move import aws
from dns_move.cli import Output, main
from dns_move.model import RecordSet
from dns_move.planning import make_plan
from dns_move.reports import render_html


class FakeAWS:
    def __init__(self, records=None, name="example.com.", private=False):
        self.records = copy.deepcopy(records or [])
        self.name = name
        self.private = private
        self.writes = []
        self.creations = []
        self.existing_zones = []

    def get_hosted_zone(self, Id):
        return {"HostedZone": {"Id": "/hostedzone/ZEXAMPLE", "Name": self.name,
                              "Config": {"PrivateZone": self.private}},
                "DelegationSet": {"NameServers": ["ns-1.example.net", "ns-2.example.net"]}}

    def list_resource_record_sets(self, **kwargs):
        return {"ResourceRecordSets": copy.deepcopy(self.records), "IsTruncated": False}

    def list_hosted_zones_by_name(self, **kwargs):
        return {"HostedZones": self.existing_zones}

    def create_hosted_zone(self, **kwargs):
        self.creations.append(kwargs)
        return {"HostedZone": {"Id": "/hostedzone/ZEXAMPLE"}}

    def change_resource_record_sets(self, **kwargs):
        self.writes.append(kwargs)
        return {"ChangeInfo": {"Id": "/change/CTEST", "Status": "PENDING",
                               "SubmittedAt": datetime.now(timezone.utc)}}


def plan(*, allow=False, confirmed=True, records=None):
    records = records or [RecordSet("example.com.", "A", 300, ("192.0.2.10",))]
    p = make_plan(records, "example.com.", allow_update=allow)
    return aws.seal({**p, "phase": "plan", "allow_update": allow,
                     "source_inventory_confirmed": confirmed})


def prepared(api, **kwargs):
    return aws.prepare(api, plan(**kwargs), zone_id="ZEXAMPLE", journal=lambda r: None)


def test_prepare_is_readonly_for_existing_zone():
    api = FakeAWS()
    p = prepared(api)
    assert p["target"]["hosted_zone_id"] == "ZEXAMPLE"
    assert p["target_before"] == []
    assert not api.writes and not api.creations


def test_apply_submits_one_atomic_batch_without_delegation():
    api = FakeAWS()
    p = prepared(api)
    journal = []
    result = aws.apply(api, p, confirm_domain="example.com", journal=journal.append)
    assert result["change_id"] == "/change/CTEST"
    assert len(api.writes) == 1
    assert api.writes[0]["ChangeBatch"]["Changes"][0]["Action"] == "CREATE"
    assert journal[0]["phase"] == "apply_requested"
    assert not api.creations


@pytest.mark.parametrize("name,private", [("wrong.example.", False), ("example.com.", True)])
def test_wrong_or_private_zone_is_rejected(name, private):
    api = FakeAWS(name=name, private=private)
    with pytest.raises(ValueError):
        prepared(api)
    assert not api.writes


def test_apply_rejects_wrong_domain_and_stale_destination():
    api = FakeAWS()
    p = prepared(api)
    with pytest.raises(ValueError):
        aws.apply(api, p, confirm_domain="another.example", journal=lambda r: None)
    api.records.append({"Name": "new.example.com.", "Type": "A", "TTL": 300,
                        "ResourceRecords": [{"Value": "192.0.2.99"}]})
    with pytest.raises(ValueError, match="changed after"):
        aws.apply(api, p, confirm_domain="example.com", journal=lambda r: None)
    assert not api.writes


def test_unconfirmed_inventory_cannot_apply():
    api = FakeAWS()
    p = prepared(api, confirmed=False)
    with pytest.raises(ValueError, match="inventory"):
        aws.apply(api, p, confirm_domain="example.com", journal=lambda r: None)
    assert not api.writes


def test_edited_artifact_rejected_and_even_resealed_changes_cannot_bypass_replan():
    api = FakeAWS()
    p = prepared(api)
    p["changes"][0]["ResourceRecordSet"]["ResourceRecords"][0]["Value"] = "192.0.2.200"
    with pytest.raises(ValueError, match="changed or is incomplete"):
        aws.apply(api, p, confirm_domain="example.com", journal=lambda r: None)
    p = aws.seal(p)
    with pytest.raises(ValueError, match="do not match"):
        aws.apply(api, p, confirm_domain="example.com", journal=lambda r: None)
    assert not api.writes


def test_allow_update_keeps_exact_before_snapshot():
    old = {"Name": "example.com.", "Type": "A", "TTL": 900,
           "ResourceRecords": [{"Value": "192.0.2.77"}, {"Value": "192.0.2.78"}]}
    api = FakeAWS([old])
    p = prepared(api, allow=True)
    assert p["target_before"] == [old]
    assert p["changes"][0]["Action"] == "UPSERT"


def test_creation_is_explicit_and_journaled_before_request():
    api = FakeAWS()
    journal = []
    def log(record):
        if record["phase"] == "zone_creation_requested":
            assert not api.creations
        journal.append(record)
    result = aws.prepare(api, plan(), create_zone=True, journal=log)
    assert len(api.creations) == 1
    assert journal[0]["caller_reference"] == api.creations[0]["CallerReference"]
    assert result["phase"] == "prepared"


def test_creation_does_not_duplicate_existing_public_zone():
    api = FakeAWS()
    api.existing_zones = [{"Id": "/hostedzone/ZOLD", "Name": "example.com.", "Config": {"PrivateZone": False}}]
    with pytest.raises(ValueError, match="already exists"):
        aws.prepare(api, plan(), create_zone=True, journal=lambda r: None)
    assert not api.creations


def test_duplicate_zone_guard_checks_later_pages():
    api = FakeAWS()
    calls = []
    def pages(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return {"HostedZones": [{"Id": "/hostedzone/ZPRIVATE", "Name": "example.com.", "Config": {"PrivateZone": True}}],
                    "IsTruncated": True, "NextDNSName": "example.com.", "NextHostedZoneId": "ZPUBLIC"}
        assert kwargs["HostedZoneId"] == "ZPUBLIC"
        return {"HostedZones": [{"Id": "/hostedzone/ZPUBLIC", "Name": "example.com.", "Config": {"PrivateZone": False}}],
                "IsTruncated": False}
    api.list_hosted_zones_by_name = pages
    with pytest.raises(ValueError, match="already exists"):
        aws.prepare(api, plan(), create_zone=True, journal=lambda r: None)
    assert len(calls) == 2 and not api.creations


def test_generated_request_matches_boto3_route53_schema():
    import boto3
    from botocore.stub import Stubber
    from botocore.validate import validate_parameters
    p = plan()
    # Stub credentials and Stubber ensure this test cannot contact AWS.
    sdk = boto3.client("route53", region_name="us-east-1",
                       aws_access_key_id="TEST_ONLY", aws_secret_access_key="TEST_ONLY")
    request = {"HostedZoneId": "ZEXAMPLE", "ChangeBatch": {"Comment": "offline test", "Changes": p["changes"]}}
    operation = sdk.meta.service_model.operation_model("ChangeResourceRecordSets")
    validate_parameters(request, operation.input_shape)
    with Stubber(sdk) as stub:
        stub.add_response("change_resource_record_sets", {"ChangeInfo": {"Id": "/change/CTEST", "Status": "PENDING",
                           "SubmittedAt": datetime.now(timezone.utc)}}, request)
        assert sdk.change_resource_record_sets(**request)["ChangeInfo"]["Status"] == "PENDING"
        stub.assert_no_pending_responses()


def test_write_failure_leaves_request_in_journal():
    api = FakeAWS()
    p = prepared(api)
    def fail(**kwargs):
        raise TimeoutError("unknown response")
    api.change_resource_record_sets = fail
    journal = []
    with pytest.raises(TimeoutError):
        aws.apply(api, p, confirm_domain="example.com", journal=journal.append)
    assert journal[-1]["phase"] == "apply_requested"


def test_batch_limits_count_values_and_upserts_twice():
    change = {"Action": "UPSERT", "ResourceRecordSet": {"Name": "x.example.com.", "Type": "TXT", "TTL": 300,
              "ResourceRecords": [{"Value": '"' + "a"*100 + '"'} for _ in range(160)]}}
    with pytest.raises(ValueError, match="one atomic"):
        aws.validate_batch([change])
    change["ResourceRecordSet"]["ResourceRecords"] = [{"Value": '"x"'} for _ in range(400)]
    with pytest.raises(ValueError, match="one atomic"):
        aws.validate_batch([change, change])
    with pytest.raises(ValueError, match="CREATE"):
        aws.validate_batch([{**change, "Action": "DELETE"}])


def test_pagination_preserves_routing_policy_continuation():
    calls = []
    class API:
        def list_resource_record_sets(self, **kwargs):
            calls.append(kwargs.copy())
            if len(calls) == 1:
                return {"ResourceRecordSets": [{"Name": "a"}], "IsTruncated": True,
                        "NextRecordName": "x.example.com.", "NextRecordType": "A", "NextRecordIdentifier": "blue"}
            assert kwargs["StartRecordIdentifier"] == "blue"
            return {"ResourceRecordSets": [{"Name": "b"}], "IsTruncated": False}
    assert len(aws.list_records(API(), "ZEXAMPLE")) == 2


def test_output_never_overwrites_and_atomic_failure_retains_previous_json(tmp_path, monkeypatch):
    target = tmp_path / "result.json"
    with Output(str(target)) as out:
        out.write({"phase": "before"})
        def fail(*args):
            raise OSError("simulated crash before replace")
        monkeypatch.setattr("dns_move.cli.os.replace", fail)
        with pytest.raises(OSError):
            out.write({"phase": "after"})
    assert json.loads(target.read_text()) == {"phase": "before"}
    with pytest.raises(FileExistsError):
        Output(str(target))


def test_reports_escape_untrusted_record_data():
    report = render_html({"status": "FAIL", "scope": "<script>alert(1)</script>"})
    assert "<script>" not in report
    assert "&lt;script&gt;" in report


def test_cli_argument_and_operational_errors_use_error_stream_and_code(tmp_path, capsys):
    with pytest.raises(SystemExit) as invalid_args:
        main(["inspect"])
    assert invalid_args.value.code == 1
    argparse_error = capsys.readouterr()
    assert argparse_error.out == ""
    assert "usage:" in argparse_error.err and "required" in argparse_error.err

    output = tmp_path / "invalid-input.json"
    assert main(["inspect", "--domain", "bad..example", "--input", "missing.zone", "--out", str(output)]) == 1
    operational_error = capsys.readouterr()
    assert operational_error.out == ""
    assert operational_error.err.startswith("ERROR: Invalid domain")


def test_offline_cli_and_migration_case(tmp_path, monkeypatch):
    monkeypatch.setattr(aws, "client", lambda *a, **k: pytest.fail("offline command used AWS"))
    root = Path(__file__).parents[1]
    source = root / "examples/migration-case/source.zone"
    exclusion = root / "examples/migration-case/exclude-retired.txt"
    output = tmp_path / "plan.json"
    assert main(["plan", "--domain", "example.com", "--input", str(source),
                 "--exclude-file", str(exclusion), "--out", str(output)]) == 0
    p = json.loads(output.read_text())
    assert len(p["desired"]) == 16
    assert sum(len(r["values"]) for r in p["desired"]) == 18
    assert p["source_records"] == 24 and p["source_record_sets"] == 21
    assert not p["source_inventory_confirmed"]
    aws.check_artifact(p, "plan")
    assert main(["plan", "--domain", "example.com", "--input", str(source), "--out", str(output)]) == 1
