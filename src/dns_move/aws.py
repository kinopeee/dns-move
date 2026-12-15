"""Explicit Route 53 preparation and atomic application; never changes delegation."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Callable

from .model import RecordSet, normalize_domain
from .parsing import validate_records
from .planning import make_plan


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode()).hexdigest()


def seal(value: dict) -> dict:
    value = dict(value)
    value.pop("artifact_sha256", None)
    value["artifact_sha256"] = digest(value)
    return value


def check_artifact(value: dict, phase: str) -> None:
    if not isinstance(value, dict) or value.get("schema_version") != 1:
        raise ValueError("Unsupported artifact schema")
    if value.get("phase") != phase:
        raise ValueError(f"Expected {phase!r} artifact, got {value.get('phase')!r}")
    unsigned = {k: v for k, v in value.items() if k != "artifact_sha256"}
    if value.get("artifact_sha256") != digest(unsigned):
        raise ValueError("Artifact changed or is incomplete; regenerate it")
    domain = normalize_domain(value["domain"])
    desired = [RecordSet.from_dict(r) for r in value["desired"]]
    validate_records(desired, domain)
    if not desired:
        raise ValueError("No migration records")
    if value.get("conflicts"):
        raise ValueError("Plan contains conflicts; resolve them and regenerate")
    if value.get("allow_update") not in (True, False):
        raise ValueError("Plan must specify allow_update")


def client(profile: str | None = None):
    import boto3
    from botocore.config import Config
    # A write with a lost response must be reconciled, not retried blindly.
    return boto3.Session(profile_name=profile).client(
        "route53", config=Config(connect_timeout=10, read_timeout=30,
                                 retries={"total_max_attempts": 1}))


def normalize_zone_id(value: str) -> str:
    value = value.removeprefix("/hostedzone/")
    if not value or not value.isascii() or not value.isalnum():
        raise ValueError("Invalid hosted zone ID")
    return value


def zone_details(api, zone_id: str, domain: str) -> dict:
    zone_id = normalize_zone_id(zone_id)
    result = api.get_hosted_zone(Id=zone_id)
    zone = result["HostedZone"]
    if normalize_domain(zone["Name"]) != normalize_domain(domain):
        raise ValueError("Hosted zone name does not match the plan domain")
    if zone.get("Config", {}).get("PrivateZone", False):
        raise ValueError("Only public hosted zones are supported")
    servers = result.get("DelegationSet", {}).get("NameServers", [])
    if not servers:
        raise ValueError("Public hosted zone has no delegation nameservers")
    return {"hosted_zone_id": zone_id, "domain": normalize_domain(zone["Name"]),
            "name_servers": sorted(normalize_domain(s) for s in servers)}


def list_records(api, zone_id: str) -> list[dict]:
    records = []
    kwargs = {"HostedZoneId": normalize_zone_id(zone_id)}
    while True:
        page = api.list_resource_record_sets(**kwargs)
        records.extend(page["ResourceRecordSets"])
        if not page.get("IsTruncated"):
            return records
        kwargs.update(StartRecordName=page["NextRecordName"],
                      StartRecordType=page["NextRecordType"])
        if "NextRecordIdentifier" in page:
            kwargs["StartRecordIdentifier"] = page["NextRecordIdentifier"]
        else:
            kwargs.pop("StartRecordIdentifier", None)


def snapshot_digest(records: list[dict]) -> str:
    canonical = []
    for record in records:
        row = dict(record)
        if "ResourceRecords" in row:
            row["ResourceRecords"] = sorted(row["ResourceRecords"],
                                             key=lambda r: r["Value"])
        canonical.append(row)
    return digest(sorted(canonical, key=lambda r: json.dumps(r, sort_keys=True)))


def validate_batch(changes: list[dict]) -> None:
    count = chars = 0
    for change in changes:
        if change.get("Action") not in {"CREATE", "UPSERT"}:
            raise ValueError("Only CREATE and explicit UPSERT are permitted")
        rr = change["ResourceRecordSet"]
        if set(rr) != {"Name", "Type", "TTL", "ResourceRecords"}:
            raise ValueError("Only simple record sets are supported")
        values = rr["ResourceRecords"]
        if not values or len(values) > 400:
            raise ValueError("Each record set must contain 1..400 values")
        factor = 2 if change["Action"] == "UPSERT" else 1
        count += len(values) * factor
        chars += sum(len(r["Value"]) for r in values) * factor
    if count > 1000 or chars > 32000:
        raise ValueError("Migration exceeds one atomic Route 53 batch (1000 values / "
                         "32000 value characters, UPSERT counts twice); splitting is not automatic")


def prepare(api, plan: dict, *, zone_id: str | None = None,
            create_zone: bool = False, journal: Callable[[dict], None]) -> dict:
    check_artifact(plan, "plan")
    if bool(zone_id) == bool(create_zone):
        raise ValueError("Specify exactly one of zone_id or create_zone")
    domain = normalize_domain(plan["domain"])
    if create_zone:
        duplicates = []
        paging = {"DNSName": domain, "MaxItems": "100"}
        while True:
            page = api.list_hosted_zones_by_name(**paging)
            duplicates.extend(z["Id"] for z in page["HostedZones"]
                              if normalize_domain(z["Name"]) == domain
                              and not z.get("Config", {}).get("PrivateZone", False))
            if duplicates or not page.get("IsTruncated"):
                break
            if normalize_domain(page["NextDNSName"]) != domain:
                break
            paging.update(DNSName=page["NextDNSName"], HostedZoneId=page["NextHostedZoneId"])
        if duplicates:
            raise ValueError("A public zone already exists for this domain; explicitly select "
                             "--zone-id instead: " + ", ".join(duplicates))
        # Explicit creation only. CallerReference is saved before the request.
        ref = "dns-move-" + str(uuid.uuid4())
        journal({"schema_version": 1, "phase": "zone_creation_requested", "domain": domain,
                 "caller_reference": ref, "timestamp_utc": now(),
                 "note": "If interrupted, find this CallerReference in AWS before retrying."})
        response = api.create_hosted_zone(Name=domain, CallerReference=ref,
                                          HostedZoneConfig={"Comment": "Prepared by dns-move", "PrivateZone": False})
        zone_id = normalize_zone_id(response["HostedZone"]["Id"])
        journal({"schema_version": 1, "phase": "zone_created", "domain": domain,
                 "caller_reference": ref, "hosted_zone_id": zone_id, "timestamp_utc": now()})
    target = zone_details(api, zone_id, domain)
    existing = list_records(api, zone_id)
    fresh = make_plan([RecordSet.from_dict(r) for r in plan["desired"]], domain,
                      existing=existing, allow_update=plan["allow_update"])
    validate_batch(fresh["changes"])
    result = seal({**fresh, "phase": "prepared", "created_at_utc": now(),
                   "allow_update": plan["allow_update"], "source_plan_sha256": plan["artifact_sha256"],
                   "source_inventory_confirmed": plan.get("source_inventory_confirmed", False),
                   "source_warnings": plan.get("warnings", []),
                   "source_skipped": plan.get("skipped", []),
                   "target": target, "target_before": existing,
                   "target_snapshot_sha256": snapshot_digest(existing)})
    journal(result)
    return result


def apply(api, prepared: dict, *, confirm_domain: str,
          journal: Callable[[dict], None]) -> dict:
    check_artifact(prepared, "prepared")
    domain = normalize_domain(prepared["domain"])
    if normalize_domain(confirm_domain) != domain:
        raise ValueError("--confirm-domain must match the prepared domain")
    if not prepared.get("source_inventory_confirmed"):
        raise ValueError("Source inventory not confirmed. Compare the complete source DNS "
                         "inventory and regenerate plan with --inventory-confirmed")
    target = zone_details(api, prepared["target"]["hosted_zone_id"], domain)
    if target != prepared["target"]:
        raise ValueError("Target hosted zone identity or nameservers changed; prepare again")
    existing = list_records(api, target["hosted_zone_id"])
    if snapshot_digest(existing) != prepared["target_snapshot_sha256"]:
        raise ValueError("Target records changed after preparation; prepare a new plan")
    fresh = make_plan([RecordSet.from_dict(r) for r in prepared["desired"]], domain,
                      existing=existing, allow_update=prepared["allow_update"])
    if fresh["conflicts"] or fresh["changes"] != prepared["changes"]:
        raise ValueError("Prepared changes do not match the current plan")
    validate_batch(fresh["changes"])
    result = {"schema_version": 1, "phase": "apply_requested", "timestamp_utc": now(),
              "domain": domain, "target": target,
              "prepared_sha256": prepared["artifact_sha256"],
              "changes": fresh["changes"],
              "note": "No delegation or registrar changes are performed. "
                      "If this request is interrupted, reconcile AWS state before retrying."}
    journal(dict(result))
    if not fresh["changes"]:
        result.update(phase="no_changes", change_status="NOT_NEEDED")
    else:
        response = api.change_resource_record_sets(
            HostedZoneId=target["hosted_zone_id"],
            ChangeBatch={"Comment": "dns-move " + prepared["artifact_sha256"][:12],
                         "Changes": fresh["changes"]})
        info = response["ChangeInfo"]
        result.update(phase="submitted", change_id=info["Id"], change_status=info["Status"],
                      submitted_at_utc=info["SubmittedAt"].isoformat())
    journal(result)
    return result
