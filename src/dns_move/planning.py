"""Deterministic migration plans; this module never calls AWS or DNS."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

import dns.exception
import dns.name
import dns.rdatatype

from .model import (
    DNSSEC_SIGNER_TYPES,
    RecordSet,
    canonical_name,
    canonical_value,
    delegation_violation,
    normalize_domain,
    route53_name_to_bind,
    route53_value_to_bind,
    validate_records,
)


_ROUTING_FIELDS = {
    "SetIdentifier", "Weight", "Region", "GeoLocation", "Failover",
    "GeoProximityLocation", "TrafficPolicyInstanceId", "CidrRoutingConfig",
}


def _protected_reason(raw: dict[str, Any]) -> str | None:
    if "AliasTarget" in raw:
        return "Existing Route 53 alias must be managed separately; it will not be replaced"
    routing = sorted(_ROUTING_FIELDS.intersection(raw))
    if raw.get("MultiValueAnswer"):
        routing.append("MultiValueAnswer")
    if raw.get("HealthCheckId"):
        routing.append("HealthCheckId")
    if routing:
        return f"Existing routing-policy or health-check record ({', '.join(routing)}) must be managed separately"
    return None


def _index_existing(
    existing: list[dict[str, Any]], domain: str
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    index: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for raw in existing:
        if not isinstance(raw, dict) or not isinstance(raw.get("Name"), str) or not isinstance(raw.get("Type"), str):
            raise ValueError("Existing Route 53 records must have text Name and Type fields")
        # AWS Name is an absolute name even if a hand-written snapshot omits its
        # final dot.  This is provider JSON, not source BIND/CSV syntax.
        provider_name = route53_name_to_bind(raw["Name"])
        absolute_name = provider_name if provider_name.endswith(".") else provider_name + "."
        name = canonical_name(absolute_name, domain)
        rdtype = raw["Type"].upper()
        try:
            dns.rdatatype.from_text(rdtype)
        except (dns.exception.DNSException, ValueError) as exc:
            raise ValueError(f"Invalid existing Route 53 type {raw['Type']!r}") from exc
        index[(name, rdtype)].append(raw)
    return dict(index)


def _simple_existing(raw: dict[str, Any], name: str, rdtype: str, domain: str) -> RecordSet:
    resource_records = raw.get("ResourceRecords")
    if not isinstance(resource_records, list) or not resource_records:
        raise ValueError("Existing record has no ResourceRecords list")
    values: list[str] = []
    for value in resource_records:
        if not isinstance(value, dict) or set(value) != {"Value"} or not isinstance(value["Value"], str):
            raise ValueError("Existing ResourceRecords entries must contain exactly a text Value")
        # Route 53 domain targets are absolute even when the final dot is
        # omitted; their origin is the root, unlike BIND/CSV source RDATA.
        values.append(canonical_value(rdtype, route53_value_to_bind(rdtype, value["Value"]), "."))
    return RecordSet(name, rdtype, raw.get("TTL"), tuple(values))


def _existing_delegations(
    index: dict[tuple[str, str], list[dict[str, Any]]], domain: str
) -> dict[str, set[str]]:
    cuts: dict[str, set[str]] = {}
    for (name, rdtype), raw_sets in index.items():
        if rdtype != "NS" or name == domain:
            continue
        targets: set[str] = set()
        for raw in raw_sets:
            try:
                targets.update(_simple_existing(raw, name, rdtype, domain).values)
            except ValueError as exc:
                raise ValueError(f"Cannot inspect existing delegation at {name}: {exc}") from exc
        cuts[name] = targets
    return cuts


def make_plan(
    records: list[RecordSet],
    domain: str,
    existing: list[dict[str, Any]] | None = None,
    exclude_names: list[str] | None = None,
    allow_update: bool = False,
) -> dict[str, Any]:
    """Plan CREATEs, or explicitly authorized UPSERTs, while retaining all else.

    Conflicts remain reviewable in the plan and must block the apply operation.
    ``existing=None`` is a provisional new-zone assumption, not a live check.
    """
    domain = normalize_domain(domain)
    validate_records(records, domain)
    if not isinstance(allow_update, bool):
        raise ValueError("allow_update must be boolean")
    if existing is not None and not isinstance(existing, list):
        raise ValueError("Existing Route 53 records must be a list")
    exclusions = {canonical_name(name, domain) for name in (exclude_names or [])}
    plan: dict[str, Any] = {
        "schema_version": 1,
        "domain": domain,
        "desired": [],
        "changes": [],
        "skipped": [],
        "unchanged": [],
        "conflicts": [],
        "warnings": [],
        "source_record_sets": len(records),
        "source_records": sum(len(record.values) for record in records),
    }
    if existing is None:
        plan["warnings"].append(
            "No destination snapshot was supplied. CREATE changes assume a new zone and must be rechecked against live Route 53 before applying."
        )
    source_names = {record.name for record in records}
    for unmatched in sorted(exclusions - source_names):
        plan["warnings"].append(f"Excluded name {unmatched} matches no source record set; check its spelling and trailing dot")
    signer_types = sorted({record.type for record in records} & DNSSEC_SIGNER_TYPES)
    if signer_types:
        plan["warnings"].append(
            f"Source contains DNSSEC signing or automation records ({', '.join(signer_types)}). "
            "They are excluded: signing keys and registrar DS settings are not migrated. Coordinate DNSSEC before changing delegation."
        )
    desired: list[RecordSet] = []
    for record in sorted(records, key=lambda item: (item.name, item.type)):
        reason = None
        if record.name in exclusions:
            reason = "Explicitly excluded by owner name"
        elif record.name == domain and record.type in {"NS", "SOA"}:
            reason = "Preserve the apex NS/SOA values assigned by Route 53"
        elif record.type in DNSSEC_SIGNER_TYPES:
            reason = "DNSSEC signing or automation record is not transferable; configure DNSSEC separately"
        if reason:
            plan["skipped"].append({"name": record.name, "type": record.type, "reason": reason})
        else:
            desired.append(record)
    if not desired:
        raise ValueError("No effective migration records remain after exclusions and managed-record skips")
    plan["desired"] = [record.to_dict() for record in desired]
    index = _index_existing(existing or [], domain)
    types_by_name: dict[str, set[str]] = defaultdict(set)
    for name, rdtype in index:
        types_by_name[name].add(rdtype)
    existing_cuts = _existing_delegations(index, domain)
    desired_keys = {(record.name, record.type) for record in desired}
    final_cuts = dict(existing_cuts)
    for record in desired:
        if record.type == "NS" and record.name != domain:
            final_cuts[record.name] = set(record.values)

    conflict_reasons: dict[tuple[str, str], list[str]] = defaultdict(list)

    def conflict(record: RecordSet, reason: str) -> None:
        key = (record.name, record.type)
        if reason not in conflict_reasons[key]:
            conflict_reasons[key].append(reason)

    for record in desired:
        violation = delegation_violation(record.name, record.type, final_cuts)
        if violation:
            conflict(record, f"Destination delegation conflict: {violation}")
        if record.type == "DS" and record.name not in final_cuts:
            conflict(record, "A child DS record requires an NS delegation at the same owner in the source or destination")
        # A new delegation can make already hosted target records invisible even
        # though this plan contains no DELETE.  Refuse that implicit disruption.
        if record.type == "NS" and record.name not in existing_cuts:
            new_cut = {record.name: set(record.values)}
            for existing_name, existing_type in sorted(index):
                if existing_type in DNSSEC_SIGNER_TYPES:
                    continue
                hidden = delegation_violation(existing_name, existing_type, new_cut)
                if hidden:
                    conflict(record, f"New delegation would hide existing destination data: {existing_name} {existing_type}")
        if (
            record.type == "NS"
            and (record.name, "DS") in index
            and (record.name, "DS") not in desired_keys
            and existing_cuts.get(record.name) != set(record.values)
        ):
            conflict(
                record,
                "Existing child DS would be retained while NS targets change; include and review that DS in the desired inventory or manage this delegation separately",
            )

        existing_types = types_by_name.get(record.name, set())
        if record.type == "CNAME":
            competing = existing_types - {"CNAME", "RRSIG", "NSEC", "NSEC3"}
            if competing:
                conflict(record, f"Existing {', '.join(sorted(competing))} data conflicts with CNAME; no records are deleted automatically")
        elif "CNAME" in existing_types:
            conflict(record, "Existing CNAME conflicts with this record; no records are deleted automatically")

        matches = index.get((record.name, record.type), [])
        for raw in matches:
            protected = _protected_reason(raw)
            if protected:
                conflict(record, protected)
        if len(matches) > 1:
            conflict(record, "Multiple destination record sets share this owner/type (routing policy); manage them separately")
        key = (record.name, record.type)
        if conflict_reasons[key]:
            continue
        if not matches:
            plan["changes"].append({"Action": "CREATE", "ResourceRecordSet": record.to_route53()})
            continue
        try:
            current = _simple_existing(matches[0], record.name, record.type, domain)
        except ValueError as exc:
            conflict(record, f"Cannot compare the existing destination record safely: {exc}")
            continue
        if current == record:
            plan["unchanged"].append({"name": record.name, "type": record.type})
        elif allow_update:
            plan["changes"].append({"Action": "UPSERT", "ResourceRecordSet": record.to_route53()})
        else:
            differences = []
            if current.ttl != record.ttl:
                differences.append("TTL")
            if current.values != record.values:
                differences.append("values")
            conflict(record, f"Existing destination {' and '.join(differences)} differ; explicitly allow updates to replace this RRset")

    plan["conflicts"] = [
        {"name": name, "type": rdtype, "reason": "; ".join(reasons)}
        for (name, rdtype), reasons in sorted(conflict_reasons.items())
        if reasons
    ]
    return plan
