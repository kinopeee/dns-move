"""Read-only, input-scoped checks against explicitly supplied DNS authorities.

Authority hostnames are resolved through the machine's configured recursive
resolver.  The actual record checks go directly to every returned address with
recursion disabled; they never follow a CNAME or discover additional zone names.
"""

from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import math
from typing import Any

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset

from .model import RecordSet, canonical_value, normalize_domain, _require_ascii_name


_SCOPE = (
    "The supplied owner names and record types were checked directly at "
    "the listed authority IPs. PASS does not establish zone completeness, public "
    "nameserver delegation, DNSSEC validity, recursive-cache convergence, or "
    "wildcard expansion. CNAME targets were not followed. A child NS record set "
    "is compared with a referral only after an authoritative SOA answer for "
    "the supplied parent zone from the same IP; "
    "the child zone's own nameservers were not queried."
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _exception_text(exc: Exception) -> str:
    message = str(exc).strip()
    return f"{type(exc).__name__}: {message}" if message else type(exc).__name__


def _usable_address(value: str, expected_version: int | None = None) -> str:
    address = ipaddress.ip_address(value)
    if expected_version is not None and address.version != expected_version:
        raise ValueError(f"Expected IPv{expected_version}, received {value!r}")
    if address.is_unspecified or address.is_multicast:
        raise ValueError(f"{value!r} is not a usable unicast authority address")
    # DNS A/AAAA records cannot carry interface scope IDs.  dnspython's query
    # address parser also does not support scoped IPv6 literals consistently.
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        raise ValueError("Scoped IPv6 authority addresses are not supported")
    return str(address)


def _resolve_server(server: str, timeout: float) -> tuple[list[str], list[dict[str, str]]]:
    """Return every usable A/AAAA address and preserve partial DNS failures."""
    literal = server[1:-1] if server.startswith("[") and server.endswith("]") else server
    try:
        ipaddress.ip_address(literal)
    except ValueError:
        pass
    else:
        try:
            return [_usable_address(literal)], []
        except ValueError as exc:
            return [], [{"type": "address", "error": type(exc).__name__, "details": str(exc)}]

    errors: list[dict[str, str]] = []
    addresses: set[str] = set()
    try:
        # An absolute name and search=False prevent local DNS search suffixes
        # from silently changing which supplied authority is being resolved.
        if ":" in server or "[" in server or "]" in server:
            raise ValueError("Supply a DNS hostname or an IP literal without a port")
        hostname = dns.name.from_text(server).canonicalize().to_text()
    except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
        return [], [{"type": "hostname", "error": type(exc).__name__, "details": str(exc)}]

    for rdtype, version in (("A", 4), ("AAAA", 6)):
        try:
            answer = dns.resolver.resolve(
                hostname,
                rdtype,
                lifetime=timeout,
                search=False,
                raise_on_no_answer=False,
            )
        except dns.resolver.NoAnswer:
            # A missing address family is normal (e.g. an IPv4-only authority).
            continue
        except (dns.exception.DNSException, OSError, EOFError, UnicodeError, ValueError) as exc:
            errors.append(
                {"type": rdtype, "error": type(exc).__name__, "details": _exception_text(exc)}
            )
            continue
        for rdata in answer:
            try:
                address = getattr(rdata, "address", None)
                if address is None:
                    raise ValueError(f"Authority {rdtype} lookup returned a non-address record")
                addresses.add(_usable_address(address, expected_version=version))
            except ValueError as exc:
                errors.append(
                    {"type": rdtype, "error": type(exc).__name__, "details": str(exc)}
                )

    if not addresses and not errors:
        errors.append(
            {
                "type": "A/AAAA",
                "error": "NoUsableAddresses",
                "details": "The supplied authority has no usable A or AAAA addresses",
            }
        )
    ordered = sorted(
        addresses,
        key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
    )
    return ordered, errors


def _comparison_key(rdtype: str, value: str) -> str | bytes:
    """Normalize RDATA while comparing TXT as concatenated, case-sensitive bytes."""
    # RecordSet values and wire RDATA already contain absolute target names.
    # The owner itself may contain wildcard/underscore labels and is not a
    # zone origin.  A root origin keeps normalization independent of that owner.
    canonical = canonical_value(rdtype, value, ".")
    if rdtype == "TXT":
        parsed = dns.rdata.from_text(
            dns.rdataclass.IN,
            dns.rdatatype.TXT,
            canonical,
            origin=dns.name.root,
            relativize=False,
        )
        return b"".join(parsed.strings)
    return canonical


def _base_row(record: RecordSet, server: str, address: str | None) -> dict[str, Any]:
    return {
        "name": record.name,
        "type": record.type,
        "server": server,
        "authority_ip": address,
        "timestamp_utc": _utc_now(),
        "status": "error",
        "expected": list(record.values),
        "observed": None,
        "expected_ttl": record.ttl,
        "observed_ttl": None,
        "details": "",
        "warnings": [],
        "transport": None,
        "response_code": None,
        "authoritative": None,
    }


def _answer_overview(response: dns.message.Message) -> list[dict[str, Any]]:
    """Retain returned answers for diagnosis, including an unexpected CNAME."""
    return [
        {
            "name": rrset.name.canonicalize().to_text(),
            "type": dns.rdatatype.to_text(rrset.rdtype),
            "class": dns.rdataclass.to_text(rrset.rdclass),
            "ttl": rrset.ttl,
            "values": sorted(rdata.to_text(origin=None, relativize=False) for rdata in rrset),
        }
        for rrset in response.answer
    ]


def _check_response(query: dns.message.Message, response: dns.message.Message) -> None:
    # dns.query already checks this on real transport.  Keep the invariant at
    # this boundary as well, including when a transport is injected in tests.
    if not query.is_response(response):
        raise ValueError("DNS response does not match the query ID, opcode, and question")


def _delegation_referral(
    record: RecordSet, response: dns.message.Message
) -> list[dns.rrset.RRset]:
    """Return the NS set of a referral for exactly this child delegation.

    A parent-side server serves delegation NS data in the authority section
    without AA (RFC 1034 section 4.3.2).  The caller decides whether the server
    can be trusted to have answered from its own zone data.
    """
    if (
        record.type != "NS"
        or response.rcode() != dns.rcode.NOERROR
        or response.flags & dns.flags.AA
        or response.answer
        # NODATA can include both SOA and NS (RFC 2308 section 2.2).
        or any(rrset.rdtype == dns.rdatatype.SOA for rrset in response.authority)
    ):
        return []
    owner = dns.name.from_text(record.name)
    return [
        rrset
        for rrset in response.authority
        if rrset.name == owner
        and rrset.rdclass == dns.rdataclass.IN
        and rrset.rdtype == dns.rdatatype.NS
        and len(rrset)
    ]


def _query_direct(
    name: str, rdtype: str, address: str, timeout: float, metadata: dict[str, Any]
) -> dns.message.Message:
    metadata["transport"] = "udp"
    query = dns.message.make_query(name, rdtype, dns.rdataclass.IN)
    query.flags &= ~dns.flags.RD
    try:
        response = dns.query.udp(
            query, address, timeout=timeout, ignore_unexpected=False, raise_on_truncation=True
        )
    except dns.message.Truncated:
        pass
    else:
        _check_response(query, response)
        if not response.flags & dns.flags.TC:
            return response

    metadata["udp_truncated"] = True
    metadata["transport"] = "tcp"
    response = dns.query.tcp(query, address, timeout=timeout)
    _check_response(query, response)
    return response


def _check_parent_soa(
    record: RecordSet, zone: str | None, address: str, timeout: float
) -> None:
    if zone is None:
        raise ValueError("A parent zone is required to verify a delegation referral")
    parent = dns.name.from_text(zone)
    owner = dns.name.from_text(record.name)
    if owner == parent or not owner.is_subdomain(parent):
        raise ValueError(f"{record.name} is not a child of {zone}")

    response = _query_direct(zone, "SOA", address, timeout, {})
    if (
        response.flags & dns.flags.TC
        or response.rcode() != dns.rcode.NOERROR
        or not response.flags & dns.flags.AA
        or not any(
            rrset.name == parent
            and rrset.rdclass == dns.rdataclass.IN
            and rrset.rdtype == dns.rdatatype.SOA
            and len(rrset)
            for rrset in response.answer
        )
    ):
        raise ValueError(f"No complete authoritative SOA answer for {zone}")


def _verify_at_address(
    record: RecordSet,
    expected_keys: dict[str | bytes, str],
    server: str,
    address: str,
    timeout: float,
    strict_ttl: bool,
    zone: str | None,
) -> dict[str, Any]:
    row = _base_row(record, server, address)
    row["stage"] = "query"
    try:
        response = _query_direct(record.name, record.type, address, timeout, row)
        row["timestamp_utc"] = _utc_now()
        row["response_code"] = dns.rcode.to_text(response.rcode())
        row["authoritative"] = bool(response.flags & dns.flags.AA)
        row["answer"] = _answer_overview(response)

        if response.flags & dns.flags.TC:
            row["details"] = "TCP DNS response is still truncated; the record set could not be checked"
            return row
        if response.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            row["details"] = f"DNS query returned {row['response_code']}; the record set could not be checked"
            return row
        referral = _delegation_referral(record, response)
        if referral and response.flags & dns.flags.RA:
            # RA does not prove the data is cached, but it cannot be ruled out.
            row["details"] = (
                "Delegation referral came from a server that also offers recursion (RA flag), "
                "so cached data cannot be ruled out; query an authoritative-only server or "
                "check this delegation on the server itself"
            )
            return row
        if referral:
            # A server can return cached delegations even with RA clear.
            try:
                _check_parent_soa(record, zone, address, timeout)
            except (dns.exception.DNSException, OSError, EOFError, UnicodeError, ValueError) as exc:
                row["details"] = f"Parent SOA check failed: {_exception_text(exc)}"
                row["error_type"] = type(exc).__name__
                return row
        if not row["authoritative"] and not referral:
            row["details"] = (
                "DNS response is not authoritative (AA flag absent) and is not a "
                "delegation referral for this NS record set; it cannot establish a match"
            )
            return row

        row["observed"] = []
        if response.rcode() == dns.rcode.NXDOMAIN:
            row["status"] = "mismatched"
            row["details"] = "Authoritative NXDOMAIN: the supplied owner does not exist"
            return row

        owner = dns.name.from_text(record.name)
        rdtype = dns.rdatatype.from_text(record.type)
        owner_answers = [
            rrset
            for rrset in response.answer
            if rrset.name == owner and rrset.rdclass == dns.rdataclass.IN
        ]
        if rdtype != dns.rdatatype.CNAME and any(
            rrset.rdtype == dns.rdatatype.CNAME for rrset in owner_answers
        ):
            row["status"] = "mismatched"
            row["details"] = (
                f"Authoritative answer contains CNAME at the supplied owner, not the expected "
                f"{record.type} record set; the CNAME target was not followed"
            )
            return row

        matching = referral or [rrset for rrset in owner_answers if rrset.rdtype == rdtype]
        source = "Delegation referral" if referral else "Authoritative"
        row["delegation_referral"] = bool(referral)
        if not matching or not any(len(rrset) for rrset in matching):
            row["status"] = "mismatched"
            row["details"] = (
                f"Authoritative NODATA: no {record.type} answer at the exact supplied owner"
            )
            return row

        values = sorted(
            {
                canonical_value(
                    record.type, rdata.to_text(origin=None, relativize=False), "."
                )
                for rrset in matching
                for rdata in rrset
            }
        )
        observed_keys = {
            _comparison_key(record.type, value): value for value in values
        }
        ttls = sorted({rrset.ttl for rrset in matching})
        row["observed"] = values
        row["observed_ttl"] = min(ttls)
        row["observed_ttls"] = ttls
        row["ttl_match"] = all(ttl == record.ttl for ttl in ttls)
        row["missing_values"] = sorted(
            expected_keys[key] for key in expected_keys.keys() - observed_keys.keys()
        )
        row["unexpected_values"] = sorted(
            observed_keys[key] for key in observed_keys.keys() - expected_keys.keys()
        )

        ttl_detail = ""
        if not row["ttl_match"]:
            displayed_ttl = str(ttls[0]) if len(ttls) == 1 else ", ".join(map(str, ttls))
            ttl_detail = f"TTL differs: expected {record.ttl}; observed {displayed_ttl}"
            if not strict_ttl:
                row["warnings"].append(ttl_detail)

        if expected_keys.keys() != observed_keys.keys():
            row["status"] = "mismatched"
            row["details"] = f"{source} RDATA differs from the supplied record set"
            if ttl_detail:
                row["details"] += f". {ttl_detail}"
        elif strict_ttl and not row["ttl_match"]:
            row["status"] = "mismatched"
            row["details"] = f"{source} RDATA matches. {ttl_detail} (strict TTL checking enabled)"
        else:
            row["status"] = "matched"
            row["details"] = f"{source} record data matches"
            if ttl_detail:
                row["details"] += f". Warning: {ttl_detail}"
        return row
    except (dns.exception.DNSException, OSError, EOFError, UnicodeError, ValueError) as exc:
        row["timestamp_utc"] = _utc_now()
        row["details"] = f"{row['transport'].upper()} DNS check failed: {_exception_text(exc)}"
        row["error_type"] = type(exc).__name__
        return row


def verify_records(
    records: list[RecordSet],
    servers: list[str],
    timeout: float = 3.0,
    strict_ttl: bool = False,
    *,
    zone: str | None = None,
) -> dict[str, Any]:
    """Check expected record sets directly against every supplied authority IP.

    A row is produced for each record set/address pair.  A failed authority
    hostname lookup also produces an error row per expected record set and
    failed address family, even when another family resolves successfully.
    Missing A or AAAA data by itself is normal; DNS failures are not.

    Any concrete mismatch makes the report FAIL.  Otherwise any failed or
    non-authoritative check makes it INCOMPLETE, except that a child NS record
    set may match a referral after verifying authority for the supplied zone.
    Without an explicit zone, referrals remain INCOMPLETE.  PASS
    means all input-scoped checks succeeded.  ``timeout`` applies to each
    resolution or transport attempt, not to the overall report, and TTL
    differences warn unless ``strict_ttl`` is enabled.  This function makes no AWS or DNS writes.
    """
    if not records:
        raise ValueError("At least one expected record set is required for verification")
    if not servers:
        raise ValueError("At least one authoritative server is required for verification")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("DNS timeout must be a finite positive number of seconds")
    if any(not isinstance(server, str) or not server.strip() for server in servers):
        raise ValueError("Each authoritative server must be a nonempty hostname or IP literal")
    for server in servers:
        _require_ascii_name(server.strip())

    if zone is not None:
        zone = normalize_domain(zone)

    expected = []
    for record in records:
        if not record.values:
            raise ValueError(f"Expected record set {record.name} {record.type} has no values")
        expected.append(
            {
                _comparison_key(record.type, value): value
                for value in record.values
            }
        )

    started_at = _utc_now()
    results: list[dict[str, Any]] = []
    authority_info: list[dict[str, Any]] = []
    for supplied_server in servers:
        server = supplied_server.strip()
        addresses, errors = _resolve_server(server, float(timeout))
        authority_info.append(
            {"server": server, "addresses": addresses, "resolution_errors": errors}
        )
        for error in errors:
            for record in records:
                row = _base_row(record, server, None)
                row["stage"] = "resolution"
                row["address_family"] = error["type"]
                row["error_type"] = error["error"]
                row["details"] = f"Authority {error['type']} resolution failed: {error['details']}"
                results.append(row)
        for address in addresses:
            for record, expected_keys in zip(records, expected):
                results.append(
                    _verify_at_address(
                        record, expected_keys, server, address, float(timeout), strict_ttl, zone
                    )
                )

    summary = {
        "total": len(results),
        "matched": sum(row["status"] == "matched" for row in results),
        "mismatched": sum(row["status"] == "mismatched" for row in results),
        "errors": sum(row["status"] == "error" for row in results),
        "warnings": sum(bool(row["warnings"]) for row in results),
    }
    status = "FAIL" if summary["mismatched"] else "INCOMPLETE" if summary["errors"] else "PASS"
    return {
        "schema_version": 1,
        "timestamp_utc": started_at,
        "completed_at_utc": _utc_now(),
        "status": status,
        "summary": summary,
        "results": results,
        "servers": authority_info,
        "strict_ttl": strict_ttl,
        "timeout_seconds": float(timeout),
        "scope": _SCOPE,
    }
