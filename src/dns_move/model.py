"""Strict, provider-independent DNS record model.

DNS names in :class:`RecordSet` are absolute.  Parse relative source names with
``canonical_name`` and relative RDATA with ``canonical_value`` before building a
record set.  Canonicalizing through DNS wire format folds only DNS name fields;
TXT bytes, their case, and their character-string boundaries are preserved.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.tokenizer


MIGRATABLE_TYPES = frozenset({"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "DS"})
DNSSEC_SIGNER_TYPES = frozenset(
    {"DNSKEY", "RRSIG", "NSEC", "NSEC3", "NSEC3PARAM", "CDS", "CDNSKEY"}
)
ACCEPTED_TYPES = MIGRATABLE_TYPES | DNSSEC_SIGNER_TYPES | {"SOA"}
MAX_TTL = 2_147_483_647
MAX_VALUES = 400
MAX_VALUE_LENGTH = 4_000
_LABEL = re.compile(rb"[a-zA-Z0-9_-]+\Z")
_DOMAIN_LABEL = re.compile(rb"[a-zA-Z0-9-]+\Z")
_NAME_FIELDS = ("target", "exchange", "mname", "rname", "signer", "next")


def _require_ascii_name(value: str) -> None:
    if not value.isascii():
        raise ValueError("Use ASCII/Punycode DNS names (xn--...); Unicode names are not converted automatically")


class _NameTokenizer(dns.tokenizer.Tokenizer):
    """Prevent implicit IDNA2003 rewriting of source owner and target names."""

    def as_name(
        self,
        token: dns.tokenizer.Token,
        origin: dns.name.Name | None = None,
        relativize: bool = False,
        relativize_to: dns.name.Name | None = None,
    ) -> dns.name.Name:
        try:
            _require_ascii_name(token.value)
        except ValueError as exc:
            raise dns.exception.SyntaxError(str(exc)) from exc
        return super().as_name(token, origin, relativize, relativize_to)


def _numeric_escapes(value: str, source_base: int, target_base: int, *, refuse: bool = False) -> str:
    """Translate only unescaped numeric escapes, preserving literal backslashes.

    BIND uses decimal byte escapes.  Route 53 uses octal for names and TXT.
    Quoted backslash pairs must be consumed together so ``\\\\255`` remains
    literal text rather than being interpreted as a byte escape.
    """
    result: list[str] = []
    index = 0
    while index < len(value):
        character = value[index]
        if character != "\\" or index + 1 >= len(value):
            result.append(character)
            index += 1
            continue
        following = value[index + 1]
        if following not in "0123456789":
            result.append(value[index:index + 2])
            index += 2
            continue
        digits = value[index + 1:index + 4]
        alphabet = "01234567" if source_base == 8 else "0123456789"
        if len(digits) != 3 or any(digit not in alphabet for digit in digits):
            raise ValueError("Malformed numeric DNS escape; exactly three valid digits are required")
        number = int(digits, source_base)
        if number > 255:
            raise ValueError("Numeric DNS escape is outside one byte")
        if refuse:
            raise ValueError("Numeric byte escapes in non-TXT Route 53 values are not supported")
        encoded = f"{number:03o}" if target_base == 8 else f"{number:03d}"
        result.append("\\" + encoded)
        index += 4
    return "".join(result)


def route53_name_to_bind(value: str) -> str:
    """Decode Route 53's octal name escapes into BIND decimal presentation."""
    return _numeric_escapes(value, 8, 10)


def route53_value_to_bind(rdtype: str, value: str) -> str:
    """Decode supported provider RDATA without guessing undocumented escapes."""
    return _numeric_escapes(value, 8, 10, refuse=rdtype.upper() != "TXT")


def _check_labels(name: dns.name.Name, *, allow_wildcard: bool = False) -> None:
    """Reject name spellings that need provider-specific escape translation."""
    if not name.is_absolute():
        raise ValueError("DNS name must be absolute (end with a dot)")
    for index, label in enumerate(name.labels[:-1]):
        if allow_wildcard and index == 0 and label == b"*":
            continue
        if not _LABEL.fullmatch(label):
            raise ValueError(
                "DNS labels must contain letters, digits, hyphens, or underscores; "
                "a wildcard is allowed only as the complete leftmost owner label"
            )


def normalize_domain(value: str) -> str:
    """Return a lower-case, absolute domain; IDNs must use explicit Punycode."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("A nonempty domain is required")
    text = value.strip()
    _require_ascii_name(text)
    try:
        name = dns.name.from_text(text, origin=dns.name.root)
    except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
        raise ValueError(f"Invalid domain {value!r}: {exc}") from exc
    if name == dns.name.root:
        raise ValueError("The root DNS zone is not a migration domain")
    if any(not _DOMAIN_LABEL.fullmatch(label) for label in name.labels[:-1]):
        raise ValueError("Domain labels may contain only letters, digits, and hyphens")
    if any(label.startswith(b"-") or label.endswith(b"-") for label in name.labels[:-1]):
        raise ValueError("Domain labels cannot begin or end with a hyphen")
    return name.canonicalize().to_text()


def canonical_name(value: str, origin: str) -> str:
    """Parse an owner using explicit BIND relative-name and ``@`` semantics."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("DNS owner is required; use @ for the zone apex")
    _require_ascii_name(value)
    try:
        origin_name = dns.name.from_text(normalize_domain(origin))
        name = dns.name.from_text(value.strip(), origin=origin_name)
        _check_labels(name, allow_wildcard=True)
    except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
        raise ValueError(f"Invalid DNS owner {value!r}: {exc}") from exc
    if not name.is_subdomain(origin_name):
        raise ValueError(f"DNS owner {name.to_text()} is outside zone {origin_name.to_text()}")
    return name.canonicalize().to_text()


def _record_type(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Record type must be text")
    normalized = value.strip().upper()
    if normalized not in ACCEPTED_TYPES:
        supported = ", ".join(sorted(MIGRATABLE_TYPES))
        raise ValueError(f"Unsupported record type {value!r}; supported migration types: {supported}")
    return normalized


def _canonical_rdata(rdtype: str, value: str, origin: dns.name.Name | None) -> str:
    rdtype = _record_type(rdtype)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{rdtype} record value must be nonempty text")
    if any(character in value for character in ("\n", "\r", "\x00")):
        raise ValueError("A record value must occupy one line; use quoted TXT chunks on that line")
    try:
        rdata = dns.rdata.from_text(
            dns.rdataclass.IN, rdtype, _NameTokenizer(value), origin=origin, relativize=False
        )
        if rdata.rdcomment is not None:
            raise ValueError("A record value cannot contain a trailing BIND comment")
        for field in _NAME_FIELDS:
            name = getattr(rdata, field, None)
            if isinstance(name, dns.name.Name):
                if not name.is_absolute():
                    raise ValueError("Relative host targets need an explicit source origin")
                _check_labels(name)
        wire = rdata.to_digestable(origin=origin)
        normalized = dns.rdata.from_wire(
            dns.rdataclass.IN, rdtype, wire, 0, len(wire), origin=None
        ).to_text(origin=None, relativize=False)
    except (dns.exception.DNSException, UnicodeError, ValueError, TypeError, OverflowError) as exc:
        raise ValueError(f"Invalid {rdtype} value {value!r}: {exc}") from exc
    if len(normalized) > MAX_VALUE_LENGTH:
        raise ValueError(f"{rdtype} value exceeds Route 53's {MAX_VALUE_LENGTH}-character limit")
    if rdtype != "TXT":
        _numeric_escapes(normalized, 10, 8, refuse=True)
    return normalized


def canonical_value(rdtype: str, value: str, origin: str) -> str:
    """Normalize one RDATA value; relative target names append ``origin``.

    TXT is accepted in BIND RDATA syntax here.  CSV loading separately requires
    each TXT character-string to be quoted, preventing ambiguous pasted text.
    """
    if not isinstance(origin, str) or not origin.strip():
        raise ValueError("An explicit DNS origin is required")
    _require_ascii_name(origin)
    try:
        # Verification may use the record owner (including _service or a
        # wildcard owner) as origin for already absolute RDATA.
        origin_name = dns.name.from_text(origin.strip(), origin=dns.name.root)
        _check_labels(origin_name, allow_wildcard=True)
    except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
        raise ValueError(f"Invalid DNS origin {origin!r}: {exc}") from exc
    return _canonical_rdata(rdtype, value, origin_name)


@dataclass(frozen=True)
class RecordSet:
    name: str
    type: str
    ttl: int
    values: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.endswith("."):
            raise ValueError("RecordSet owner must be an absolute DNS name ending with a dot")
        _require_ascii_name(self.name)
        try:
            name = dns.name.from_text(self.name, origin=None)
            _check_labels(name, allow_wildcard=True)
        except (dns.exception.DNSException, UnicodeError, ValueError) as exc:
            raise ValueError(f"Invalid record owner {self.name!r}: {exc}") from exc
        if name == dns.name.root:
            raise ValueError("Root owner is not supported")
        rdtype = _record_type(self.type)
        if isinstance(self.ttl, bool) or not isinstance(self.ttl, int):
            raise ValueError("TTL must be an integer number of seconds")
        if not 0 <= self.ttl <= MAX_TTL:
            raise ValueError(f"TTL must be between 0 and {MAX_TTL} seconds")
        if not isinstance(self.values, (tuple, list)) or not self.values:
            raise ValueError("A record set must contain at least one value")
        if len(self.values) > MAX_VALUES:
            raise ValueError(f"A Route 53 record set can contain at most {MAX_VALUES} values")
        normalized = tuple(_canonical_rdata(rdtype, value, None) for value in self.values)
        if len(normalized) != len(set(normalized)):
            raise ValueError(f"Duplicate {rdtype} values at {self.name}")
        if rdtype in {"CNAME", "SOA"} and len(normalized) != 1:
            raise ValueError(f"{rdtype} must contain exactly one value at {self.name}")
        object.__setattr__(self, "name", name.canonicalize().to_text())
        object.__setattr__(self, "type", rdtype)
        object.__setattr__(self, "values", tuple(sorted(normalized)))

    def to_route53(self) -> dict[str, Any]:
        if self.type not in MIGRATABLE_TYPES:
            raise ValueError(f"{self.type} cannot be included in a Route 53 migration change")
        return {
            "Name": self.name,
            "Type": self.type,
            "TTL": self.ttl,
            "ResourceRecords": [
                {"Value": _numeric_escapes(value, 10, 8, refuse=self.type != "TXT")}
                for value in self.values
            ],
        }

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "type": self.type, "ttl": self.ttl, "values": list(self.values)}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "RecordSet":
        required = {"name", "type", "ttl", "values"}
        if not isinstance(value, dict) or set(value) != required:
            raise ValueError("A record set must have exactly name, type, ttl, and values fields")
        if not isinstance(value["values"], list):
            raise ValueError("Record-set values must be a JSON list")
        return cls(value["name"], value["type"], value["ttl"], tuple(value["values"]))


def delegation_violation(
    name: str, rdtype: str, delegations: dict[str, set[str]]
) -> str | None:
    """Describe data that would be hidden by the nearest parent-side zone cut."""
    owner = dns.name.from_text(name)
    ancestors = [cut for cut in delegations if owner.is_subdomain(dns.name.from_text(cut))]
    if not ancestors:
        return None
    # The cut nearest the apex wins: a nested NS record is already below it.
    cut = min(ancestors, key=lambda candidate: len(dns.name.from_text(candidate).labels))
    if name == cut and rdtype in {"NS", "DS"}:
        return None
    if rdtype in {"A", "AAAA"} and name in delegations[cut]:
        return None
    return f"{name} {rdtype} is at or below delegated subzone {cut}; only its NS, DS, and nameserver A/AAAA glue are supported"


def validate_records(records: list[RecordSet], domain: str) -> None:
    """Validate source-wide invariants without dropping any input records."""
    domain = normalize_domain(domain)
    origin = dns.name.from_text(domain)
    if not records:
        raise ValueError("The source contains no DNS record sets")
    seen: set[tuple[str, str]] = set()
    by_name: dict[str, set[str]] = {}
    delegations: dict[str, set[str]] = {}
    for record in records:
        if not isinstance(record, RecordSet):
            raise ValueError("Source records must be RecordSet objects")
        if not dns.name.from_text(record.name).is_subdomain(origin):
            raise ValueError(f"DNS owner {record.name} is outside zone {domain}")
        key = (record.name, record.type)
        if key in seen:
            raise ValueError(f"Duplicate record set {record.name} {record.type}; combine its values explicitly")
        seen.add(key)
        by_name.setdefault(record.name, set()).add(record.type)
        if record.type == "CNAME" and record.name == domain:
            raise ValueError("An apex CNAME is invalid; do not convert it automatically into an alias")
        if record.type == "SOA" and record.name != domain:
            raise ValueError("SOA is allowed only at the selected zone apex")
        if record.type == "DS" and record.name == domain:
            raise ValueError("An apex DS belongs in the parent zone and cannot be migrated here")
        if record.type == "NS" and record.name != domain:
            if record.name.startswith("*."):
                raise ValueError("Wildcard NS delegations are not supported")
            delegations[record.name] = set(record.values)
    for name, types in by_name.items():
        other = types - {"CNAME", "RRSIG", "NSEC", "NSEC3"}
        if "CNAME" in types and other:
            raise ValueError(f"CNAME at {name} conflicts with {', '.join(sorted(other))} data")
    for record in records:
        if record.type in DNSSEC_SIGNER_TYPES:
            continue
        violation = delegation_violation(record.name, record.type, delegations)
        if violation is not None:
            raise ValueError(violation)
