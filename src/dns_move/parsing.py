"""Explicit CSV and BIND readers with no lossy DNS parser defaults."""

from __future__ import annotations

import csv
from pathlib import Path
import re
from typing import Any

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.tokenizer
import dns.zonefile

from .model import (
    ACCEPTED_TYPES,
    MAX_TTL,
    RecordSet,
    _NameTokenizer,
    canonical_name,
    canonical_value,
    normalize_domain,
    validate_records,
)


# The SOA primary server assigned by Onamae.com's DNS service (01.dnsv.jp).
_ONAMAE_SOA = re.compile(r"^[^;\r\n]*\sSOA\s+[0-9]+\.dnsv\.jp\.?\s", re.IGNORECASE | re.MULTILINE)
_TARGET_TYPES = frozenset({"CNAME", "MX", "NS", "SRV"})


def _reject_dotless_fqdn(name: str, domain: str) -> None:
    """Refuse a relative name that already ends with the zone name.

    BIND rules would silently turn ``www.example.com`` into
    ``www.example.com.example.com.``.  Nothing is corrected automatically.
    """
    if not name.endswith(".") and ("." + name.lower()).endswith("." + domain.rstrip(".")):
        raise ValueError(
            f"{name!r} has no trailing dot and would become {name}.{domain} ; "
            f"write {name}. for the full name (or {name}.{domain} if that is really intended)"
        )


class _ZoneTokenizer(_NameTokenizer):
    """Refuse ambiguous names, and remember TXT tokens with their quoting."""

    def __init__(self, text: str, *, filename: str, domain: str, require_absolute: bool):
        super().__init__(text, filename=filename)
        self.domain = domain
        self.require_absolute = require_absolute
        self.remaining: list[dns.tokenizer.Token] = []

    def as_name(self, token: dns.tokenizer.Token, *args: Any, **kwargs: Any) -> dns.name.Name:
        name = token.value
        try:
            _reject_dotless_fqdn(name, self.domain)
        except ValueError as exc:
            raise dns.exception.SyntaxError(str(exc)) from exc
        if self.require_absolute and name != "@" and not name.endswith("."):
            raise dns.exception.SyntaxError(
                f"{name!r} has no trailing dot; Onamae.com zone files must use full names. "
                f"Check the record in Onamae.com Navi and write the full name ending with a dot"
            )
        return super().as_name(token, *args, **kwargs)

    def get_remaining(self, max_tokens: int | None = None) -> list[dns.tokenizer.Token]:
        self.remaining = super().get_remaining(max_tokens)
        return self.remaining


class _Accumulator:
    """Validate every source row before an RRset can merge or discard it."""

    def __init__(self, domain: str):
        self.domain = domain
        self.entries: dict[tuple[str, str], tuple[int, set[str]]] = {}

    def add(self, name: str, rdtype: str, ttl: int, value: str) -> None:
        name = canonical_name(name, self.domain)
        rdtype = rdtype.upper()
        if rdtype not in ACCEPTED_TYPES:
            # Delegate the public error wording to the model.
            canonical_value(rdtype, value, self.domain)
        if isinstance(ttl, bool) or not isinstance(ttl, int) or not 0 <= ttl <= MAX_TTL:
            raise ValueError(f"TTL must be an integer between 0 and {MAX_TTL} seconds")
        value = canonical_value(rdtype, value, self.domain)
        key = (name, rdtype)
        if key in self.entries:
            previous_ttl, values = self.entries[key]
            if previous_ttl != ttl:
                raise ValueError(
                    f"Mixed TTLs for {name} {rdtype}: {previous_ttl} and {ttl}; choose one TTL explicitly"
                )
            if value in values:
                raise ValueError(f"Duplicate value for {name} {rdtype}: {value}")
            if rdtype in {"CNAME", "SOA"}:
                raise ValueError(f"{rdtype} at {name} must contain exactly one value")
            values.add(value)
        else:
            self.entries[key] = (ttl, {value})

    def finish(self) -> list[RecordSet]:
        records = [
            RecordSet(name, rdtype, ttl, tuple(sorted(values)))
            for (name, rdtype), (ttl, values) in sorted(self.entries.items())
        ]
        validate_records(records, self.domain)
        return records


class _StrictTransaction(dns.zonefile.RRsetsReaderTransaction):
    def __init__(self, manager: Any, accumulator: _Accumulator, tokenizer: _ZoneTokenizer):
        super().__init__(manager, True, False)
        self.accumulator = accumulator
        self.tokenizer = tokenizer

    def add(self, *args: Any) -> None:
        # Reader._rr_line calls this before dnspython's ordinary transaction
        # merges TTLs by minimum or silently replaces singleton CNAME RDATA.
        if len(args) != 3 or not isinstance(args[0], dns.name.Name) or not isinstance(args[2], dns.rdata.Rdata):
            raise dns.exception.SyntaxError("Unexpected DNS parser record shape")
        name, ttl, rdata = args
        # Unquoted text is split at spaces and cut at ";", corrupting SPF/DMARC.
        if rdata.rdtype == dns.rdatatype.TXT and not all(
            token.is_quoted_string() for token in self.tokenizer.remaining
        ):
            raise dns.exception.SyntaxError('TXT values must be quoted, such as "v=spf1 -all"')
        try:
            self.accumulator.add(
                name.to_text(),
                dns.rdatatype.to_text(rdata.rdtype),
                ttl,
                rdata.to_text(origin=None, relativize=False),
            )
        except ValueError as exc:
            raise dns.exception.SyntaxError(str(exc)) from exc
        super().add(*args)

    def _set_origin(self, origin: dns.name.Name) -> None:
        if not origin.is_subdomain(dns.name.from_text(self.accumulator.domain)):
            raise dns.exception.SyntaxError(f"$ORIGIN {origin.to_text()} is outside zone {self.accumulator.domain}")


class _StrictReader(dns.zonefile.Reader):
    def _eat_line(self) -> None:
        # In dnspython 2.7--2.9, both callers are the out-of-zone branches of
        # _rr_line/_generate_line.  The default quietly discards these rows.
        raise dns.exception.SyntaxError(f"Out-of-zone DNS owner {self.last_name}")


def _load_bind(text: str, domain: str, filename: str, *, require_absolute: bool = False) -> list[RecordSet]:
    accumulator = _Accumulator(domain)
    tokenizer = _ZoneTokenizer(text, filename=filename, domain=domain, require_absolute=require_absolute)
    manager = dns.zonefile.RRSetsReaderManager(
        origin=dns.name.from_text(domain), relativize=False, rdclass=dns.rdataclass.IN
    )
    try:
        with _StrictTransaction(manager, accumulator, tokenizer) as transaction:
            reader = _StrictReader(
                tokenizer,
                dns.rdataclass.IN,
                transaction,
                allow_include=False,
                allow_directives=("$ORIGIN", "$TTL"),
            )
            reader.read()
        return accumulator.finish()
    except (dns.exception.DNSException, ValueError) as exc:
        hint = ""
        if "string too long" in str(exc):
            hint = '; one TXT string holds at most 255 bytes, so split it on the same line: "first part" "second part"'
        raise ValueError(f"Invalid BIND input: {exc}{hint}") from exc


def _check_quoted_txt(value: str) -> None:
    """Require one or more quoted BIND strings, including an allowed empty one."""
    tokenizer = dns.tokenizer.Tokenizer(value)
    found = False
    try:
        while True:
            token = tokenizer.get()
            if token.is_eof():
                break
            if not token.is_quoted_string():
                raise ValueError('CSV TXT values must use quoted BIND strings, such as "v=spf1 -all"')
            found = True
    except dns.exception.DNSException as exc:
        raise ValueError(f"Invalid quoted TXT value: {exc}") from exc
    if not found:
        raise ValueError('CSV TXT values must use quoted BIND strings; use "" for an empty TXT value')


def _load_csv(path: Path, domain: str) -> list[RecordSet]:
    accumulator = _Accumulator(domain)
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as source:
            rows = csv.reader(source, strict=True)
            header = next(rows, None)
            if header != ["name", "type", "ttl", "value"]:
                raise ValueError("CSV header must be exactly name,type,ttl,value (in that order)")
            for row in rows:
                if not row:
                    continue
                if len(row) != 4:
                    raise ValueError(f"CSV line {rows.line_num}: expected exactly four fields")
                name, rdtype, ttl_text, value = (cell.strip() for cell in row)
                try:
                    if not re.fullmatch(r"[0-9]+", ttl_text):
                        raise ValueError("CSV TTL must be an integer number of seconds")
                    if rdtype.upper() == "TXT":
                        _check_quoted_txt(value)
                    _reject_dotless_fqdn(name, domain)
                    if rdtype.upper() in _TARGET_TYPES and value:
                        _reject_dotless_fqdn(value.split()[-1], domain)
                    accumulator.add(name, rdtype, int(ttl_text), value)
                except ValueError as exc:
                    raise ValueError(f"CSV line {rows.line_num}: {exc}") from exc
    except (csv.Error, UnicodeError) as exc:
        raise ValueError(f"Invalid CSV input: {exc}") from exc
    return accumulator.finish()


def load_records(path: Path, domain: str, format: str = "auto") -> list[RecordSet]:
    """Read explicit CSV or BIND data; CSV auto-detection uses only its suffix.

    No screen-copy/table heuristics are used.  In both formats ``@`` means apex,
    a name ending in ``.`` is absolute, and every other DNS name is relative to
    the selected domain (or a BIND ``$ORIGIN`` within that domain).  A name
    without a final dot that already ends with the domain is refused.

    ``onamae`` is BIND syntax in which every name must be absolute or ``@``.
    ``auto`` selects it when the SOA names Onamae.com's DNS service.
    """
    path = Path(path)
    domain = normalize_domain(domain)
    if format not in {"auto", "bind", "csv", "onamae"}:
        raise ValueError("Input format must be auto, bind, csv, or onamae")
    selected = "csv" if format == "auto" and path.suffix.lower() == ".csv" else format
    if selected == "csv":
        return _load_csv(path, domain)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeError as exc:
        raise ValueError(f"Input must be UTF-8 text: {exc}") from exc
    onamae = selected == "onamae" or (selected == "auto" and _ONAMAE_SOA.search(text) is not None)
    return _load_bind(text, domain, str(path), require_absolute=onamae)
