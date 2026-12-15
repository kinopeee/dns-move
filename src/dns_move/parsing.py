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
    def __init__(self, manager: Any, accumulator: _Accumulator):
        super().__init__(manager, True, False)
        self.accumulator = accumulator

    def add(self, *args: Any) -> None:
        # Reader._rr_line calls this before dnspython's ordinary transaction
        # merges TTLs by minimum or silently replaces singleton CNAME RDATA.
        if len(args) != 3 or not isinstance(args[0], dns.name.Name) or not isinstance(args[2], dns.rdata.Rdata):
            raise dns.exception.SyntaxError("Unexpected DNS parser record shape")
        name, ttl, rdata = args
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


def _load_bind(text: str, domain: str, filename: str) -> list[RecordSet]:
    accumulator = _Accumulator(domain)
    manager = dns.zonefile.RRSetsReaderManager(
        origin=dns.name.from_text(domain), relativize=False, rdclass=dns.rdataclass.IN
    )
    try:
        with _StrictTransaction(manager, accumulator) as transaction:
            reader = _StrictReader(
                _NameTokenizer(text, filename=filename),
                dns.rdataclass.IN,
                transaction,
                allow_include=False,
                allow_directives=("$ORIGIN", "$TTL"),
            )
            reader.read()
        return accumulator.finish()
    except (dns.exception.DNSException, ValueError) as exc:
        raise ValueError(f"Invalid BIND input: {exc}") from exc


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
    the selected domain (or a BIND ``$ORIGIN`` within that domain).
    """
    path = Path(path)
    domain = normalize_domain(domain)
    if format not in {"auto", "bind", "csv"}:
        raise ValueError("Input format must be auto, bind, or csv")
    selected = "csv" if format == "auto" and path.suffix.lower() == ".csv" else format
    if selected == "csv":
        return _load_csv(path, domain)
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeError as exc:
        raise ValueError(f"Input must be UTF-8 text: {exc}") from exc
    return _load_bind(text, domain, str(path))
