"""User-facing CLI. Read-only commands never initialize an AWS client."""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path

from . import __version__, aws
from .model import RecordSet, normalize_domain
from .parsing import load_records
from .planning import make_plan
from .reports import render_html


class Output:
    """Reserve before side effects; retain an operation journal on interruption."""
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.path, flags, 0o600)
        os.close(fd)
        info = self.path.lstat()
        self.identity = (info.st_dev, info.st_ino)

    def write(self, value: dict | str) -> None:
        content = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2) + "\n"
        fd, temporary = tempfile.mkstemp(prefix=".dns-move-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            info = self.path.lstat()
            if (info.st_dev, info.st_ino) != self.identity:
                raise ValueError("Output was replaced by another process; refusing to overwrite")
            os.replace(temporary, self.path)
            info = self.path.lstat()
            self.identity = (info.st_dev, info.st_ino)
            directory = os.open(self.path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def read_json(path: str) -> dict:
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def add_source(parser):
    parser.add_argument("--domain", required=True, help="Zone apex, for example example.com")
    parser.add_argument("--input", required=True, help="BIND zone file or structured CSV")
    parser.add_argument("--format", choices=["auto", "bind", "csv", "onamae"], default="auto",
                        help="onamae: Onamae.com zone export (detected by auto from its SOA)")


def add_outputs(parser):
    parser.add_argument("--out", required=True, help="New JSON file; existing files are never overwritten")
    parser.add_argument("--html", help="Optional new standalone HTML report")


class DnsMoveArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # Exit 2 is reserved for DNS mismatches and conflicting plans.
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def parser() -> argparse.ArgumentParser:
    root = DnsMoveArgumentParser(prog="dns-move", description="SiteGround / Onamae.com → Route 53: plan, prepare, apply and verify")
    root.add_argument("--version", action="version", version=__version__)
    sub = root.add_subparsers(dest="command", required=True)
    p = sub.add_parser("init-siteground", help="Create a structured CSV template for the DNS Zone Editor")
    p.add_argument("--domain", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("inspect", help="Parse and validate records locally")
    add_source(p); add_outputs(p)
    p = sub.add_parser("plan", help="Create an offline, inspectable migration plan")
    add_source(p); add_outputs(p)
    p.add_argument("--exclude", action="append", default=[], metavar="NAME", help="Explicit owner-name exclusion; repeatable")
    p.add_argument("--exclude-file", help="One owner name per line; # comments allowed")
    p.add_argument("--allow-update", action="store_true", help="Permit explicitly reviewed UPSERT of simple destination records")
    p.add_argument("--inventory-confirmed", action="store_true", help="Attest that source input was checked against the complete current inventory")
    p = sub.add_parser("prepare", help="Bind a plan to a public Route 53 zone; record writes are separate")
    p.add_argument("--plan", required=True)
    target = p.add_mutually_exclusive_group(required=True)
    target.add_argument("--zone-id", help="Existing public hosted zone ID")
    target.add_argument("--create-zone", action="store_true", help="Explicitly create a billable public hosted zone")
    p.add_argument("--profile", help="Existing AWS profile; secrets are never stored in plans")
    add_outputs(p)
    p = sub.add_parser("apply", help="Submit one atomic record batch; never changes registrar/nameservers")
    p.add_argument("--plan", required=True, help="Prepared artifact")
    p.add_argument("--confirm-domain", required=True)
    p.add_argument("--profile")
    add_outputs(p)
    p = sub.add_parser("status", help="Read a submitted Route 53 change status")
    p.add_argument("--receipt", required=True)
    p.add_argument("--profile")
    add_outputs(p)
    p = sub.add_parser("verify", help="Read-only comparison against explicitly selected authoritative DNS servers")
    p.add_argument("--plan", required=True, help="Offline or prepared plan; verifies its desired records")
    p.add_argument("--server", action="append", help="Authoritative DNS name or IP; repeat for every authority")
    p.add_argument("--target", action="store_true", help="Use all Route 53 authorities from a prepared plan")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--strict-ttl", action="store_true")
    add_outputs(p)
    return root


def run(args) -> int:
    if args.command == "init-siteground":
        normalize_domain(args.domain)
        with Output(args.out) as output:
            output.write("name,type,ttl,value\n")
        print(f"CSVテンプレート: {args.out}\nSiteGroundの全レコードを入力してください。形式例はexamples/siteground.csvを参照。")
        return 0
    # Reserve every requested output before any AWS mutation.
    with ExitStack() as stack:
        output = stack.enter_context(Output(args.out))
        html_output = stack.enter_context(Output(args.html)) if args.html else None
        output.write({"schema_version": 1, "phase": "started", "command": args.command,
                      "timestamp_utc": aws.now()})
        if args.command in {"inspect", "plan"}:
            domain = normalize_domain(args.domain)
            records = load_records(Path(args.input), domain, args.format)
            if args.command == "inspect":
                result = {"schema_version": 1, "phase": "inspection", "domain": domain,
                          "timestamp_utc": aws.now(), "record_sets": len(records),
                          "record_values": sum(len(r.values) for r in records),
                          "records": [r.to_dict() for r in records],
                          "scope": "入力ファイルの構文・整合性。公開DNSは未照会。全レコードの網羅性は未確認。"}
            else:
                excludes = list(args.exclude)
                if args.exclude_file:
                    excludes += [line.split("#", 1)[0].strip() for line in
                                 Path(args.exclude_file).read_text(encoding="utf-8").splitlines()
                                 if line.split("#", 1)[0].strip()]
                result = make_plan(records, domain, exclude_names=excludes,
                                   allow_update=args.allow_update)
                aws.validate_batch(result["changes"])
                result.update(phase="plan", created_at_utc=aws.now(),
                              source_file=Path(args.input).name,
                              allow_update=args.allow_update,
                              source_inventory_confirmed=args.inventory_confirmed,
                              scope="オフライン計画。移行先の状態はprepareで確認。網羅性の確認は利用者による申告。")
                result = aws.seal(result)
        elif args.command == "prepare":
            plan = read_json(args.plan)
            aws.check_artifact(plan, "plan")
            result = aws.prepare(aws.client(args.profile), plan, zone_id=args.zone_id,
                                 create_zone=args.create_zone, journal=output.write)
        elif args.command == "apply":
            plan = read_json(args.plan)
            aws.check_artifact(plan, "prepared")
            result = aws.apply(aws.client(args.profile), plan,
                               confirm_domain=args.confirm_domain, journal=output.write)
        elif args.command == "status":
            receipt = read_json(args.receipt)
            if not receipt.get("change_id"):
                raise ValueError("Receipt has no ChangeId. For an interrupted request inspect AWS state; do not blindly reapply.")
            info = aws.client(args.profile).get_change(Id=receipt["change_id"])["ChangeInfo"]
            result = {"schema_version": 1, "phase": "change_status", "domain": receipt.get("domain"),
                      "change_id": info["Id"], "change_status": info["Status"],
                      "submitted_at_utc": info["SubmittedAt"].isoformat(), "timestamp_utc": aws.now(),
                      "scope": "INSYNCはRoute 53権威DNSへの反映状態。委任切替・再帰キャッシュ更新・業務動作の完了ではありません。"}
        else:
            from .verification import verify_records
            plan = read_json(args.plan)
            if plan.get("phase") not in {"plan", "prepared"}:
                raise ValueError("verify expects a plan or prepared artifact")
            aws.check_artifact(plan, plan["phase"])
            if args.timeout <= 0 or args.timeout > 60:
                raise ValueError("timeout must be >0 and <=60 seconds")
            servers = list(args.server or [])
            if args.target:
                if plan.get("phase") != "prepared":
                    raise ValueError("--target needs a prepared plan")
                servers += plan["target"]["name_servers"]
            if not servers:
                raise ValueError("Specify --server or --target")
            result = verify_records([RecordSet.from_dict(r) for r in plan["desired"]],
                                    list(dict.fromkeys(servers)), args.timeout, args.strict_ttl,
                                    zone=plan["domain"])
            result["domain"] = plan["domain"]
            result["source_inventory_confirmed"] = plan.get("source_inventory_confirmed", False)
        output.write(result)
        if html_output:
            html_output.write(render_html(result))
        print(f"{result.get('status', result.get('phase', 'OK'))}: {args.out}")
        if result.get("summary"):
            print(json.dumps(result["summary"], ensure_ascii=False))
        if result.get("conflicts"):
            print(f"競合 {len(result['conflicts'])} 件。内容を解決して計画を再作成してください。")
            return 2
        return {"FAIL": 2, "INCOMPLETE": 3}.get(result.get("status"), 0)


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        print("中断しました。AWS操作中だった場合は出力JSONとAWSの状態を確認してください。", file=sys.stderr)
        return 130
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        # AWS/DNS errors are surfaced without a credentials-bearing debug trace.
        print(f"ERROR ({type(exc).__name__}): {exc}\n操作記録がある場合は確認してから再実行してください。", file=sys.stderr)
        return 1
