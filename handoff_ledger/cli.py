"""CLI for handoff-ledger: decide, append, list, expire, verify-fixture."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Sequence

from .ledger import LedgerIntegrityError, append_entry, expire_stale, read_ledger, resolve_active
from .matrix import decide
from .schema import parse_utc_iso, validate_input

EXIT_OK = 0
EXIT_IO = 1
EXIT_USAGE = 2
EXIT_INTEGRITY = 3
EXIT_FIXTURE_MISMATCH = 4
EXIT_UNSAFE = 5


def _load_json_input(input_path: str) -> dict[str, Any]:
    if input_path == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(input_path).read_text(encoding="utf-8")
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("Input JSON must be an object")
    return obj


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="handoff-ledger",
        description="Append-only JSONL ledger and #220 interrupted-handoff decision engine.",
    )
    parser.add_argument(
        "--ledger",
        default=os.environ.get("HANDOFF_LEDGER_PATH", "handoff_ledger.jsonl"),
        help="Path to the JSONL ledger file (default: $HANDOFF_LEDGER_PATH or ./handoff_ledger.jsonl)",
    )
    parser.add_argument("--strict", action="store_true", help="Reject unchained records and integrity warnings")

    sub = parser.add_subparsers(dest="command", required=True)

    p_decide = sub.add_parser("decide", help="Evaluate a handoff state (read-only)")
    p_decide.add_argument("--input", required=True, help="JSON input file or '-' for stdin")
    p_decide.add_argument("--fail-on-unsafe", action="store_true", help="Exit 5 when safe_to_retry is false")

    p_append = sub.add_parser("append", help="Evaluate and append a decision record to the JSONL ledger")
    p_append.add_argument("--input", required=True, help="JSON input file or '-' for stdin")
    p_append.add_argument("--supersedes", default=None, help="Prior entry_id superseded by this record")
    p_append.add_argument("--now", default=None, help="Override UTC RFC3339 timestamp")
    p_append.add_argument("--no-hash-chain", action="store_true", help="Disable SHA-256 hash chaining")
    p_append.add_argument("--dry-run", action="store_true", help="Print record without writing")

    p_list = sub.add_parser("list", help="Replay and inspect ledger records")
    p_list.add_argument("--state", choices=("active", "superseded", "all"), default="active")
    p_list.add_argument("--handoff-id", default=None)
    p_list.add_argument("--no-verify-chain", action="store_true")

    p_expire = sub.add_parser("expire", help="Append EXPIRE tombstones for elapsed non-terminal records")
    p_expire.add_argument("--now", default=None, help="Override UTC RFC3339 timestamp")
    p_expire.add_argument("--no-hash-chain", action="store_true")
    p_expire.add_argument("--dry-run", action="store_true")

    p_verify = sub.add_parser("verify-fixture", help="Run the decision engine against a JSON test fixture")
    p_verify.add_argument("--fixture", default="fixtures/matrix_v1.json")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "decide":
            inp = validate_input(_load_json_input(args.input))
            decision = decide(inp)
            _print_json(decision.to_dict())
            if args.fail_on_unsafe and not decision.safe_to_retry:
                return EXIT_UNSAFE
            return EXIT_OK

        if args.command == "append":
            inp = validate_input(_load_json_input(args.input))
            now = parse_utc_iso(args.now, "--now") if args.now else None
            rec = append_entry(
                args.ledger,
                inp,
                supersedes=args.supersedes,
                now=now,
                hash_chain=not args.no_hash_chain,
                dry_run=args.dry_run,
            )
            _print_json(rec.to_dict())
            return EXIT_OK

        if args.command == "list":
            records = read_ledger(args.ledger, verify=not args.no_verify_chain, strict=args.strict)
            active_ids = {r.entry_id for r in resolve_active(records)}
            if args.state == "active":
                out = [r for r in records if r.entry_id in active_ids]
            elif args.state == "superseded":
                out = [r for r in records if r.entry_id not in active_ids]
            else:
                out = records
            if args.handoff_id:
                out = [r for r in out if r.handoff_id == args.handoff_id]
            _print_json([r.to_dict() for r in out])
            return EXIT_OK

        if args.command == "expire":
            now = parse_utc_iso(args.now, "--now") if args.now else None
            emitted = expire_stale(
                args.ledger,
                now=now,
                hash_chain=not args.no_hash_chain,
                dry_run=args.dry_run,
            )
            _print_json([r.to_dict() for r in emitted])
            return EXIT_OK

        if args.command == "verify-fixture":
            fixture = json.loads(Path(args.fixture).read_text(encoding="utf-8"))
            cases = fixture.get("cases")
            if not isinstance(cases, list):
                raise ValueError("Fixture must contain a 'cases' list")
            failures: list[dict[str, Any]] = []
            for case in cases:
                cid = case["id"]
                inp = validate_input(case["input"])
                got = decide(inp).to_dict()
                exp = case["expected"]
                mismatches = {
                    k: {"expected": v, "actual": got.get(k)}
                    for k, v in exp.items()
                    if got.get(k) != v
                }
                if mismatches:
                    failures.append({"id": cid, "mismatches": mismatches})
            summary = {
                "total": len(cases),
                "passed": len(cases) - len(failures),
                "failed": len(failures),
                "failures": failures,
            }
            _print_json(summary)
            return EXIT_FIXTURE_MISMATCH if failures else EXIT_OK

        return EXIT_USAGE
    except LedgerIntegrityError as exc:
        print(json.dumps({"error": "integrity_error", "detail": str(exc)}), file=sys.stderr)
        return EXIT_INTEGRITY
    except (ValueError, json.JSONDecodeError, KeyError) as exc:
        print(json.dumps({"error": "validation_error", "detail": str(exc)}), file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(json.dumps({"error": "io_error", "detail": str(exc)}), file=sys.stderr)
        return EXIT_IO


if __name__ == "__main__":
    sys.exit(main())
