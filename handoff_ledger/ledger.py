"""Append-only JSONL ledger with flock locking, fsync, SHA-256 hash chain, and expiry tombstones."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Sequence
import uuid

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    fcntl = None

from .matrix import decide
from .schema import (
    DecisionAction,
    DecisionSource,
    EventType,
    GENESIS_HASH,
    HandoffInput,
    LedgerRecord,
    SCHEMA_VERSION,
    compute_entry_sha256,
    format_utc_iso,
    parse_utc_iso,
)

TERMINAL_CHECKPOINTS = frozenset({"sent", "sent_payload_mismatch", "closed_unwanted"})


class LedgerIntegrityError(Exception):
    """Raised when the JSONL ledger fails format, hash-chain, or supersedes verification."""


def _lock_fd(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_EX)


def _unlock_fd(fd: int) -> None:
    if fcntl is not None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _check_path(path: Path | str) -> Path:
    raw = str(path)
    if "\x00" in raw:
        raise ValueError("Ledger path must not contain NUL bytes")
    return Path(raw)


def _parse_record(raw_line: str, line_no: int) -> LedgerRecord:
    try:
        obj = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise LedgerIntegrityError(f"Line {line_no}: invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise LedgerIntegrityError(f"Line {line_no}: record must be a JSON object")
    if obj.get("schema_version") != SCHEMA_VERSION:
        raise LedgerIntegrityError(
            f"Line {line_no}: unsupported schema_version={obj.get('schema_version')!r}"
        )
    try:
        return LedgerRecord(
            schema_version=obj["schema_version"],
            entry_id=obj["entry_id"],
            event_type=EventType(obj["event_type"]),
            ts_utc=obj["ts_utc"],
            expires_at_utc=obj.get("expires_at_utc"),
            defaulted_at_utc=obj.get("defaulted_at_utc"),
            owner=obj.get("owner"),
            handoff_id=obj["handoff_id"],
            idempotency_key=obj.get("idempotency_key"),
            supersedes=obj.get("supersedes"),
            input=obj.get("input"),
            decision=obj["decision"],
            prev_sha256=obj.get("prev_sha256"),
            entry_sha256=obj.get("entry_sha256"),
        )
    except (KeyError, ValueError, TypeError) as exc:
        raise LedgerIntegrityError(f"Line {line_no}: invalid record schema: {exc}") from exc


def verify_chain(records: Sequence[LedgerRecord], *, strict: bool = False) -> list[str]:
    """Verify entry_id uniqueness, supersedes graph (no forks/forward refs), and SHA-256 chain."""
    errors: list[str] = []
    seen_ids: set[str] = set()
    superseded_by: dict[str, str] = {}
    prev_hash = GENESIS_HASH
    saw_chained: bool | None = None

    for idx, rec in enumerate(records, start=1):
        if rec.entry_id in seen_ids:
            errors.append(f"Line {idx}: duplicate entry_id '{rec.entry_id}'")
        if rec.supersedes is not None:
            if rec.supersedes == rec.entry_id:
                errors.append(f"Line {idx}: self-referential supersedes '{rec.supersedes}'")
            elif rec.supersedes not in seen_ids:
                errors.append(f"Line {idx}: dangling/forward supersedes '{rec.supersedes}'")
            elif rec.supersedes in superseded_by:
                errors.append(
                    f"Line {idx}: forked supersedes on '{rec.supersedes}' "
                    f"(already superseded by '{superseded_by[rec.supersedes]}')"
                )
            else:
                superseded_by[rec.supersedes] = rec.entry_id
        seen_ids.add(rec.entry_id)

        is_chained = rec.entry_sha256 is not None or rec.prev_sha256 is not None
        if saw_chained is None:
            saw_chained = is_chained
        elif saw_chained != is_chained:
            errors.append(f"Line {idx}: mixed chained and unchained records")

        if is_chained:
            if rec.prev_sha256 != prev_hash:
                errors.append(
                    f"Line {idx}: prev_sha256 mismatch (expected {prev_hash}, got {rec.prev_sha256})"
                )
            expected = compute_entry_sha256(rec.to_dict())
            if rec.entry_sha256 != expected:
                errors.append(
                    f"Line {idx}: entry_sha256 mismatch (expected {expected}, got {rec.entry_sha256})"
                )
            prev_hash = rec.entry_sha256 or prev_hash
        elif strict:
            errors.append(f"Line {idx}: unchained record rejected in --strict mode")

    return errors


def read_ledger(path: Path | str, *, verify: bool = True, strict: bool = False) -> list[LedgerRecord]:
    ledger_path = _check_path(path)
    if not ledger_path.exists():
        return []
    raw_bytes = ledger_path.read_bytes()
    if not raw_bytes:
        return []
    if not raw_bytes.endswith(b"\n"):
        raise LedgerIntegrityError("Ledger file does not end with a newline (possible truncated write)")

    text = raw_bytes.decode("utf-8")
    lines = text.splitlines()
    records = [_parse_record(line, i) for i, line in enumerate(lines, start=1)]
    if verify:
        errors = verify_chain(records, strict=strict)
        if errors:
            raise LedgerIntegrityError("; ".join(errors))
    return records


def resolve_active(records: Sequence[LedgerRecord]) -> list[LedgerRecord]:
    superseded_ids = {r.supersedes for r in records if r.supersedes is not None}
    return [r for r in records if r.entry_id not in superseded_ids]


def _write_record_line(ledger_path: Path, record: LedgerRecord) -> None:
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    line_bytes = (
        json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        + "\n"
    ).encode("utf-8")

    fd = os.open(str(ledger_path), os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o640)
    try:
        _lock_fd(fd)
        view = memoryview(line_bytes)
        written = 0
        while written < len(line_bytes):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write appending to ledger")
            written += n
        os.fsync(fd)
    finally:
        try:
            _unlock_fd(fd)
        finally:
            os.close(fd)


def _build_chained_record(
    *,
    existing: Sequence[LedgerRecord],
    event_type: EventType,
    ts_utc: str,
    expires_at_utc: str | None,
    defaulted_at_utc: str | None,
    owner: str | None,
    handoff_id: str,
    idempotency_key: str | None,
    supersedes: str | None,
    inp_dict: dict[str, Any] | None,
    decision_dict: dict[str, Any],
    hash_chain: bool,
) -> LedgerRecord:
    prev_hash: str | None = None
    if hash_chain:
        prev_hash = existing[-1].entry_sha256 if existing else GENESIS_HASH
        if prev_hash is None:
            raise LedgerIntegrityError("Cannot append chained entry to an unchained ledger")

    rec_base = {
        "schema_version": SCHEMA_VERSION,
        "entry_id": str(uuid.uuid4()),
        "event_type": event_type.value,
        "ts_utc": ts_utc,
        "expires_at_utc": expires_at_utc,
        "defaulted_at_utc": defaulted_at_utc,
        "owner": owner,
        "handoff_id": handoff_id,
        "idempotency_key": idempotency_key,
        "supersedes": supersedes,
        "input": inp_dict,
        "decision": decision_dict,
        "prev_sha256": prev_hash,
    }
    entry_hash = compute_entry_sha256(rec_base) if hash_chain else None
    return LedgerRecord(
        schema_version=SCHEMA_VERSION,
        entry_id=rec_base["entry_id"],
        event_type=event_type,
        ts_utc=ts_utc,
        expires_at_utc=expires_at_utc,
        defaulted_at_utc=defaulted_at_utc,
        owner=owner,
        handoff_id=handoff_id,
        idempotency_key=idempotency_key,
        supersedes=supersedes,
        input=inp_dict,
        decision=decision_dict,
        prev_sha256=prev_hash,
        entry_sha256=entry_hash,
    )


def append_entry(
    path: Path | str,
    inp: HandoffInput,
    *,
    supersedes: str | None = None,
    now: datetime | None = None,
    hash_chain: bool = True,
    dry_run: bool = False,
) -> LedgerRecord:
    ledger_path = _check_path(path)
    existing = read_ledger(ledger_path, verify=True)
    if supersedes is not None:
        known_ids = {r.entry_id for r in existing}
        if supersedes not in known_ids:
            raise LedgerIntegrityError(f"Cannot supersede unknown entry_id '{supersedes}'")
        already_superseded = {r.supersedes for r in existing if r.supersedes is not None}
        if supersedes in already_superseded:
            raise LedgerIntegrityError(f"entry_id '{supersedes}' is already superseded")

    ts = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    decision = decide(inp)
    record = _build_chained_record(
        existing=existing,
        event_type=EventType.DECISION,
        ts_utc=format_utc_iso(ts),
        expires_at_utc=inp.expires_at,
        defaulted_at_utc=None,
        owner=inp.owner,
        handoff_id=inp.handoff_id,
        idempotency_key=inp.idempotency_key,
        supersedes=supersedes,
        inp_dict=inp.to_dict(),
        decision_dict=decision.to_dict(),
        hash_chain=hash_chain,
    )
    if not dry_run:
        _write_record_line(ledger_path, record)
    return record


def expire_stale(
    path: Path | str,
    *,
    now: datetime | None = None,
    hash_chain: bool = True,
    dry_run: bool = False,
) -> list[LedgerRecord]:
    """Append EXPIRE tombstones for active non-terminal records whose expires_at_utc <= now."""
    ledger_path = _check_path(path)
    records = read_ledger(ledger_path, verify=True)
    now_dt = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
    now_str = format_utc_iso(now_dt)

    active = resolve_active(records)
    emitted: list[LedgerRecord] = []
    running = list(records)

    for rec in active:
        if rec.event_type == EventType.EXPIRE or rec.defaulted_at_utc is not None:
            continue
        if rec.expires_at_utc is None:
            continue
        checkpoint = rec.decision.get("checkpoint_state")
        source = rec.decision.get("decision_source")
        if checkpoint in TERMINAL_CHECKPOINTS or source == DecisionSource.HUMAN.value:
            continue
        if parse_utc_iso(rec.expires_at_utc, "expires_at_utc") > now_dt:
            continue

        preserved_state = "contradictory" if checkpoint == "contradictory" else "unknown"
        payload_match = rec.decision.get("payload_match", "unverified")
        decision_dict = {
            "action": DecisionAction.ESCALATE_NO_RESEND.value,
            "safe_to_retry": False,
            "checkpoint_state": preserved_state,
            "reason_code": "EXPIRY_DEFAULT_NO_RESEND",
            "rule_id": "EXPIRY-DEFAULT",
            "decision_source": DecisionSource.EXPIRY_DEFAULT.value,
            "explanation": (
                f"expires_at_utc ({rec.expires_at_utc}) elapsed with no human decision. "
                f"Preserved state '{preserved_state}', set defaulted_at_utc, and blocked auto-retry."
            ),
            "payload_match": payload_match,
            "owner": rec.owner,
            "recheck_at_utc": None,
        }
        tombstone = _build_chained_record(
            existing=running,
            event_type=EventType.EXPIRE,
            ts_utc=now_str,
            expires_at_utc=rec.expires_at_utc,
            defaulted_at_utc=now_str,
            owner=rec.owner,
            handoff_id=rec.handoff_id,
            idempotency_key=rec.idempotency_key,
            supersedes=rec.entry_id,
            inp_dict=None,
            decision_dict=decision_dict,
            hash_chain=hash_chain,
        )
        running.append(tombstone)
        emitted.append(tombstone)
        if not dry_run:
            _write_record_line(ledger_path, tombstone)

    return emitted
