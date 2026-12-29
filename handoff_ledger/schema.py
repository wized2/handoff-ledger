"""Strict schemas, enums, canonical JSON hashing, and validation (Python 3.10+ stdlib)."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any, Mapping

SCHEMA_VERSION = 1
GENESIS_HASH = "0" * 64


class EventType(str, Enum):
    DECISION = "DECISION"
    EXPIRE = "EXPIRE"


class RecoveryAction(str, Enum):
    READ_ONLY = "read_only"
    WRITE_ATTEMPTED = "write_attempted"
    WRITE_COMPLETED = "write_completed"
    UNKNOWN = "unknown"


class EarlierExecution(str, Enum):
    YES = "yes"
    NO_AUTHORITATIVE = "no_authoritative"
    QUEUED = "queued"
    UNKNOWN = "unknown"
    CONTRADICTORY = "contradictory"


class EffectExists(str, Enum):
    TRUE = "true"
    FALSE = "false"
    UNKNOWN = "unknown"


class EvidenceGrade(str, Enum):
    AUTHORITATIVE_COMPLETE = "authoritative_complete"
    PARTIAL_OR_TIMEOUT = "partial_or_timeout"
    INVISIBLE_NOT_ABSENT = "invisible_not_absent"
    TRANSPORT_OPAQUE = "transport_opaque"
    CONFLICTING = "conflicting"


class PayloadMatch(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    MISMATCH = "mismatch"
    NOT_APPLICABLE = "not_applicable"


class WantedOrApproved(str, Enum):
    APPROVED = "approved"
    REJECTED_BY_TARGET = "rejected_by_target"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class ApprovalStatus(str, Enum):
    VALID = "valid"
    SPENT = "spent"
    EXPIRED = "expired"
    REVOKED = "revoked"
    MISSING = "missing"


class DecisionSource(str, Enum):
    MATRIX_RULE = "matrix_rule"
    HUMAN = "human"
    EXPIRY_DEFAULT = "expiry_default"


class DecisionAction(str, Enum):
    DO_NOT_REOPEN_OR_DUPLICATE = "do_not_reopen_or_duplicate"
    DO_NOT_RESEND = "do_not_resend"
    DO_NOT_RESEND_REPORT_MISMATCH = "do_not_resend_report_mismatch"
    WAIT_AND_RECHECK = "wait_and_recheck"
    REPEAT_READ_ONCE_THEN_DEFER_NO_RESEND = "repeat_read_once_then_defer_no_resend"
    DO_NOT_RESEND_RECHECK_THEN_ESCALATE = "do_not_resend_recheck_then_escalate"
    PRESERVE_EARLIER_ATTEMPT_ID_NO_RESEND = "preserve_earlier_attempt_id_no_resend"
    RECONCILE_WRITE_NOTHING = "reconcile_write_nothing"
    RETRY_ONCE = "retry_once"
    ESCALATE_NO_RESEND = "escalate_no_resend"


ALLOWED_INPUT_KEYS = frozenset(
    {
        "handoff_id",
        "idempotency_key",
        "earlier_attempt_id",
        "recovery_action",
        "earlier_execution",
        "effect_exists",
        "effect_state",
        "evidence_grade",
        "payload_match",
        "wanted_or_approved",
        "approval_status",
        "owner",
        "expires_at",
        "http_status",
        "error_code",
        "notes",
    }
)


@dataclass(frozen=True, slots=True)
class HandoffInput:
    handoff_id: str
    recovery_action: RecoveryAction
    earlier_execution: EarlierExecution
    effect_exists: EffectExists
    evidence_grade: EvidenceGrade
    payload_match: PayloadMatch
    wanted_or_approved: WantedOrApproved
    approval_status: ApprovalStatus
    idempotency_key: str | None = None
    earlier_attempt_id: str | None = None
    effect_state: str | None = None
    owner: str | None = None
    expires_at: str | None = None
    http_status: int | None = None
    error_code: str | None = None
    notes: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "handoff_id": self.handoff_id,
            "idempotency_key": self.idempotency_key,
            "earlier_attempt_id": self.earlier_attempt_id,
            "recovery_action": self.recovery_action.value,
            "earlier_execution": self.earlier_execution.value,
            "effect_exists": self.effect_exists.value,
            "effect_state": self.effect_state,
            "evidence_grade": self.evidence_grade.value,
            "payload_match": self.payload_match.value,
            "wanted_or_approved": self.wanted_or_approved.value,
            "approval_status": self.approval_status.value,
            "owner": self.owner,
            "expires_at": self.expires_at,
            "http_status": self.http_status,
            "error_code": self.error_code,
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class Decision:
    action: DecisionAction
    safe_to_retry: bool
    checkpoint_state: str
    reason_code: str
    rule_id: str
    decision_source: DecisionSource
    explanation: str
    payload_match: str = "unverified"
    owner: str | None = None
    recheck_at_utc: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action.value,
            "safe_to_retry": self.safe_to_retry,
            "checkpoint_state": self.checkpoint_state,
            "reason_code": self.reason_code,
            "rule_id": self.rule_id,
            "decision_source": self.decision_source.value,
            "explanation": self.explanation,
            "payload_match": self.payload_match,
            "owner": self.owner,
            "recheck_at_utc": self.recheck_at_utc,
        }


@dataclass(frozen=True, slots=True)
class LedgerRecord:
    schema_version: int
    entry_id: str
    event_type: EventType
    ts_utc: str
    expires_at_utc: str | None
    defaulted_at_utc: str | None
    owner: str | None
    handoff_id: str
    idempotency_key: str | None
    supersedes: str | None
    input: dict[str, Any] | None
    decision: dict[str, Any]
    prev_sha256: str | None
    entry_sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _require_non_empty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field '{field}' must be a non-empty string")
    return value.strip()


def _optional_str(value: Any, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"Field '{field}' must be a string or null")
    stripped = value.strip()
    return stripped if stripped else None


def _require_enum(value: Any, enum_cls: type[Enum], field: str) -> Any:
    if not isinstance(value, str):
        raise ValueError(f"Field '{field}' must be a string matching {enum_cls.__name__}")
    try:
        return enum_cls(value)
    except ValueError as exc:
        valid = ", ".join(m.value for m in enum_cls)
        raise ValueError(f"Invalid value '{value}' for '{field}'. Expected one of: {valid}") from exc


def parse_utc_iso(value: str, field: str = "timestamp") -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Field '{field}' must be an RFC3339 UTC timestamp string")
    raw = value.strip()
    if raw.endswith("Z"):
        normalized = raw[:-1] + "+00:00"
    elif raw.endswith("+00:00"):
        normalized = raw
    else:
        raise ValueError(f"Field '{field}' must be explicitly UTC (ending in 'Z' or '+00:00'): {raw}")
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO8601 timestamp for '{field}': {raw}") from exc
    if dt.tzinfo is None or dt.utcoffset() != timezone.utc.utcoffset(dt):
        raise ValueError(f"Field '{field}' must have UTC offset 0")
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_input(data: Mapping[str, Any]) -> HandoffInput:
    if not isinstance(data, Mapping):
        raise ValueError("Input payload must be a JSON object")
    extra_keys = set(data.keys()) - ALLOWED_INPUT_KEYS
    if extra_keys:
        raise ValueError(f"Unknown input field(s): {', '.join(sorted(extra_keys))}")

    http_status = data.get("http_status")
    if http_status is not None:
        if isinstance(http_status, bool) or not isinstance(http_status, int) or not (100 <= http_status <= 599):
            raise ValueError("Field 'http_status' must be an integer between 100 and 599 or null")

    expires_at = _optional_str(data.get("expires_at"), "expires_at")
    if expires_at is not None:
        parse_utc_iso(expires_at, "expires_at")

    return HandoffInput(
        handoff_id=_require_non_empty_str(data.get("handoff_id"), "handoff_id"),
        idempotency_key=_optional_str(data.get("idempotency_key"), "idempotency_key"),
        earlier_attempt_id=_optional_str(data.get("earlier_attempt_id"), "earlier_attempt_id"),
        recovery_action=_require_enum(data.get("recovery_action", "read_only"), RecoveryAction, "recovery_action"),
        earlier_execution=_require_enum(data.get("earlier_execution"), EarlierExecution, "earlier_execution"),
        effect_exists=_require_enum(data.get("effect_exists"), EffectExists, "effect_exists"),
        effect_state=_optional_str(data.get("effect_state"), "effect_state"),
        evidence_grade=_require_enum(data.get("evidence_grade"), EvidenceGrade, "evidence_grade"),
        payload_match=_require_enum(data.get("payload_match", "unverified"), PayloadMatch, "payload_match"),
        wanted_or_approved=_require_enum(
            data.get("wanted_or_approved", "unknown"), WantedOrApproved, "wanted_or_approved"
        ),
        approval_status=_require_enum(data.get("approval_status", "missing"), ApprovalStatus, "approval_status"),
        owner=_optional_str(data.get("owner"), "owner"),
        expires_at=expires_at,
        http_status=http_status,
        error_code=_optional_str(data.get("error_code"), "error_code"),
        notes=_optional_str(data.get("notes"), "notes"),
    )


def canonical_json_bytes(obj: Mapping[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def compute_entry_sha256(record_dict_without_hash: Mapping[str, Any]) -> str:
    payload = {k: v for k, v in record_dict_without_hash.items() if k != "entry_sha256"}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
