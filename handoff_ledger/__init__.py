"""Zero-dependency interrupted-handoff decision engine and append-only JSONL ledger."""

from .ledger import (
    LedgerIntegrityError,
    append_entry,
    expire_stale,
    read_ledger,
    resolve_active,
    verify_chain,
)
from .matrix import decide, decide_from_dict
from .schema import (
    ApprovalStatus,
    Decision,
    DecisionAction,
    DecisionSource,
    EarlierExecution,
    EffectExists,
    EventType,
    EvidenceGrade,
    GENESIS_HASH,
    HandoffInput,
    LedgerRecord,
    PayloadMatch,
    RecoveryAction,
    SCHEMA_VERSION,
    WantedOrApproved,
    validate_input,
)

__version__ = "0.1.0"

__all__ = [
    "ApprovalStatus",
    "Decision",
    "DecisionAction",
    "DecisionSource",
    "EarlierExecution",
    "EffectExists",
    "EventType",
    "EvidenceGrade",
    "GENESIS_HASH",
    "HandoffInput",
    "LedgerIntegrityError",
    "LedgerRecord",
    "PayloadMatch",
    "RecoveryAction",
    "SCHEMA_VERSION",
    "WantedOrApproved",
    "__version__",
    "append_entry",
    "decide",
    "decide_from_dict",
    "expire_stale",
    "read_ledger",
    "resolve_active",
    "validate_input",
    "verify_chain",
]
