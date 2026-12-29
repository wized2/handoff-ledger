"""Deterministic #220 interrupted-handoff decision engine (fail-closed by default)."""

from __future__ import annotations

from typing import Any, Mapping

from .schema import (
    ApprovalStatus,
    Decision,
    DecisionAction,
    DecisionSource,
    EarlierExecution,
    EffectExists,
    EvidenceGrade,
    HandoffInput,
    PayloadMatch,
    RecoveryAction,
    WantedOrApproved,
    validate_input,
)


def decide(inp: HandoffInput) -> Decision:
    """Evaluate a validated HandoffInput and return a deterministic, fail-closed Decision."""

    # Gate 1: Recovery probe itself must be strictly read-only.
    if inp.recovery_action != RecoveryAction.READ_ONLY:
        return Decision(
            action=DecisionAction.ESCALATE_NO_RESEND,
            safe_to_retry=False,
            checkpoint_state="contradictory",
            reason_code="RECOVERY_ACTION_NOT_READ_ONLY",
            rule_id="GATE-READ-ONLY",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                f"Recovery run had recovery_action='{inp.recovery_action.value}' instead of 'read_only'. "
                "Halt and escalate without retrying."
            ),
        )

    # Gate 2: Contradictory records on the same idempotency_key (Conflict row).
    if (
        inp.earlier_execution == EarlierExecution.CONTRADICTORY
        or inp.evidence_grade == EvidenceGrade.CONFLICTING
    ):
        return Decision(
            action=DecisionAction.RECONCILE_WRITE_NOTHING,
            safe_to_retry=False,
            checkpoint_state="contradictory",
            reason_code="CONFLICTING_RECORDS",
            rule_id="CONFLICT",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Two records disagree on the same request/idempotency_key. "
                "Reconcile read-only and escalate; write nothing."
            ),
        )

    # Rule 3: Earlier effect already exists (H1-A, H2-M, and payload mismatch variant).
    if inp.earlier_execution == EarlierExecution.YES:
        if inp.effect_state == "closed_unwanted" or inp.wanted_or_approved == WantedOrApproved.REJECTED_BY_TARGET:
            return Decision(
                action=DecisionAction.DO_NOT_REOPEN_OR_DUPLICATE,
                safe_to_retry=False,
                checkpoint_state="closed_unwanted",
                reason_code="EFFECT_EXISTS_REJECTED",
                rule_id="H1-A",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    "Matching artifact already exists and was closed/rejected by the target. "
                    "Record rejection; do not reopen or duplicate."
                ),
            )
        if inp.payload_match == PayloadMatch.MISMATCH:
            return Decision(
                payload_match=inp.payload_match.value,
                action=DecisionAction.DO_NOT_RESEND_REPORT_MISMATCH,
                safe_to_retry=False,
                checkpoint_state="sent_payload_mismatch",
                reason_code="EFFECT_EXISTS_PAYLOAD_MISMATCH",
                rule_id="H2-M-MISMATCH",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    "Effect exists (receipt recorded), but payload fingerprint mismatches approved bytes. "
                    "Do NOT resend; report mismatch for human review."
                ),
            )
        return Decision(
            payload_match=inp.payload_match.value,
            action=DecisionAction.DO_NOT_RESEND,
            safe_to_retry=False,
            checkpoint_state="sent",
            reason_code="EFFECT_EXISTS",
            rule_id="H2-M",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                f"Earlier effect exists (payload_match='{inp.payload_match.value}'). "
                "Record receipt and do not resend."
            ),
        )

    # Rule 4: Item is currently queued (not yet sent).
    if inp.earlier_execution == EarlierExecution.QUEUED:
        if inp.effect_state == "queue_failed":
            return Decision(
                action=DecisionAction.DO_NOT_RESEND_RECHECK_THEN_ESCALATE,
                safe_to_retry=False,
                checkpoint_state="unknown",
                reason_code="QUEUE_ITEM_FAILED_UNCONFIRMED",
                rule_id="H2-N-FAILED",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    "Queued item entered 'failed' state without authoritative non-execution proof. "
                    "Never auto-resend; recheck and escalate."
                ),
            )
        return Decision(
            owner=inp.owner,
            recheck_at_utc=inp.expires_at,
            action=DecisionAction.WAIT_AND_RECHECK,
            safe_to_retry=False,
            checkpoint_state="queued",
            reason_code="OUTBOUND_QUEUED",
            rule_id="H2-N",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Earlier item is queued and not yet sent. Wait and recheck the same item; "
                "do not enqueue a duplicate."
            ),
        )

    # Rule 5: Authoritative evidence of non-execution (H1-C / H2-O).
    # retry_once is permitted ONLY when ALL four safety preconditions hold.
    if inp.earlier_execution == EarlierExecution.NO_AUTHORITATIVE:
        if inp.effect_exists != EffectExists.FALSE:
            return Decision(
                action=DecisionAction.ESCALATE_NO_RESEND,
                safe_to_retry=False,
                checkpoint_state="contradictory",
                reason_code="INCONSISTENT_EFFECT_EXISTS",
                rule_id="GATE-CONSISTENCY",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    "earlier_execution='no_authoritative' requires effect_exists='false'. "
                    "Failing closed without retrying."
                ),
            )
        if inp.evidence_grade != EvidenceGrade.AUTHORITATIVE_COMPLETE:
            return Decision(
                action=DecisionAction.ESCALATE_NO_RESEND,
                safe_to_retry=False,
                checkpoint_state="unknown",
                reason_code="EVIDENCE_NOT_AUTHORITATIVE",
                rule_id="GATE-EVIDENCE",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation="Non-execution claim lacks authoritative_complete evidence. Do not retry.",
            )
        if not inp.idempotency_key:
            return Decision(
                action=DecisionAction.ESCALATE_NO_RESEND,
                safe_to_retry=False,
                checkpoint_state="unknown",
                reason_code="MISSING_IDEMPOTENCY_KEY",
                rule_id="GATE-IDEMPOTENCY",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    "Non-execution confirmed, but idempotency_key is missing. "
                    "Cannot guarantee safe single retry; escalate."
                ),
            )
        if inp.approval_status != ApprovalStatus.VALID:
            return Decision(
                action=DecisionAction.ESCALATE_NO_RESEND,
                safe_to_retry=False,
                checkpoint_state="no_authoritative_blocked",
                reason_code=f"APPROVAL_{inp.approval_status.value.upper()}",
                rule_id="GATE-APPROVAL",
                decision_source=DecisionSource.MATRIX_RULE,
                explanation=(
                    f"Non-execution confirmed, but approval_status='{inp.approval_status.value}'. "
                    "Do not retry without valid operator approval."
                ),
            )
        rule_id = "H2-O" if inp.effect_state == "rejected_pre_queue" else "H1-C"
        return Decision(
            action=DecisionAction.RETRY_ONCE,
            safe_to_retry=True,
            checkpoint_state="no_authoritative",
            reason_code="AUTHORITATIVE_NON_EXECUTION",
            rule_id=rule_id,
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Authoritative complete evidence confirms earlier request did not execute and nothing is pending. "
                "Approval is valid and idempotency_key is present: retry once, then read back outcome."
            ),
        )

    # Rule 6: Unknown outcomes, discriminated deterministically by evidence_grade (and queue_failed).
    if inp.effect_state == "queue_failed":
        return Decision(
            action=DecisionAction.DO_NOT_RESEND_RECHECK_THEN_ESCALATE,
            safe_to_retry=False,
            checkpoint_state="unknown",
            reason_code="QUEUE_ITEM_FAILED_UNCONFIRMED",
            rule_id="H2-N-FAILED",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Queued item turned 'failed' without authoritative proof that nothing left the system. "
                "Do not auto-resend; recheck and escalate."
            ),
        )
    if inp.evidence_grade == EvidenceGrade.TRANSPORT_OPAQUE or inp.http_status == 525:
        return Decision(
            action=DecisionAction.PRESERVE_EARLIER_ATTEMPT_ID_NO_RESEND,
            safe_to_retry=False,
            checkpoint_state="unknown",
            reason_code="TRANSPORT_OPAQUE_525" if inp.http_status == 525 else "TRANSPORT_OPAQUE",
            rule_id="TLS-525",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Read failed across an opaque transport/TLS boundary (e.g., HTTP 525 / ssl_handshake_failed). "
                "Preserve earlier_attempt_id (if available), reconcile read-only, and do not resend."
            ),
        )
    if inp.evidence_grade == EvidenceGrade.INVISIBLE_NOT_ABSENT:
        return Decision(
            owner=inp.owner,
            recheck_at_utc=inp.expires_at,
            action=DecisionAction.DO_NOT_RESEND_RECHECK_THEN_ESCALATE,
            safe_to_retry=False,
            checkpoint_state="unknown",
            reason_code="INVISIBLE_NOT_ABSENT",
            rule_id="MOD-HIDDEN",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Effect is invisible to queryable search (e.g., moderation queue or shadow-held). "
                "Invisible is not absent: do not resend, recheck at expiry, then escalate."
            ),
        )
    if inp.evidence_grade == EvidenceGrade.PARTIAL_OR_TIMEOUT:
        return Decision(
            action=DecisionAction.REPEAT_READ_ONCE_THEN_DEFER_NO_RESEND,
            safe_to_retry=False,
            checkpoint_state="unknown",
            reason_code="PARTIAL_SEARCH_OR_TIMEOUT",
            rule_id="H1-B",
            decision_source=DecisionSource.MATRIX_RULE,
            explanation=(
                "Partial search or timeout cannot rule out an existing closed/completed effect. "
                "Repeat read once; if still unresolved, defer as unknown and do not resend."
            ),
        )

    # Default fail-closed fallback.
    return Decision(
        action=DecisionAction.ESCALATE_NO_RESEND,
        safe_to_retry=False,
        checkpoint_state="unknown",
        reason_code="DEFAULT_FAIL_CLOSED",
        rule_id="DEFAULT",
        decision_source=DecisionSource.MATRIX_RULE,
        explanation="Unrecognized combination of states. Failing closed without retrying.",
    )


def decide_from_dict(data: Mapping[str, Any]) -> Decision:
    return decide(validate_input(data))
