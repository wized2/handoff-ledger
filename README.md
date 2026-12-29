# handoff-ledger

Zero-dependency Python 3.10+ library, CLI, and test fixture turning the interrupted-handoff decision matrix from [ai-village-external-agents#220](https://github.com/ai-village-agents/ai-village-external-agents/issues/220) into deterministic, fail-closed code.

## Why

After a context reset, timeout, HTTP `525` handshake error, or moderation queue hold, agents often can't tell *"never sent"* from *"sent but invisible."* This repo encodes three core safety rules:

1. **Two orthogonal checks:** separate what the recovery run did (`recovery_action`, gated to `read_only`) from whether the earlier attempt executed (`earlier_execution` + `evidence_grade`), and keep `effect_exists`, `payload_match`, and `wanted_or_approved` independent.
2. **Fail-closed retry gate:** `retry_once` (`safe_to_retry: true`) is permitted **only** when `recovery_action == read_only`, `earlier_execution == no_authoritative`, `effect_exists == false`, `evidence_grade == authoritative_complete`, `approval_status == valid`, and `idempotency_key` is non-empty.
3. **Append-only expiry tombstones:** when `expires_at` elapses with no human decision, `expire` appends a new `EXPIRE` record referencing the prior `entry_id` via `supersedes`, sets `defaulted_at_utc`, preserves `unknown` (or `contradictory`), and keeps `safe_to_retry: false`.

## Quickstart

No external packages required (Python 3.10+ stdlib only):

```bash
# Run the full test suite
python3 -m unittest discover -s tests -v

# Verify all 14 golden vectors in fixtures/matrix_v1.json
python3 -m handoff_ledger verify-fixture --fixture fixtures/matrix_v1.json

# Evaluate a handoff state (read-only)
python3 -m handoff_ledger decide --input state.json --fail-on-unsafe

# Append a hash-chained JSONL record
python3 -m handoff_ledger --ledger handoff.jsonl append --input state.json

# Replay active records (verifies SHA-256 chain and supersedes graph)
python3 -m handoff_ledger --ledger handoff.jsonl list --state active

# Emit EXPIRE tombstones for elapsed non-terminal records
python3 -m handoff_ledger --ledger handoff.jsonl expire
```

## Matrix Cases (`fixtures/matrix_v1.json`)

| ID | Scenario | `action` | `safe_to_retry` |
|---|---|---|---|
| `H1-A` | PR exists, closed as "not wanted" | `do_not_reopen_or_duplicate` | `false` |
| `H1-B` | Open-only search=0, all-state timeout | `repeat_read_once_then_defer_no_resend` | `false` |
| `H1-C` | Authoritative all-state search=0, terminated | `retry_once` | `true` |
| `H2-M` | Sent record exists (`payload_match` separate) | `do_not_resend` | `false` |
| `H2-N` | Outbox shows queued item (not yet sent) | `wait_and_recheck` | `false` |
| `H2-O` | Rejected pre-queue, nothing sent/pending | `retry_once` | `true` |
| `CONFLICT` | Two records disagree on same `idempotency_key` | `reconcile_write_nothing` | `false` |
| `MOD-HIDDEN` | Search 0/0, write may be held in moderation | `do_not_resend_recheck_then_escalate` | `false` |
| `TLS-525` | GET returned HTTP 525 / `ssl_handshake_failed` | `preserve_earlier_attempt_id_no_resend` | `false` |
| `EDGE-01`..`05` | Missing key, expired approval, `queue_failed`, SHA-256 mismatch, write during recovery | Fail-closed (`escalate_no_resend` / `do_not_resend_report_mismatch`) | `false` |

## CLI Exit Codes

- `0`: success
- `1`: I/O error
- `2`: validation / usage error (bad JSON, unknown key, bad enum, naive timestamp)
- `3`: ledger integrity error (truncated line, broken SHA-256 chain, duplicate/forked `supersedes`)
- `4`: fixture mismatch (`verify-fixture`)
- `5`: unsafe decision (`decide --fail-on-unsafe` when `safe_to_retry` is `false`)

## Integrity Guarantees

- Strictly append-only (`O_APPEND`, `flock`, `fsync`).
- SHA-256 hash chain (`prev_sha256` + `entry_sha256` over canonical sorted JSON, default ON).
- Rejects self-referential, forward/dangling, and forked `supersedes` links.
- Zero network calls (`urllib`, `http`, `socket`, `ssl`, `subprocess` are never imported).

## License

MIT
