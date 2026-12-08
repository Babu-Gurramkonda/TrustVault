"""Tamper-evident append-only audit logging with HMAC-SHA256 hash chaining.

Design:
- All appends acquire PostgreSQL advisory transaction lock AUDIT_CHAIN_LOCK_KEY so
  sequence numbers are strictly gapless (1, 2, 3...) and prev_hash links linearly.
- Canonical JSON serialization ensures recomputation matches exactly after round-tripping
  through PostgreSQL.
- Database role grants + trigger (migration 0001) block UPDATE/DELETE/TRUNCATE.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.constants import AUDIT_CHAIN_LOCK_KEY, GENESIS_PREV_HASH
from app.models.audit_log import AuditLog

logger = logging.getLogger(__name__)
_CHECKPOINT_WRITE_LOCK = threading.Lock()


def compute_identifier_hmac(identifier: str, pii_key: str) -> str:
    """Pseudonymize unknown email identifiers in failed login logs using AUDIT_PII_KEY."""
    normalized = identifier.strip().lower().encode("utf-8")
    return hmac.new(pii_key.encode("utf-8"), normalized, hashlib.sha256).hexdigest()


def canonicalize_details(details: dict[str, Any] | None) -> str | None:
    if details is None:
        return None
    return json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_entry_hash(
    *,
    hmac_key: str,
    seq: int,
    occurred_at: datetime,
    request_id: uuid.UUID | None,
    actor_user_id: uuid.UUID | None,
    actor_role: str | None,
    action: str,
    resource_type: str | None,
    resource_id: uuid.UUID | None,
    outcome: str,
    reason_code: str | None,
    ip_address: str | None,
    attempted_identifier_hmac: str | None,
    details: str | None,
    prev_hash: str,
) -> str:
    occurred_utc = occurred_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    payload = [
        seq,
        occurred_utc,
        str(request_id) if request_id is not None else None,
        str(actor_user_id) if actor_user_id is not None else None,
        actor_role,
        action,
        resource_type,
        str(resource_id) if resource_id is not None else None,
        outcome,
        reason_code,
        ip_address,
        attempted_identifier_hmac,
        details,
        prev_hash,
    ]
    serialized = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return hmac.new(hmac_key.encode("utf-8"), serialized, hashlib.sha256).hexdigest()


def write_audit_checkpoint(settings: Settings, entry: AuditLog) -> None:
    """Best-effort external signed checkpoint append (call AFTER transaction commit)."""
    if settings.environment == "test":
        return
    try:
        checkpoint_file = Path(settings.audit_checkpoint_path)
        checkpoint_file.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "seq": entry.seq,
            "occurred_at": entry.occurred_at.astimezone(timezone.utc).isoformat(timespec="microseconds"),
            "entry_hash": entry.entry_hash,
        }
        body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        sig = hmac.new(
            settings.audit_checkpoint_key.get_secret_value().encode("utf-8"),
            body.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        line = json.dumps({"record": record, "sig": sig}, separators=(",", ":")) + "\n"
        with _CHECKPOINT_WRITE_LOCK:
            with checkpoint_file.open("a", encoding="utf-8") as handle:
                handle.write(line)
    except OSError as exc:
        logger.warning("Could not write audit checkpoint file: %s", exc)


def record_audit_event(
    db: Session,
    settings: Settings,
    *,
    action: str,
    outcome: str,
    request_id: uuid.UUID | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_role: str | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    reason_code: str | None = None,
    ip_address: str | None = None,
    attempted_identifier: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Append exactly one hash-chained entry to audit_logs inside the caller's transaction."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": AUDIT_CHAIN_LOCK_KEY})

    last = db.execute(
        select(AuditLog.seq, AuditLog.entry_hash).order_by(AuditLog.seq.desc()).limit(1)
    ).first()

    if last is None:
        next_seq = 1
        prev_hash = GENESIS_PREV_HASH
    else:
        next_seq = int(last.seq) + 1
        prev_hash = str(last.entry_hash)

    occurred_at = datetime.now(timezone.utc)
    details_json = canonicalize_details(details)
    identifier_hmac = (
        compute_identifier_hmac(attempted_identifier, settings.audit_pii_key.get_secret_value())
        if attempted_identifier is not None
        else None
    )

    entry_hash = compute_entry_hash(
        hmac_key=settings.audit_hmac_key.get_secret_value(),
        seq=next_seq,
        occurred_at=occurred_at,
        request_id=request_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        reason_code=reason_code,
        ip_address=ip_address,
        attempted_identifier_hmac=identifier_hmac,
        details=details_json,
        prev_hash=prev_hash,
    )

    entry = AuditLog(
        seq=next_seq,
        occurred_at=occurred_at,
        request_id=request_id,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        reason_code=reason_code,
        ip_address=ip_address,
        attempted_identifier_hmac=identifier_hmac,
        details=details_json,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(entry)
    db.flush()
    return entry


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    total_entries: int
    last_seq: int | None
    last_entry_hash: str | None
    broken_at_seq: int | None
    reason: str | None


def verify_audit_chain(db: Session, hmac_key: str) -> AuditVerificationResult:
    """Verify gapless sequence numbers, prev_hash links, and HMAC signatures across all audit_logs."""
    rows = (
        db.execute(
            select(AuditLog)
            .order_by(AuditLog.seq.asc())
            .execution_options(stream_results=True)
        )
        .scalars()
        .yield_per(500)
    )

    total_entries = 0
    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    last_seq: int | None = None
    last_hash: str | None = None

    try:
        for row in rows:
            total_entries += 1
            if row.seq != expected_seq:
                return AuditVerificationResult(
                    valid=False,
                    total_entries=total_entries,
                    last_seq=last_seq,
                    last_entry_hash=last_hash,
                    broken_at_seq=row.seq,
                    reason=f"Sequence gap or out-of-order entry: expected seq {expected_seq}, got {row.seq}",
                )
            if row.prev_hash != expected_prev:
                return AuditVerificationResult(
                    valid=False,
                    total_entries=total_entries,
                    last_seq=last_seq,
                    last_entry_hash=last_hash,
                    broken_at_seq=row.seq,
                    reason=f"Broken prev_hash link at seq {row.seq}",
                )
            recomputed = compute_entry_hash(
                hmac_key=hmac_key,
                seq=row.seq,
                occurred_at=row.occurred_at,
                request_id=row.request_id,
                actor_user_id=row.actor_user_id,
                actor_role=row.actor_role,
                action=row.action,
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                outcome=row.outcome,
                reason_code=row.reason_code,
                ip_address=row.ip_address,
                attempted_identifier_hmac=row.attempted_identifier_hmac,
                details=row.details,
                prev_hash=row.prev_hash,
            )
            if not hmac.compare_digest(recomputed, row.entry_hash):
                return AuditVerificationResult(
                    valid=False,
                    total_entries=total_entries,
                    last_seq=last_seq,
                    last_entry_hash=last_hash,
                    broken_at_seq=row.seq,
                    reason=f"HMAC mismatch at seq {row.seq} (entry modified or wrong key)",
                )
            expected_seq += 1
            expected_prev = row.entry_hash
            last_seq = row.seq
            last_hash = row.entry_hash
    finally:
        rows.close()

    return AuditVerificationResult(
        valid=True,
        total_entries=total_entries,
        last_seq=last_seq,
        last_entry_hash=last_hash,
        broken_at_seq=None,
        reason=None,
    )


@dataclass(frozen=True)
class CheckpointVerificationResult:
    valid: bool
    total_checkpoints: int
    last_seq: int | None
    broken_at_seq: int | None
    reason: str | None


def verify_audit_checkpoints(
    db: Session,
    *,
    checkpoint_path: str,
    checkpoint_key: str,
) -> CheckpointVerificationResult:
    """Verify external checkpoint HMAC signatures and cross-check them against PostgreSQL audit_logs."""
    path = Path(checkpoint_path)
    if not path.is_file():
        return CheckpointVerificationResult(
            valid=False,
            total_checkpoints=0,
            last_seq=None,
            broken_at_seq=None,
            reason="Checkpoint file not found",
        )

    parsed_checkpoints: list[tuple[int, str, str]] = []
    seen_seqs: set[int] = set()
    prev_seq = 0

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return CheckpointVerificationResult(
            valid=False,
            total_checkpoints=0,
            last_seq=None,
            broken_at_seq=None,
            reason=f"Unable to read checkpoint file: {exc}",
        )

    for idx, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            continue
        try:
            obj = json.loads(raw_line)
            record = obj["record"]
            sig = str(obj["sig"])
            seq = int(record["seq"])
            occurred_at_str = str(record["occurred_at"])
            entry_hash = str(record["entry_hash"])
        except Exception:  # noqa: BLE001
            return CheckpointVerificationResult(
                valid=False,
                total_checkpoints=len(parsed_checkpoints),
                last_seq=prev_seq or None,
                broken_at_seq=None,
                reason=f"Malformed checkpoint record at line {idx}",
            )

        body = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        expected_sig = hmac.new(
            checkpoint_key.encode("utf-8"),
            body.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return CheckpointVerificationResult(
                valid=False,
                total_checkpoints=len(parsed_checkpoints),
                last_seq=prev_seq or None,
                broken_at_seq=seq,
                reason=f"Checkpoint signature mismatch at seq {seq}",
            )
        if seq in seen_seqs or seq < 1:
            return CheckpointVerificationResult(
                valid=False,
                total_checkpoints=len(parsed_checkpoints),
                last_seq=prev_seq or None,
                broken_at_seq=seq,
                reason=f"Duplicate or invalid checkpoint seq {seq}",
            )
        seen_seqs.add(seq)
        parsed_checkpoints.append((seq, occurred_at_str, entry_hash))
        if seq > prev_seq:
            prev_seq = seq

    if not parsed_checkpoints:
        return CheckpointVerificationResult(
            valid=True,
            total_checkpoints=0,
            last_seq=None,
            broken_at_seq=None,
            reason=None,
        )

    seqs = [item[0] for item in parsed_checkpoints]
    db_rows = {
        row.seq: row
        for row in db.execute(select(AuditLog).where(AuditLog.seq.in_(seqs))).scalars().all()
    }
    for seq, occurred_at_str, entry_hash in parsed_checkpoints:
        db_row = db_rows.get(seq)
        if db_row is None:
            return CheckpointVerificationResult(
                valid=False,
                total_checkpoints=len(parsed_checkpoints),
                last_seq=prev_seq,
                broken_at_seq=seq,
                reason=f"Audit row seq {seq} missing from database",
            )
        db_occurred = db_row.occurred_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
        if db_occurred != occurred_at_str or not hmac.compare_digest(db_row.entry_hash, entry_hash):
            return CheckpointVerificationResult(
                valid=False,
                total_checkpoints=len(parsed_checkpoints),
                last_seq=prev_seq,
                broken_at_seq=seq,
                reason=f"Database row seq {seq} diverges from external checkpoint",
            )

    return CheckpointVerificationResult(
        valid=True,
        total_checkpoints=len(parsed_checkpoints),
        last_seq=prev_seq,
        broken_at_seq=None,
        reason=None,
    )
