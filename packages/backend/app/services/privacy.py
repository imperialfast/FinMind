"""Privacy services for GDPR (issue #76): PII export packages, the
two-step account deletion workflow, session revocation and audit trail.

Child rows are located by user_id and removed explicitly so purging
behaves the same on Postgres and SQLite regardless of foreign-key pragma
settings (the codebase intentionally uses plain FK columns, no
SQLAlchemy relationships).
"""

import hashlib
import json
import logging
import os
import secrets
import time
from datetime import datetime, timedelta

from flask import request
from werkzeug.security import check_password_hash

from ..extensions import db, redis_client
from ..models import (
    AdImpression,
    AuditLog,
    Bill,
    Category,
    DataExport,
    DeletionRequest,
    Expense,
    RecurringExpense,
    Reminder,
    User,
    UserSubscription,
)

logger = logging.getLogger("finmind.privacy")

REVOKED_KEY = "auth:revoked:{}"
RATE_LIMIT_KEY = "rl:privacy:{}:{}:{}"
PRIVACY_ACTIONS = (
    "pii_export_created",
    "pii_export_downloaded",
    "pii_export_expired",
    "pii_deletion_requested",
    "pii_deletion_confirmed",
    "pii_deletion_purged",
)


def _iso(value):
    return value.isoformat() if value else None


def log_audit(
    action: str,
    user_id: int | None,
    result: str = "success",
    details: dict | None = None,
    ip: str | None = None,
) -> AuditLog:
    """Write one row to the audit trail (who/when/what/where/outcome).

    Audit write failures must not break the surrounding workflow, but
    they are logged loudly.
    """
    if ip is None:
        try:
            ip = request.remote_addr
        except Exception:
            ip = None
    entry = AuditLog(
        user_id=user_id,
        action=action,
        result=result,
        ip_address=ip,
        details=json.dumps(details, default=str) if details is not None else None,
    )
    try:
        db.session.add(entry)
        db.session.commit()
    except Exception:
        db.session.rollback()
        logger.exception("Failed to write audit log action=%s user=%s", action, user_id)
    return entry


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def build_user_data(user: User) -> dict:
    """Collect every personal record belonging to user (GDPR Art. 20)."""
    uid = user.id
    categories = db.session.query(Category).filter_by(user_id=uid).all()
    expenses = db.session.query(Expense).filter_by(user_id=uid).all()
    recurring = db.session.query(RecurringExpense).filter_by(user_id=uid).all()
    bills = db.session.query(Bill).filter_by(user_id=uid).all()
    reminders = db.session.query(Reminder).filter_by(user_id=uid).all()
    impressions = db.session.query(AdImpression).filter_by(user_id=uid).all()
    subscriptions = db.session.query(UserSubscription).filter_by(user_id=uid).all()
    audit_rows = (
        db.session.query(AuditLog)
        .filter(AuditLog.user_id == uid, AuditLog.action.in_(PRIVACY_ACTIONS))
        .order_by(AuditLog.created_at.desc())
        .limit(500)
        .all()
    )
    counts = {
        "categories": len(categories),
        "expenses": len(expenses),
        "recurring_expenses": len(recurring),
        "bills": len(bills),
        "reminders": len(reminders),
        "ad_impressions": len(impressions),
        "subscriptions": len(subscriptions),
        "privacy_audit_logs": len(audit_rows),
    }
    return {
        "export_metadata": {
            "service": "FinMind",
            "format_version": "1.0",
            "exported_at": datetime.utcnow().isoformat() + "Z",
            "record_counts": counts,
        },
        "user_profile": {
            "id": user.id,
            "email": user.email,
            "preferred_currency": user.preferred_currency or "INR",
            "role": user.role,
            "created_at": _iso(user.created_at),
        },
        "categories": [
            {
                "id": c.id,
                "name": c.name,
                "created_at": _iso(c.created_at),
            }
            for c in categories
        ],
        "expenses": [
            {
                "id": e.id,
                "category_id": e.category_id,
                "amount": float(e.amount),
                "currency": e.currency,
                "expense_type": e.expense_type,
                "notes": e.notes,
                "spent_at": e.spent_at.isoformat() if e.spent_at else None,
                "source_recurring_id": e.source_recurring_id,
                "created_at": _iso(e.created_at),
            }
            for e in expenses
        ],
        "recurring_expenses": [
            {
                "id": r.id,
                "category_id": r.category_id,
                "amount": float(r.amount),
                "currency": r.currency,
                "expense_type": r.expense_type,
                "notes": r.notes,
                "cadence": r.cadence.value if r.cadence else None,
                "start_date": r.start_date.isoformat() if r.start_date else None,
                "end_date": r.end_date.isoformat() if r.end_date else None,
                "active": r.active,
            }
            for r in recurring
        ],
        "bills": [
            {
                "id": b.id,
                "name": b.name,
                "amount": float(b.amount),
                "currency": b.currency,
                "next_due_date": (
                    b.next_due_date.isoformat() if b.next_due_date else None
                ),
                "cadence": b.cadence.value if b.cadence else None,
                "autopay_enabled": b.autopay_enabled,
                "channel_whatsapp": b.channel_whatsapp,
                "channel_email": b.channel_email,
                "active": b.active,
            }
            for b in bills
        ],
        "reminders": [
            {
                "id": r.id,
                "bill_id": r.bill_id,
                "message": r.message,
                "send_at": _iso(r.send_at),
                "sent": r.sent,
                "channel": r.channel,
            }
            for r in reminders
        ],
        "ad_impressions": [
            {
                "id": a.id,
                "placement": a.placement,
                "created_at": _iso(a.created_at),
            }
            for a in impressions
        ],
        "subscriptions": [
            {
                "id": s.id,
                "plan_id": s.plan_id,
                "active": s.active,
                "started_at": _iso(s.started_at),
            }
            for s in subscriptions
        ],
        "privacy_audit_logs": [
            {
                "id": a.id,
                "action": a.action,
                "result": a.result,
                "ip_address": a.ip_address,
                "created_at": _iso(a.created_at),
            }
            for a in audit_rows
        ],
    }


def export_file_path(app, file_name: str) -> str:
    return os.path.join(app.config["EXPORT_STORAGE_DIR"], file_name)


def delete_export_file(app, export: DataExport) -> None:
    try:
        os.remove(export_file_path(app, export.file_name))
    except OSError:
        pass


def generate_export_package(app, user: User) -> DataExport:
    """Write the user's full PII package to disk and record it in DB."""
    payload = build_user_data(user)
    stamp = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    file_name = "finmind_export_%s_%s.json" % (user.id, stamp)
    directory = app.config["EXPORT_STORAGE_DIR"]
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, file_name)
    raw = json.dumps(payload, indent=2, default=str).encode("utf-8")
    checksum = hashlib.sha256(raw).hexdigest()
    with open(path, "wb") as handle:
        handle.write(raw)
    os.chmod(path, 0o600)
    ttl_hours = int(app.config.get("EXPORT_TTL_HOURS", 24))
    export = DataExport(
        user_id=user.id,
        status="ready",
        file_name=file_name,
        checksum_sha256=checksum,
        record_counts=json.dumps(payload["export_metadata"]["record_counts"]),
        expires_at=datetime.utcnow() + timedelta(hours=ttl_hours),
    )
    db.session.add(export)
    db.session.commit()
    return export


def remove_expired_exports(app, user_id: int | None = None) -> int:
    now = datetime.utcnow()
    query = db.session.query(DataExport).filter(DataExport.expires_at < now)
    if user_id is not None:
        query = query.filter_by(user_id=user_id)
    removed = 0
    for export in query.all():
        if export.status == "ready":
            delete_export_file(app, export)
            export.status = "expired"
            removed += 1
    if removed:
        db.session.commit()
    return removed


def create_deletion_request(
    user: User, hours: int, ip: str | None
) -> tuple[DeletionRequest, str]:
    token = secrets.token_urlsafe(32)
    deletion = DeletionRequest(
        user_id=user.id,
        status="pending",
        confirmation_token_hash=hash_token(token),
        expires_at=datetime.utcnow() + timedelta(hours=hours),
        ip_address=ip,
    )
    db.session.add(deletion)
    db.session.commit()
    return deletion, token


def check_confirmation_password(user: User, password: str) -> bool:
    return check_password_hash(user.password_hash, password)


def revoke_user_sessions(app, uid: int) -> None:
    """Record the revocation instant so refresh tokens issued before the
    deletion confirmation are rejected by the JWT blocklist loader."""
    now = int(time.time())
    refresh = app.config.get("JWT_REFRESH_TOKEN_EXPIRES", timedelta(hours=24))
    ttl = int(refresh.total_seconds()) + 60
    try:
        redis_client.setex(REVOKED_KEY.format(uid), ttl, now)
    except Exception:
        logger.exception("Session revocation failed for user=%s", uid)


def is_token_revoked(payload: dict) -> bool:
    """JWT blocklist hook. Only refresh tokens are checked: access tokens
    expire within minutes on their own."""
    if payload.get("type") != "refresh":
        return False
    uid = payload.get("sub")
    if uid is None:
        return False
    try:
        raw = redis_client.get(REVOKED_KEY.format(str(uid)))
    except Exception:
        logger.warning("Redis unavailable while checking token revocation")
        return False
    if not raw:
        return False
    try:
        revoked_at = int(raw)
    except (TypeError, ValueError):
        return False
    return revoked_at >= int(payload.get("iat") or 0)


def _value_matches(key, uid: int) -> bool:
    value = redis_client.get(key)
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("utf-8")
    return value == str(uid)


def clear_user_cache(uid: int) -> None:
    """Drop cached user data and the user's refresh sessions from Redis."""
    try:
        for pattern in ("user:%s:*" % uid, "insights:%s:*" % uid):
            cursor = 0
            while True:
                cursor, keys = redis_client.scan(
                    cursor=cursor, match=pattern, count=200
                )
                if keys:
                    redis_client.delete(*keys)
                if cursor == 0:
                    break
        cursor = 0
        while True:
            cursor, keys = redis_client.scan(
                cursor=cursor, match="auth:refresh:*", count=200
            )
            if keys:
                victims = [k for k in keys if _value_matches(k, uid)]
                if victims:
                    redis_client.delete(*victims)
            if cursor == 0:
                break
    except Exception:
        logger.exception("Cache purge failed for user=%s", uid)


def purge_user(app, uid: int, reason: str) -> bool:
    """Irreversibly erase a user and every personal record they own.

    Child rows are deleted explicitly (no reliance on ON DELETE CASCADE
    being enforced), stored export files are removed from disk, and audit
    rows are kept for compliance with the user link anonymized. The final
    pii_deletion_purged entry is written afterwards with user_id=None.
    """
    user = db.session.get(User, uid)
    if not user:
        return False
    email = user.email
    for export in db.session.query(DataExport).filter_by(user_id=uid).all():
        delete_export_file(app, export)
    db.session.query(Reminder).filter_by(user_id=uid).delete()
    db.session.query(Expense).filter_by(user_id=uid).delete()
    db.session.query(RecurringExpense).filter_by(user_id=uid).delete()
    db.session.query(Bill).filter_by(user_id=uid).delete()
    db.session.query(Category).filter_by(user_id=uid).delete()
    db.session.query(AdImpression).filter_by(user_id=uid).delete()
    db.session.query(UserSubscription).filter_by(user_id=uid).delete()
    db.session.query(DataExport).filter_by(user_id=uid).delete(
        synchronize_session=False
    )
    db.session.query(DeletionRequest).filter_by(user_id=uid).delete(
        synchronize_session=False
    )
    audit_rows = db.session.query(AuditLog).filter_by(user_id=uid)
    audit_rows.update({"user_id": None}, synchronize_session=False)
    db.session.delete(user)
    db.session.commit()
    log_audit(
        "pii_deletion_purged",
        None,
        "success",
        {"user_id": uid, "email": email, "reason": reason},
    )
    return True


def purge_due_deletions(app) -> int:
    """Purge every confirmed deletion whose grace period has elapsed."""
    now = datetime.utcnow()
    uids = [
        row.user_id
        for row in db.session.query(DeletionRequest)
        .filter(
            DeletionRequest.status == "confirmed",
            DeletionRequest.purge_at <= now,
        )
        .all()
    ]
    purged = 0
    for uid in uids:
        if purge_user(app, uid, reason="deletion grace period elapsed"):
            purged += 1
    return purged


def rate_limited(uid: int, action: str, limit: int) -> bool:
    """Best-effort per-minute limiter backed by Redis; fails open."""
    minute = int(time.time() // 60)
    key = RATE_LIMIT_KEY.format(uid, action, minute)
    try:
        count = redis_client.incr(key)
        if int(count) == 1:
            redis_client.expire(key, 65)
    except Exception:
        logger.warning("Rate limiter unavailable; allowing %s for user=%s", action, uid)
        return False
    return int(count) > limit
