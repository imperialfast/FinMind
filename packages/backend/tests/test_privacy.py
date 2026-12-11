import hashlib
import json
import os
import time
from datetime import date, datetime, timedelta
from decimal import Decimal

import pytest

from app.extensions import db, redis_client
from app.models import (
    AuditLog,
    Bill,
    BillCadence,
    Category,
    DataExport,
    DeletionRequest,
    Expense,
    Reminder,
    User,
)
from app.services import privacy

PASSWORD = "password123"


@pytest.fixture()
def privacy_app(app_fixture, tmp_path):
    app_fixture.config["EXPORT_STORAGE_DIR"] = str(tmp_path)
    return app_fixture


def _register(client, email):
    r = client.post("/auth/register", json={"email": email, "password": PASSWORD})
    assert r.status_code in (200, 201), r.get_json()
    r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200, r.get_json()
    access = r.get_json()["access_token"]
    return {"Authorization": "Bearer %s" % access}


def _refresh_token(client, email):
    r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200
    return r.get_json()["refresh_token"]


def _user_id(client, auth):
    r = client.get("/auth/me", headers=auth)
    assert r.status_code == 200
    return r.get_json()["id"]


def _seed_records(app, uid):
    with app.app_context():
        category = Category(user_id=uid, name="Groceries")
        db.session.add(category)
        db.session.flush()
        db.session.add(
            Expense(
                user_id=uid,
                category_id=category.id,
                amount=Decimal("10.50"),
                currency="USD",
                notes="Lunch",
                spent_at=date(2026, 12, 1),
            )
        )
        db.session.add(
            Bill(
                user_id=uid,
                name="Rent",
                amount=Decimal("1200.00"),
                currency="USD",
                next_due_date=date(2026, 12, 28),
                cadence=BillCadence.MONTHLY,
            )
        )
        db.session.add(
            Reminder(
                user_id=uid,
                message="Pay rent",
                send_at=datetime.utcnow() + timedelta(days=2),
            )
        )
        db.session.commit()


def _confirm_deletion(client, auth):
    body = client.post("/privacy/delete", headers=auth).get_json()
    assert client.post("/privacy/delete", headers=auth).status_code == 409
    r = client.post(
        "/privacy/delete/confirm",
        headers=auth,
        json={
            "request_id": body["request_id"],
            "confirmation_token": body["confirmation_token"],
            "password": PASSWORD,
        },
    )
    assert r.status_code == 200, r.get_json()
    return r.get_json()


# ----------------------------------------------------------------- export


def test_export_creates_package_and_audit(client, privacy_app):
    auth = _register(client, "exporter@example.com")
    uid = _user_id(client, auth)
    _seed_records(privacy_app, uid)
    r = client.post("/privacy/export", headers=auth)
    assert r.status_code == 201
    body = r.get_json()
    assert body["status"] == "ready"
    assert body["download_url"] == "/privacy/export/%s" % body["id"]
    assert len(body["checksum_sha256"]) == 64
    with privacy_app.app_context():
        export = db.session.get(DataExport, body["id"])
        assert export is not None
        assert os.path.exists(privacy.export_file_path(privacy_app, export.file_name))
        audit = (
            db.session.query(AuditLog)
            .filter_by(user_id=uid, action="pii_export_created")
            .first()
        )
        assert audit is not None
        assert audit.result == "ready"
        assert audit.ip_address == "127.0.0.1"
        parsed = json.loads(audit.details)
        assert parsed["export_id"] == export.id


def test_export_download_returns_full_portable_data(client, privacy_app):
    auth = _register(client, "download@example.com")
    uid = _user_id(client, auth)
    _seed_records(privacy_app, uid)
    r = client.post("/privacy/export", headers=auth)
    export_id = r.get_json()["id"]
    r = client.get("/privacy/export/%s" % export_id, headers=auth)
    assert r.status_code == 200
    payload = json.loads(r.get_data(as_text=True))
    assert payload["user_profile"]["email"] == "download@example.com"
    assert payload["export_metadata"]["format_version"] == "1.0"
    assert payload["export_metadata"]["record_counts"]["expenses"] == 1
    assert payload["expenses"][0]["amount"] == 10.5
    assert payload["expenses"][0]["notes"] == "Lunch"
    assert payload["bills"][0]["name"] == "Rent"
    assert payload["reminders"][0]["message"] == "Pay rent"
    assert payload["categories"][0]["name"] == "Groceries"
    with privacy_app.app_context():
        export = db.session.get(DataExport, export_id)
        assert hashlib.sha256(r.get_data()).hexdigest() == export.checksum_sha256
        assert export.downloaded_at is not None
        audit = (
            db.session.query(AuditLog)
            .filter_by(user_id=uid, action="pii_export_downloaded")
            .first()
        )
        assert audit is not None


def test_export_requires_auth(client, privacy_app):
    assert client.post("/privacy/export").status_code == 401
    assert client.get("/privacy/exports").status_code == 401


def test_export_other_user_not_found(client, privacy_app):
    auth_a = _register(client, "owner-a@example.com")
    auth_b = _register(client, "owner-b@example.com")
    uid_a = _user_id(client, auth_a)
    _seed_records(privacy_app, uid_a)
    r = client.post("/privacy/export", headers=auth_a)
    export_id = r.get_json()["id"]
    r = client.get("/privacy/export/%s" % export_id, headers=auth_b)
    assert r.status_code == 404


def test_expired_export_returns_410_and_removes_file(client, privacy_app):
    auth = _register(client, "expiry@example.com")
    uid = _user_id(client, auth)
    r = client.post("/privacy/export", headers=auth)
    export_id = r.get_json()["id"]
    with privacy_app.app_context():
        export = db.session.get(DataExport, export_id)
        export.expires_at = datetime.utcnow() - timedelta(hours=1)
        db.session.commit()
    r = client.get("/privacy/export/%s" % export_id, headers=auth)
    assert r.status_code == 410
    with privacy_app.app_context():
        export = db.session.get(DataExport, export_id)
        assert export.status == "expired"
        assert not os.path.exists(
            privacy.export_file_path(privacy_app, export.file_name)
        )
        audit = (
            db.session.query(AuditLog)
            .filter_by(user_id=uid, action="pii_export_expired")
            .first()
        )
        assert audit is not None


def test_export_rate_limit(client, privacy_app):
    auth = _register(client, "ratelimit@example.com")
    uid = _user_id(client, auth)
    minute = int(time.time() // 60)
    redis_client.delete(privacy.RATE_LIMIT_KEY.format(uid, "export", minute))
    codes = [client.post("/privacy/export", headers=auth).status_code for _ in range(6)]
    assert codes == [201, 201, 201, 201, 201, 429]


# ---------------------------------------------------------------- deletion


def test_deletion_request_and_status(client, privacy_app):
    auth = _register(client, "deleteme@example.com")
    uid = _user_id(client, auth)
    r = client.post("/privacy/delete", headers=auth)
    assert r.status_code == 201
    body = r.get_json()
    assert body["confirmation_token"]
    assert body["expires_at"]
    r = client.get("/privacy/delete/status", headers=auth)
    assert r.get_json()["status"] == "pending"
    with privacy_app.app_context():
        stored = db.session.query(DeletionRequest).filter_by(user_id=uid).first()
        assert stored is not None
        assert stored.ip_address == "127.0.0.1"
        assert stored.confirmation_token_hash == privacy.hash_token(
            body["confirmation_token"]
        )
        assert stored.confirmation_token_hash != body["confirmation_token"]
        audit = (
            db.session.query(AuditLog)
            .filter_by(user_id=uid, action="pii_deletion_requested")
            .first()
        )
        assert audit is not None
        assert audit.result == "pending"
        assert audit.ip_address == "127.0.0.1"


def test_deletion_status_none_for_fresh_user(client, privacy_app):
    auth = _register(client, "fresh@example.com")
    r = client.get("/privacy/delete/status", headers=auth)
    assert r.status_code == 200
    assert r.get_json() == {"status": "none"}


def test_confirm_rejects_bad_token(client, privacy_app):
    auth = _register(client, "bottoken@example.com")
    uid = _user_id(client, auth)
    body = client.post("/privacy/delete", headers=auth).get_json()
    r = client.post(
        "/privacy/delete/confirm",
        headers=auth,
        json={
            "request_id": body["request_id"],
            "confirmation_token": "wrong-token",
            "password": PASSWORD,
        },
    )
    assert r.status_code == 400
    with privacy_app.app_context():
        user = db.session.get(User, uid)
        assert user.deleted_at is None
        audit = (
            db.session.query(AuditLog)
            .filter_by(
                user_id=uid,
                action="pii_deletion_confirmed",
                result="bad_token",
            )
            .first()
        )
        assert audit is not None


def test_confirm_rejects_wrong_password(client, privacy_app):
    auth = _register(client, "badpass@example.com")
    uid = _user_id(client, auth)
    body = client.post("/privacy/delete", headers=auth).get_json()
    r = client.post(
        "/privacy/delete/confirm",
        headers=auth,
        json={
            "request_id": body["request_id"],
            "confirmation_token": body["confirmation_token"],
            "password": "wrong-password",
        },
    )
    assert r.status_code == 403
    with privacy_app.app_context():
        user = db.session.get(User, uid)
        assert user.deleted_at is None


def test_confirm_rejects_expired_token(client, privacy_app):
    auth = _register(client, "expiredtok@example.com")
    uid = _user_id(client, auth)
    body = client.post("/privacy/delete", headers=auth).get_json()
    with privacy_app.app_context():
        deletion = db.session.query(DeletionRequest).filter_by(user_id=uid).first()
        deletion.expires_at = datetime.utcnow() - timedelta(hours=1)
        db.session.commit()
    r = client.post(
        "/privacy/delete/confirm",
        headers=auth,
        json={
            "request_id": body["request_id"],
            "confirmation_token": body["confirmation_token"],
            "password": PASSWORD,
        },
    )
    assert r.status_code == 400


def test_confirm_deletion_deactivates_and_revokes_sessions(client, privacy_app):
    email = "gone@example.com"
    auth = _register(client, email)
    uid = _user_id(client, auth)
    _seed_records(privacy_app, uid)
    refresh = _refresh_token(client, email)
    _confirm_deletion(client, auth)
    with privacy_app.app_context():
        user = db.session.get(User, uid)
        assert user.deleted_at is not None
        deletion = db.session.query(DeletionRequest).filter_by(user_id=uid).first()
        assert deletion.status == "confirmed"
        assert deletion.confirmed_at is not None
        assert deletion.purge_at is not None
        assert deletion.purge_at > user.deleted_at
        audit = (
            db.session.query(AuditLog)
            .filter_by(
                user_id=uid,
                action="pii_deletion_confirmed",
                result="success",
            )
            .first()
        )
        assert audit is not None
    # refresh sessions issued before the confirmation are revoked
    r = client.post("/auth/refresh", headers={"Authorization": "Bearer %s" % refresh})
    assert r.status_code == 401
    # login is rejected for the deleted account
    r = client.post("/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 401
    assert r.get_json()["error"] == "account deleted"


def test_export_still_works_after_soft_delete(client, privacy_app):
    auth = _register(client, "soft@example.com")
    uid = _user_id(client, auth)
    _seed_records(privacy_app, uid)
    _confirm_deletion(client, auth)
    # data stays reachable until the scheduled purge (GDPR Art. 20)
    r = client.post("/privacy/export", headers=auth)
    assert r.status_code == 201


def test_purge_due_deletions_erases_everything(client, privacy_app):
    email = "purge@example.com"
    auth = _register(client, email)
    uid = _user_id(client, auth)
    _seed_records(privacy_app, uid)
    r = client.post("/privacy/export", headers=auth)
    assert r.status_code == 201
    _confirm_deletion(client, auth)
    with privacy_app.app_context():
        deletion = db.session.query(DeletionRequest).filter_by(user_id=uid).first()
        deletion.purge_at = datetime.utcnow() - timedelta(minutes=1)
        db.session.commit()
        assert privacy.purge_due_deletions(privacy_app) == 1
    with privacy_app.app_context():
        assert db.session.get(User, uid) is None
        assert db.session.query(Expense).filter_by(user_id=uid).count() == 0
        assert db.session.query(Category).filter_by(user_id=uid).count() == 0
        assert db.session.query(Bill).filter_by(user_id=uid).count() == 0
        assert db.session.query(Reminder).filter_by(user_id=uid).count() == 0
        assert db.session.query(DataExport).filter_by(user_id=uid).count() == 0
        assert db.session.query(DeletionRequest).filter_by(user_id=uid).count() == 0
        purged_audit = (
            db.session.query(AuditLog)
            .filter_by(action="pii_deletion_purged", user_id=None)
            .first()
        )
        assert purged_audit is not None
        parsed = json.loads(purged_audit.details)
        assert parsed["user_id"] == uid
        assert parsed["email"] == email
        # compliance rows survive the purge with the user link anonymized
        remaining = (
            db.session.query(AuditLog).filter_by(action="pii_deletion_confirmed").all()
        )
        assert remaining
        assert all(row.user_id is None for row in remaining)
    storage = privacy_app.config["EXPORT_STORAGE_DIR"]
    assert not any(name.startswith("finmind_export_") for name in os.listdir(storage))
