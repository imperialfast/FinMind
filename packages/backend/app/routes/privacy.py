"""Privacy endpoints: GDPR right of access (export) and erasure (delete)."""

import logging
import os
from datetime import datetime, timedelta

from flask import Blueprint, current_app, jsonify, request, send_file
from flask_jwt_extended import get_jwt_identity, jwt_required
from werkzeug.security import check_password_hash

from ..extensions import db
from ..models import DataExport, DeletionRequest, User
from ..services import privacy

bp = Blueprint("privacy", __name__)
logger = logging.getLogger("finmind.privacy")

EXPORTS_PER_MINUTE = 5
DELETIONS_PER_MINUTE = 3


def _iso(value):
    return value.isoformat() if value else None


def _user(uid: int) -> User | None:
    return db.session.get(User, uid)


def _export_dict(export: DataExport, with_download: bool = False) -> dict:
    data = {
        "id": export.id,
        "status": export.status,
        "created_at": _iso(export.created_at),
        "expires_at": _iso(export.expires_at),
        "downloaded_at": _iso(export.downloaded_at),
        "checksum_sha256": export.checksum_sha256,
    }
    if with_download:
        data["download_url"] = "/privacy/export/%s" % export.id
    return data


@bp.post("/export")
@jwt_required()
def create_export():
    uid = int(get_jwt_identity())
    user = _user(uid)
    if not user:
        return jsonify(error="not found"), 404
    if privacy.rate_limited(uid, "export", EXPORTS_PER_MINUTE):
        privacy.log_audit("pii_export_created", uid, "rate_limited")
        return jsonify(error="too many export requests, please slow down"), 429
    try:
        export = privacy.generate_export_package(current_app, user)
    except Exception:
        logger.exception("Export generation failed user=%s", uid)
        privacy.log_audit("pii_export_created", uid, "failed")
        return jsonify(error="export generation failed"), 500
    privacy.log_audit(
        "pii_export_created",
        uid,
        "ready",
        {"export_id": export.id, "expires_at": _iso(export.expires_at)},
    )
    return jsonify(_export_dict(export, with_download=True)), 201


@bp.get("/exports")
@jwt_required()
def list_exports():
    uid = int(get_jwt_identity())
    exports = (
        db.session.query(DataExport)
        .filter_by(user_id=uid)
        .order_by(DataExport.created_at.desc())
        .all()
    )
    return jsonify([_export_dict(e) for e in exports])


@bp.get("/export/<int:export_id>")
@jwt_required()
def download_export(export_id: int):
    uid = int(get_jwt_identity())
    export = db.session.get(DataExport, export_id)
    if not export or export.user_id != uid:
        return jsonify(error="not found"), 404
    if export.status == "expired" or export.expires_at < datetime.utcnow():
        export.status = "expired"
        db.session.commit()
        privacy.delete_export_file(current_app, export)
        privacy.log_audit(
            "pii_export_expired", uid, "expired", {"export_id": export.id}
        )
        return jsonify(error="export expired"), 410
    path = privacy.export_file_path(current_app, export.file_name)
    if not os.path.exists(path):
        user = _user(uid)
        if not user:
            return jsonify(error="not found"), 404
        regenerated = privacy.generate_export_package(current_app, user)
        privacy.log_audit(
            "pii_export_created",
            uid,
            "ready",
            {"export_id": regenerated.id, "reason": "regenerated_missing_file"},
        )
        return jsonify(_export_dict(regenerated, with_download=True)), 201
    export.downloaded_at = datetime.utcnow()
    db.session.commit()
    privacy.log_audit("pii_export_downloaded", uid, "success", {"export_id": export.id})
    return send_file(
        path,
        mimetype="application/json",
        as_attachment=True,
        download_name=export.file_name,
    )


@bp.post("/delete")
@jwt_required()
def request_deletion():
    uid = int(get_jwt_identity())
    user = _user(uid)
    if not user:
        return jsonify(error="not found"), 404
    if user.deleted_at is not None:
        privacy.log_audit("pii_deletion_requested", uid, "already_deactivated")
        return jsonify(error="deletion already in progress"), 409
    pending = (
        db.session.query(DeletionRequest)
        .filter_by(user_id=uid, status="pending")
        .order_by(DeletionRequest.requested_at.desc())
        .first()
    )
    if pending and pending.expires_at > datetime.utcnow():
        privacy.log_audit(
            "pii_deletion_requested",
            uid,
            "exists",
            {"request_id": pending.id},
        )
        return jsonify(error="a pending deletion request already exists"), 409
    if privacy.rate_limited(uid, "delete", DELETIONS_PER_MINUTE):
        privacy.log_audit("pii_deletion_requested", uid, "rate_limited")
        return jsonify(error="too many deletion requests, please slow down"), 429
    confirm_hours = int(current_app.config.get("DELETION_CONFIRM_HOURS", 24))
    deletion, token = privacy.create_deletion_request(
        user, confirm_hours, ip=request.remote_addr
    )
    privacy.log_audit(
        "pii_deletion_requested",
        uid,
        "pending",
        {"request_id": deletion.id, "expires_at": _iso(deletion.expires_at)},
    )
    return (
        jsonify(
            request_id=deletion.id,
            confirmation_token=token,
            expires_at=_iso(deletion.expires_at),
            message=(
                "Deletion request created. Within the expiry window confirm "
                "it with the one-time token and your password."
            ),
        ),
        201,
    )


@bp.post("/delete/confirm")
@jwt_required()
def confirm_deletion():
    uid = int(get_jwt_identity())
    user = _user(uid)
    if not user:
        return jsonify(error="not found"), 404
    data = request.get_json() or {}
    raw_id = data.get("request_id")
    token = str(data.get("confirmation_token") or "")
    password = str(data.get("password") or "")
    if not raw_id or not token or not password:
        return (
            jsonify(error="request_id, confirmation_token and password are required"),
            400,
        )
    try:
        request_id = int(raw_id)
    except (TypeError, ValueError):
        return jsonify(error="request_id must be an integer"), 400
    deletion = db.session.get(DeletionRequest, request_id)
    if not deletion or deletion.user_id != uid:
        privacy.log_audit("pii_deletion_confirmed", uid, "not_found")
        return jsonify(error="deletion request not found"), 404
    now = datetime.utcnow()
    if deletion.status != "pending":
        return jsonify(error="deletion request already processed"), 409
    if deletion.expires_at < now:
        privacy.log_audit(
            "pii_deletion_confirmed",
            uid,
            "expired",
            {"request_id": deletion.id},
        )
        return (
            jsonify(error="confirmation token expired, request a new deletion"),
            400,
        )
    if privacy.hash_token(token) != deletion.confirmation_token_hash:
        privacy.log_audit(
            "pii_deletion_confirmed",
            uid,
            "bad_token",
            {"request_id": deletion.id},
        )
        return jsonify(error="invalid confirmation token"), 400
    if not check_password_hash(user.password_hash, password):
        privacy.log_audit(
            "pii_deletion_confirmed",
            uid,
            "bad_password",
            {"request_id": deletion.id},
        )
        return jsonify(error="invalid password"), 403
    grace_days = int(current_app.config.get("DELETION_GRACE_DAYS", 30))
    user.deleted_at = now
    deletion.status = "confirmed"
    deletion.confirmed_at = now
    deletion.purge_at = now + timedelta(days=grace_days)
    db.session.commit()
    privacy.revoke_user_sessions(current_app, uid)
    privacy.clear_user_cache(uid)
    privacy.log_audit(
        "pii_deletion_confirmed",
        uid,
        "success",
        {"request_id": deletion.id, "purge_at": _iso(deletion.purge_at)},
    )
    return (
        jsonify(
            status="confirmed",
            purge_at=_iso(deletion.purge_at),
            message=(
                "Your account is deactivated. All personal data is erased "
                "permanently after the grace period."
            ),
        ),
        200,
    )


@bp.get("/delete/status")
@jwt_required()
def deletion_status():
    uid = int(get_jwt_identity())
    deletion = (
        db.session.query(DeletionRequest)
        .filter_by(user_id=uid)
        .order_by(DeletionRequest.requested_at.desc())
        .first()
    )
    if not deletion:
        return jsonify(status="none")
    user = _user(uid)
    return jsonify(
        status=deletion.status,
        request_id=deletion.id,
        requested_at=_iso(deletion.requested_at),
        confirmed_at=_iso(deletion.confirmed_at),
        purge_at=_iso(deletion.purge_at),
        deleted=_iso(user.deleted_at) if user else None,
    )
