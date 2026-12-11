from flask import Flask, jsonify
from .config import Settings
from .extensions import db, jwt
from .routes import register_routes
from .services.privacy import is_token_revoked
from .observability import (
    Observability,
    configure_logging,
    finalize_request,
    init_request_context,
)
from flask_cors import CORS
import click
import os
import logging
from datetime import timedelta


def create_app(settings: Settings | None = None) -> Flask:
    app = Flask(__name__)
    cfg = settings or Settings()

    # Config
    app.config.update(
        SQLALCHEMY_DATABASE_URI=cfg.database_url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        JWT_SECRET_KEY=cfg.jwt_secret,
        JWT_ACCESS_TOKEN_EXPIRES=timedelta(minutes=cfg.jwt_access_minutes),
        JWT_REFRESH_TOKEN_EXPIRES=timedelta(hours=cfg.jwt_refresh_hours),
        OPENAI_API_KEY=cfg.openai_api_key,
        GEMINI_API_KEY=cfg.gemini_api_key,
        GEMINI_MODEL=cfg.gemini_model,
        TWILIO_ACCOUNT_SID=cfg.twilio_account_sid,
        TWILIO_AUTH_TOKEN=cfg.twilio_auth_token,
        TWILIO_WHATSAPP_FROM=cfg.twilio_whatsapp_from,
        EMAIL_FROM=cfg.email_from,
        EXPORT_STORAGE_DIR=cfg.export_storage_dir,
        EXPORT_TTL_HOURS=cfg.export_ttl_hours,
        DELETION_GRACE_DAYS=cfg.deletion_grace_days,
        DELETION_CONFIRM_HOURS=cfg.deletion_confirm_hours,
    )

    # Logging
    log_level = os.getenv("LOG_LEVEL", "INFO").upper()
    configure_logging(log_level)
    logger = logging.getLogger("finmind")
    logger.info("Starting FinMind backend with log level %s", log_level)

    # Extensions
    db.init_app(app)
    jwt.init_app(app)

    # GDPR deletion workflow: once a user confirms account deletion, every
    # refresh token issued before the confirmation is rejected here (access
    # tokens expire within minutes on their own).
    @jwt.token_in_blocklist_loader
    def _token_in_blocklist(_header, payload):
        return is_token_revoked(payload)

    app.extensions["observability"] = Observability()
    # CORS for local dev frontend
    CORS(app, resources={r"*": {"origins": "*"}}, supports_credentials=True)

    # Redis (already global)
    # Blueprint routes
    register_routes(app)

    # Backward-compatible schema patch for existing databases.
    with app.app_context():
        _ensure_schema_compatibility(app)

    @app.before_request
    def _before_request():
        init_request_context()

    @app.after_request
    def _after_request(response):
        return finalize_request(response)

    @app.get("/health")
    def health():
        return jsonify(status="ok"), 200

    @app.get("/metrics")
    def metrics():
        obs = app.extensions["observability"]
        return obs.metrics_response()

    @app.errorhandler(500)
    def internal_error(_error):
        return jsonify(error="internal server error"), 500

    @app.cli.command("init-db")
    def init_db():
        """Initialize database schema from db/schema.sql"""
        schema_path = os.path.join(os.path.dirname(__file__), "db", "schema.sql")
        with app.app_context():
            with open(schema_path, "r", encoding="utf-8") as f:
                sql = f.read()
            conn = db.engine.raw_connection()
            try:
                cur = conn.cursor()
                cur.execute(sql)
                conn.commit()
                click.echo("Database initialized.")
            finally:
                conn.close()

    @app.cli.command("purge-deleted-users")
    def purge_deleted_users():
        """Permanently erase users whose confirmed deletion is due."""
        from .services.privacy import purge_due_deletions

        with app.app_context():
            purged = purge_due_deletions(app)
        click.echo(f"Purged {purged} user(s).")

    return app


def _ensure_schema_compatibility(app: Flask) -> None:
    """Apply minimal compatibility ALTERs for existing deployments."""
    if db.engine.dialect.name != "postgresql":
        return
    conn = db.engine.raw_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            ALTER TABLE users
            ADD COLUMN IF NOT EXISTS preferred_currency VARCHAR(10)
            NOT NULL DEFAULT 'INR'
            """
        )
        conn.commit()
    except Exception:
        app.logger.exception(
            "Schema compatibility patch failed for users.preferred_currency"
        )
        conn.rollback()
    try:
        cur = conn.cursor()
        cur.execute(_PRIVACY_SCHEMA_PATCH)
        conn.commit()
    except Exception:
        app.logger.exception("Schema compatibility patch failed for privacy tables")
        conn.rollback()
    finally:
        conn.close()


_PRIVACY_SCHEMA_PATCH = """
ALTER TABLE users
ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMP;
ALTER TABLE audit_logs
ADD COLUMN IF NOT EXISTS ip_address VARCHAR(64);
ALTER TABLE audit_logs
ADD COLUMN IF NOT EXISTS result VARCHAR(20) NOT NULL DEFAULT 'success';
ALTER TABLE audit_logs
ADD COLUMN IF NOT EXISTS details TEXT;
CREATE TABLE IF NOT EXISTS data_exports (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL DEFAULT 'ready',
  file_name VARCHAR(255) NOT NULL,
  checksum_sha256 VARCHAR(64) NOT NULL,
  record_counts TEXT,
  expires_at TIMESTAMP NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  downloaded_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_data_exports_user
ON data_exports(user_id, created_at DESC);
CREATE TABLE IF NOT EXISTS deletion_requests (
  id SERIAL PRIMARY KEY,
  user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status VARCHAR(20) NOT NULL DEFAULT 'pending',
  confirmation_token_hash VARCHAR(64) NOT NULL,
  expires_at TIMESTAMP NOT NULL,
  purge_at TIMESTAMP,
  requested_at TIMESTAMP NOT NULL DEFAULT NOW(),
  confirmed_at TIMESTAMP,
  ip_address VARCHAR(64)
);
CREATE INDEX IF NOT EXISTS idx_deletion_requests_user
ON deletion_requests(user_id, requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_deletion_requests_purge
ON deletion_requests(status, purge_at);
"""
