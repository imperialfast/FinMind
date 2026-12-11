import fnmatch
import os
import sys
import time

import pytest
from app import create_app
from app.config import Settings
from app.extensions import db
from app.extensions import redis_client
from app import models  # noqa: F401 - ensure models are registered


class TestSettings(Settings):
    # Override defaults for tests
    database_url: str = "sqlite+pysqlite:///:memory:"
    redis_url: str = "redis://localhost:6379/15"  # not used in tests
    jwt_secret: str = "test-secret"


def _setup_db(app):
    with app.app_context():
        db.create_all()


@pytest.fixture()
def app_fixture():
    # Ensure a clean env for tests
    os.environ.setdefault("FLASK_ENV", "testing")
    settings = TestSettings(
        database_url="sqlite+pysqlite:///:memory:",
        redis_url="redis://localhost:6379/15",
        jwt_secret="test-secret-with-32-plus-chars-1234567890",
    )
    app = create_app(settings)
    app.config.update(TESTING=True)
    _setup_db(app)
    try:
        redis_client.flushdb()
    except Exception:
        pass
    yield app
    with app.app_context():
        db.session.remove()
        db.drop_all()
    try:
        redis_client.flushdb()
    except Exception:
        pass


@pytest.fixture()
def client(app_fixture):
    return app_fixture.test_client()


@pytest.fixture()
def auth_header(client):
    # Register and login a default user, return auth header
    email = "test@example.com"
    password = "password123"
    r = client.post("/auth/register", json={"email": email, "password": password})
    register_debug = f"register failed: status={r.status_code}, body={r.get_json()}"
    assert r.status_code in (
        200,
        201,
        409,
    ), register_debug  # 409 if already exists
    r = client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    access = r.get_json()["access_token"]
    return {"Authorization": f"Bearer {access}"}


class _FakeRedis:
    """Minimal in-memory stand-in for the Redis client.

    Used automatically when no Redis server is reachable (local
    development). CI runs a real redis:7 service, where the real client
    is used unchanged.
    """

    def __init__(self):
        self._store = {}
        self._expires = {}

    def ping(self):
        return True

    def flushdb(self):
        self._store.clear()
        self._expires.clear()

    def _alive(self, key):
        expires = self._expires.get(key)
        if expires is not None and time.time() >= expires:
            self._store.pop(key, None)
            self._expires.pop(key, None)
            return False
        return key in self._store

    def get(self, key):
        if not self._alive(key):
            return None
        return self._store.get(key)

    def set(self, key, value):
        self._store[key] = value
        self._expires.pop(key, None)
        return True

    def setex(self, key, ttl, value):
        self._store[key] = value
        self._expires[key] = time.time() + int(ttl)
        return True

    def delete(self, *keys):
        removed = 0
        for key in keys:
            if key in self._store:
                del self._store[key]
                removed += 1
            self._expires.pop(key, None)
        return removed

    def incr(self, key):
        value = int(self._store.get(key, 0) or 0) + 1
        self._store[key] = value
        return value

    def expire(self, key, ttl):
        if key in self._store:
            self._expires[key] = time.time() + int(ttl)
        return True

    def scan(self, cursor=0, match=None, count=100):
        keys = [key for key in list(self._store) if self._alive(key)]
        if match:
            keys = fnmatch.filter(keys, match)
        return 0, keys


@pytest.fixture(autouse=True)
def redis_backend(app_fixture):
    """Use the real Redis client when reachable; otherwise patch a
    minimal in-memory fake into every module that imported it, so the
    suite runs green on machines without Redis.
    """
    import app.extensions as ext

    original = ext.redis_client
    try:
        original.ping()
    except Exception:
        fake = _FakeRedis()
        patched = [
            module
            for module in sys.modules.values()
            if getattr(module, "redis_client", None) is original
        ]
        for module in patched:
            module.redis_client = fake
        yield fake
        for module in patched:
            module.redis_client = original
        return
    yield original
