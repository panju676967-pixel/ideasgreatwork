"""ALLOWED_HOSTS enforcement (TrustedHostMiddleware) and the production wildcard warning."""

import json
import logging
import os
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.testclient import TestClient

import app.main as main_module
from app.core.config import settings

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ALLOWED = "allowed.example.test"

_PROBE = """
import json, sys
sys.path.insert(0, {root!r})
from fastapi.testclient import TestClient
from app.main import app
c = TestClient(app)
out = {{}}
for host in {hosts!r}:
    out[host] = c.get("/health", headers={{"Host": host}}).status_code
print(json.dumps(out))
"""


def probe_real_app(allowed_hosts_json: str | None, hosts: list[str], tmp_path: Path) -> dict[str, int]:
    """Import the REAL app in a clean process with ALLOWED_HOSTS set, and GET /health per Host header."""
    env = {k: v for k, v in os.environ.items() if k not in ("ALLOWED_HOSTS", "ENVIRONMENT")}
    if allowed_hosts_json is not None:
        env["ALLOWED_HOSTS"] = allowed_hosts_json
    code = _PROBE.format(root=str(PROJECT_ROOT), hosts=hosts)
    result = subprocess.run(
        [sys.executable, "-c", code], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=120
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.strip().splitlines()[-1])


def test_unlisted_host_gets_400(tmp_path):
    statuses = probe_real_app(json.dumps([ALLOWED]), ["evil.example.test", ALLOWED], tmp_path)
    assert statuses["evil.example.test"] == 400


def test_listed_host_works(tmp_path):
    statuses = probe_real_app(json.dumps([ALLOWED, "*.apps.example.test"]), [ALLOWED, "x.apps.example.test"], tmp_path)
    assert statuses[ALLOWED] == 200  # /health works for an allowed host
    assert statuses["x.apps.example.test"] == 200  # wildcard sub-domain entry


def test_wildcard_default_allows_every_host(tmp_path):
    hosts = ["anything.example.test", "10.1.2.3", "localhost"]
    # No ALLOWED_HOSTS set at all: the default ["*"] must keep every host (incl. Render-style) working
    assert set(probe_real_app(None, hosts, tmp_path).values()) == {200}
    assert set(probe_real_app('["*"]', hosts, tmp_path).values()) == {200}


def test_wildcard_allows_arbitrary_host_in_process():
    assert settings.ALLOWED_HOSTS == ["*"]
    client = TestClient(main_module.app)
    assert client.get("/health", headers={"Host": f"{uuid.uuid4().hex}.example.test"}).status_code == 200


def test_real_app_is_wired_with_settings_allowed_hosts():
    entries = [m for m in main_module.app.user_middleware if m.cls is TrustedHostMiddleware]
    assert len(entries) == 1
    assert list(entries[0].kwargs["allowed_hosts"]) == list(settings.ALLOWED_HOSTS)


async def _run_lifespan(monkeypatch):
    monkeypatch.setattr(main_module, "init_db_and_seed", lambda: None)
    monkeypatch.setattr(main_module, "check_encryption_key_matches_database", lambda: None)
    monkeypatch.setattr(main_module.Base.metadata, "create_all", lambda bind=None, **kw: None)
    async with main_module.lifespan(main_module.app):
        pass


def _host_warnings(caplog):
    return [r for r in caplog.records if r.levelno == logging.WARNING and "ALLOWED_HOSTS" in r.getMessage()]


async def test_production_warning_logged_once_when_wildcard_set(monkeypatch, caplog):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ALLOWED_HOSTS", ["*"])
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        await _run_lifespan(monkeypatch)  # must not crash
    warnings = _host_warnings(caplog)
    assert len(warnings) == 1
    assert "real domain" in warnings[0].getMessage()


async def test_production_warning_not_logged_with_explicit_hosts(monkeypatch, caplog):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ALLOWED_HOSTS", [ALLOWED])
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        await _run_lifespan(monkeypatch)
    assert _host_warnings(caplog) == []


async def test_no_warning_in_development_with_wildcard(monkeypatch, caplog):
    monkeypatch.setattr(settings, "ENVIRONMENT", "development")
    monkeypatch.setattr(settings, "ALLOWED_HOSTS", ["*"])
    with caplog.at_level(logging.WARNING, logger="offertrust"):
        await _run_lifespan(monkeypatch)
    assert _host_warnings(caplog) == []


@pytest.mark.parametrize("hosts", [["*"], ["a.example.test", "*"]])
def test_warn_helper_detects_wildcard_in_production(monkeypatch, hosts):
    monkeypatch.setattr(settings, "ENVIRONMENT", "production")
    monkeypatch.setattr(settings, "ALLOWED_HOSTS", hosts)
    assert main_module.warn_if_wildcard_allowed_hosts() is True
