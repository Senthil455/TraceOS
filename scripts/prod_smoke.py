"""Temporary production-startup smoke test. Uses isolated temp data and random token."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
PY = sys.executable
token = secrets.token_urlsafe(36)


def run_fail_case(env_extra: dict[str, str], expect: list[str]) -> None:
    env = os.environ.copy()
    env.update(env_extra)
    proc = subprocess.run(
        [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8011"],
        cwd=BACKEND,
        env=env,
        capture_output=True,
        text=True,
        timeout=25,
    )
    output = (proc.stdout or "") + (proc.stderr or "")
    assert proc.returncode != 0, f"expected startup failure, got rc={proc.returncode}\n{output}"
    for needle in expect:
        assert needle in output, f"missing {needle!r} in output:\n{output[-2500:]}"
    print("failure gate ok:", expect[0])


with tempfile.TemporaryDirectory(prefix="traceos_prod_smoke_") as tmp:
    base = Path(tmp)
    data_dir = base / "data"
    allowed = base / "allowed"
    allowed.mkdir()
    common = {
        "TRACEOS_ENV": "production",
        "TRACEOS_DATA_DIR": str(data_dir),
        "TRACEOS_ALLOWED_ROOTS": str(allowed),
        "TRACEOS_SCHEDULER_ENABLED": "false",
        "TRACEOS_LOG_LEVEL": "INFO",
        "TRACEOS_OPENCLAW_BIN": "openclaw-not-installed",
        "TRACEOS_OPENSHELL_BIN": "openshell-not-installed",
    }

    # 1. Missing token and roots must stop startup.
    run_fail_case(
        {
            **common,
            "TRACEOS_ADMIN_TOKEN": "",
            "TRACEOS_ALLOWED_ROOTS": "",
            "TRACEOS_CORS_ORIGINS": "*",
        },
        ["production configuration is invalid", "TRACEOS_ADMIN_TOKEN", "TRACEOS_ALLOWED_ROOTS", "wildcard"],
    )

    # 2. Unmigrated production database must stop startup.
    run_fail_case(
        {**common, "TRACEOS_ADMIN_TOKEN": token, "TRACEOS_CORS_ORIGINS": ""},
        ["not at the latest Alembic migration"],
    )

    # 3. Migrate, then start production server and check behavior.
    env = os.environ.copy()
    env.update({**common, "TRACEOS_ADMIN_TOKEN": token, "TRACEOS_CORS_ORIGINS": ""})
    migrated = subprocess.run([PY, "-m", "alembic", "upgrade", "head"], cwd=BACKEND, env=env, capture_output=True, text=True, timeout=60)
    assert migrated.returncode == 0, migrated.stdout + migrated.stderr
    print("alembic upgrade head ok")

    proc = subprocess.Popen(
        [PY, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8012", "--proxy-headers", "--forwarded-allow-ips", "127.0.0.1"],
        cwd=BACKEND,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        base_url = "http://127.0.0.1:8012"
        for _ in range(40):
            try:
                urllib.request.urlopen(base_url + "/api/health", timeout=1)
                break
            except Exception:
                if proc.poll() is not None:
                    raise AssertionError("production server exited early:\n" + (proc.stdout.read() if proc.stdout else ""))
                time.sleep(0.5)
        else:
            raise AssertionError("production server did not become healthy")

        health_headers = urllib.request.urlopen(base_url + "/api/health").headers
        assert health_headers.get("X-Frame-Options") == "DENY"
        assert "default-src 'none'" in health_headers.get("Content-Security-Policy", "")

        try:
            urllib.request.urlopen(base_url + "/api/system/status")
            raise AssertionError("unauthenticated request succeeded")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401

        try:
            urllib.request.urlopen(base_url + "/api/docs")
            raise AssertionError("API docs exposed in production")
        except urllib.error.HTTPError as exc:
            assert exc.code == 404

        auth = {"Authorization": f"Bearer {token}"}
        status = json.load(urllib.request.urlopen(urllib.request.Request(base_url + "/api/system/status", headers=auth)))
        assert status["status"]["counts"]["events_total"] == 0
        settings = json.load(urllib.request.urlopen(urllib.request.Request(base_url + "/api/settings", headers=auth)))
        assert settings["settings"]["monitored_directories"] == []

        index = urllib.request.urlopen(base_url + "/overview")
        csp = index.headers.get("Content-Security-Policy", "")
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp
        html = index.read().decode("utf-8")
        import re

        asset = re.search(r'src="(/assets/[^"]+\.js)"', html)
        assert asset, "built JS asset not found in index"
        asset_headers = urllib.request.urlopen(base_url + asset.group(1)).headers
        assert "immutable" in asset_headers.get("Cache-Control", ""), asset_headers.get("Cache-Control")
        print("production startup ok: health, auth, docs-disabled, CSP, asset cache, empty production scope")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
print("ALL PRODUCTION SMOKE CHECKS PASSED")
