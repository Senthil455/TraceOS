from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Configure an isolated test environment BEFORE importing the application.
TEST_ROOT = Path(tempfile.mkdtemp(prefix="traceos_tests_"))
DATA_DIR = TEST_ROOT / "data"
LAB_DIR = DATA_DIR / "demo_lab"
DATA_DIR.mkdir(parents=True, exist_ok=True)
LAB_DIR.mkdir(parents=True, exist_ok=True)

os.environ["TRACEOS_DATA_DIR"] = str(DATA_DIR)
os.environ["TRACEOS_ADMIN_TOKEN"] = "test-admin-token-0123456789-abcdef"
os.environ["TRACEOS_SCHEDULER_ENABLED"] = "false"
os.environ["TRACEOS_ENV"] = "test"
os.environ["TRACEOS_ALLOWED_ROOTS"] = str(LAB_DIR)
os.environ["TRACEOS_OPENCLAW_BIN"] = "openclaw-not-installed-for-tests"
os.environ["TRACEOS_OPENSHELL_BIN"] = "openshell-not-installed-for-tests"
os.environ["TRACEOS_LOG_LEVEL"] = "WARNING"

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402

AUTH = {"Authorization": "Bearer test-admin-token-0123456789-abcdef"}


@pytest.fixture(autouse=True)
def reset_state():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    shutil.rmtree(LAB_DIR, ignore_errors=True)
    LAB_DIR.mkdir(parents=True, exist_ok=True)
    (LAB_DIR / "etc" / "apache2").mkdir(parents=True, exist_ok=True)
    (LAB_DIR / "logs").mkdir(parents=True, exist_ok=True)
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def lab_dir() -> Path:
    return LAB_DIR


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def auth_headers() -> dict[str, str]:
    return dict(AUTH)
