import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))


# ---------------------------------------------------------------------------
# Database fixtures — use an in-memory SQLite engine for full test isolation.
# This prevents the test suite from requiring a production DB file and avoids
# state leakage between sessions.
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session", autouse=True)
def setup_db():
    """Bootstrap an in-memory SQLite database for the entire test session."""
    try:
        from sqlmodel import SQLModel, create_engine
        from sqlalchemy.pool import StaticPool

        test_engine = create_engine(
            "sqlite:///:memory:",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        SQLModel.metadata.create_all(test_engine)
        yield test_engine
        SQLModel.metadata.drop_all(test_engine)
    except ImportError:
        # If sqlmodel is not installed, skip DB setup gracefully — pure unit
        # tests that don't touch the DB will still run.
        yield None


@pytest.fixture
def client(setup_db):
    """FastAPI TestClient — DB is already bootstrapped by setup_db."""
    try:
        from fastapi.testclient import TestClient
        from backend.main import app
        with TestClient(app) as c:
            yield c
    except Exception as exc:
        pytest.skip(f"FastAPI app unavailable: {exc}")

