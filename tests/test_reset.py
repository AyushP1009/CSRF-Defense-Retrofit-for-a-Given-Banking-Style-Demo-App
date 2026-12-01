"""Checks for the Reset Demo action and its CSRF protection."""

import importlib.util
from pathlib import Path

import pytest

import database
from app.csrf import generate_csrf_token


# Load the real banking app without confusing app.py with the app/ package.
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("banking_app_module", ROOT / "app.py")
banking = importlib.util.module_from_spec(spec)
spec.loader.exec_module(banking)


@pytest.fixture
def client(tmp_path, monkeypatch):
    # Never reset the real bank.db while running tests.
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "test-bank.db"))
    database.init_db()
    banking.app.config.update(TESTING=True)
    with banking.app.test_client() as test_client:
        response = test_client.post(
            "/login", data={"username": "alice", "password": "password123"}
        )
        assert response.status_code == 302
        yield test_client


def balance(username):
    conn = database.get_db()
    row = conn.execute(
        "SELECT balance FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    return row["balance"]


def test_reset_requires_post_and_csrf_token(client):
    assert client.get("/reset").status_code == 405
    assert client.post("/reset").status_code == 403
    assert client.post("/reset", data={"csrf_token": "wrong"}).status_code == 403
    assert balance("alice") == 1000

    dashboard = client.get("/dashboard").get_data(as_text=True)
    assert 'method="POST"' in dashboard
    assert 'action="/reset"' in dashboard
    assert 'name="csrf_token"' in dashboard


def test_reset_restores_balances_after_an_attack(client):
    with client.session_transaction() as session:
        assert session["security_mode"] == "vulnerable"
        token = generate_csrf_token(session)

    transfer = client.post("/transfer", data={"receiver": "attacker", "amount": "100"})
    assert transfer.status_code == 302
    assert balance("alice") == 900
    assert balance("attacker") == 200

    response = client.post("/reset", data={"csrf_token": token})
    assert response.status_code == 302
    assert balance("alice") == 1000
    assert balance("attacker") == 100

    # Reset also clears the login session.
    assert client.get("/dashboard").status_code == 302


def test_reset_remains_protected_even_if_transfer_csrf_is_disabled(client, monkeypatch):
    monkeypatch.setenv("CSRF_ENABLED", "false")
    assert client.post("/reset").status_code == 403
    assert balance("alice") == 1000


def test_reset_rejects_another_users_token(client):
    other = banking.app.test_client()
    other.post("/login", data={"username": "bob", "password": "password123"})
    with other.session_transaction() as session:
        other_token = generate_csrf_token(session)

    assert client.post("/reset", data={"csrf_token": other_token}).status_code == 403
    assert balance("alice") == 1000
