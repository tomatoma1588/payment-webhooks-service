import hashlib
import hmac
import json

from fastapi.testclient import TestClient

from app import main as app_main
from app.storage import WebhookStorage


def sign_payload(raw_body: bytes, secret: str) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def test_valid_webhook_and_duplicate_idempotency(tmp_path, monkeypatch):
    secret = "test-secret-key"
    monkeypatch.setattr(app_main, "WEBHOOK_SECRET", secret)
    monkeypatch.setattr(app_main, "storage", WebhookStorage(tmp_path / "test_webhooks.db"))

    client = TestClient(app_main.app)
    payload = {
        "idempotency_key": "idem-key-001",
        "event_id": "evt-001",
        "payment_id": "pay-001",
        "status": "approved",
        "amount": 49.99,
        "currency": "USD",
    }
    raw_body = json.dumps(payload).encode("utf-8")
    signature = sign_payload(raw_body, secret)

    # Перший запит — має обробитися як новий
    resp1 = client.post(
        "/webhooks/payments",
        content=raw_body,
        headers={"Content-Type": "application/json", "X-Signature": signature},
    )
    assert resp1.status_code == 200
    assert resp1.json()["status"] == "processed"

    # Повторний запит із тим самим idempotency_key — має розпізнатися як дубль
    resp2 = client.post(
        "/webhooks/payments",
        content=raw_body,
        headers={"Content-Type": "application/json", "X-Signature": signature},
    )
    assert resp2.status_code == 200
    assert resp2.json()["status"] == "duplicate"


def test_invalid_signature_returns_401(tmp_path, monkeypatch):
    secret = "test-secret-key"
    monkeypatch.setattr(app_main, "WEBHOOK_SECRET", secret)
    monkeypatch.setattr(app_main, "storage", WebhookStorage(tmp_path / "test_webhooks.db"))

    client = TestClient(app_main.app)
    payload = {
        "idempotency_key": "idem-key-002",
        "event_id": "evt-002",
        "payment_id": "pay-002",
        "status": "declined",
        "amount": 15.0,
        "currency": "USD",
    }
    raw_body = json.dumps(payload).encode("utf-8")

    resp = client.post(
        "/webhooks/payments",
        content=raw_body,
        headers={"Content-Type": "application/json", "X-Signature": "sha256=wrongsignature"},
    )
    assert resp.status_code == 401

def test_missing_signature_returns_401(tmp_path, monkeypatch):
    secret = "test-secret-key"
    monkeypatch.setattr(app_main, "WEBHOOK_SECRET", secret)
    monkeypatch.setattr(app_main, "storage", WebhookStorage(tmp_path / "test_webhooks.db"))

    client = TestClient(app_main.app)
    payload = {
        "idempotency_key": "idem-key-003",
        "event_id": "evt-003",
        "payment_id": "pay-003",
        "status": "approved",
        "amount": 20.0,
        "currency": "USD",
    }
    raw_body = json.dumps(payload).encode("utf-8")

    resp = client.post(
        "/webhooks/payments",
        content=raw_body,
        headers={"Content-Type": "application/json"},
    )
    assert resp.status_code == 401


def test_invalid_payload_returns_400(tmp_path, monkeypatch):
    secret = "test-secret-key"
    monkeypatch.setattr(app_main, "WEBHOOK_SECRET", secret)
    monkeypatch.setattr(app_main, "storage", WebhookStorage(tmp_path / "test_webhooks.db"))

    client = TestClient(app_main.app)
    # Пропущено обязательное поле currency и amount отрицательный
    bad_payload = {
        "idempotency_key": "idem-key-004",
        "event_id": "evt-004",
        "payment_id": "pay-004",
        "status": "approved",
        "amount": -10.0,
    }
    raw_body = json.dumps(bad_payload).encode("utf-8")
    signature = sign_payload(raw_body, secret)

    resp = client.post(
        "/webhooks/payments",
        content=raw_body,
        headers={"Content-Type": "application/json", "X-Signature": signature},
    )
    assert resp.status_code == 400