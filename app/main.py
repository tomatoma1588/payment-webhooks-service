import hashlib
import hmac
import json
import logging
import os
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError

from app.storage import WebhookStorage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)
logger = logging.getLogger("webhooks-service")

WEBHOOK_SECRET = os.getenv("WEBHOOK_SECRET", "dev-secret-key-change-me")

app = FastAPI(title="Payment Webhooks Service", version="0.1.0")
storage = WebhookStorage()


class PaymentWebhookPayload(BaseModel):
    idempotency_key: str = Field(..., min_length=1)
    event_id: str = Field(..., min_length=1)
    payment_id: str = Field(..., min_length=1)
    status: str = Field(..., min_length=1)
    amount: float = Field(..., gt=0)
    currency: str = Field(..., min_length=3, max_length=3)


def verify_hmac_signature(raw_body: bytes, signature: str | None, secret: str) -> bool:
    if not signature:
        return False
    expected_digest = hmac.new(
        secret.encode("utf-8"),
        raw_body,
        hashlib.sha256,
    ).hexdigest()
    # Поддерживаем формат "sha256=<hex>" или просто "<hex>"
    provided_digest = signature.removeprefix("sha256=").strip()
    return hmac.compare_digest(expected_digest, provided_digest)


@app.post("/webhooks/payments", status_code=200)
async def receive_payment_webhook(
    request: Request,
    x_signature: str | None = Header(default=None, alias="X-Signature"),
) -> dict:
    raw_body = await request.body()

    # 1. Проверка подписи
    if not verify_hmac_signature(raw_body, x_signature, WEBHOOK_SECRET):
        logger.warning("Rejected webhook: invalid or missing signature")
        raise HTTPException(status_code=401, detail="Invalid signature")

    # 2. Проверка JSON и схемы данных
    try:
        data = json.loads(raw_body.decode("utf-8"))
        payload = PaymentWebhookPayload.model_validate(data)
    except (UnicodeDecodeError, json.JSONDecodeError, ValidationError) as exc:
        logger.warning("Rejected webhook: invalid payload (%s)", exc)
        raise HTTPException(status_code=400, detail="Invalid payload") from exc

    # 3. Проверка идемпотентности
    is_new = storage.record_if_new(
        idempotency_key=payload.idempotency_key,
        event_id=payload.event_id,
        payment_id=payload.payment_id,
        status=payload.status,
    )

    if not is_new:
        logger.info(
            "Duplicate webhook ignored: idempotency_key=%s event_id=%s",
            payload.idempotency_key,
            payload.event_id,
        )
        return {
            "status": "duplicate",
            "idempotency_key": payload.idempotency_key,
            "event_id": payload.event_id,
        }

    logger.info(
        "Processed webhook: idempotency_key=%s event_id=%s payment_id=%s tx_status=%s",
        payload.idempotency_key,
        payload.event_id,
        payload.payment_id,
        payload.status,
    )
    return {
        "status": "processed",
        "idempotency_key": payload.idempotency_key,
        "event_id": payload.event_id,
    }
