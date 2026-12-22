# Payment Webhooks Service

Educational portfolio project built with FastAPI and SQLite to practice webhook signature verification, idempotent event handling, error logging, and automated testing with `pytest`.  
All payloads, identifiers, and test cases are **synthetic/fictional**. No real payment systems, credentials, or customer data are used.

## Overview
Payment providers often retry webhook deliveries (e.g., after timeouts or temporary `5xx` responses) and require signature verification to confirm authenticity:
- **HMAC-SHA256 verification:** validates `X-Signature` against the raw request body using `hmac.compare_digest` and the `WEBHOOK_SECRET` environment variable (rejects invalid/missing signatures with `401`).
- **Payload validation:** validates incoming JSON fields via Pydantic and rejects malformed/incomplete payloads with `400`.
- **Idempotency protection:** stores processed `idempotency_key` values in SQLite (`INSERT OR IGNORE`) so repeated deliveries return `200` with `"status": "duplicate"` without duplicate processing.
- **Logging:** logs rejected requests, duplicate deliveries, and processed events.

## Project Structure
```text
payment-webhooks-service/
├── README.md
├── requirements.txt
├── app/
│   ├── __init__.py
│   ├── main.py
│   └── storage.py
└── tests/
    └── test_webhooks.py