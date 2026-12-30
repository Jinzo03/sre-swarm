from __future__ import annotations

import shutil
import stat
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
REPO_DIR = BASE_DIR / "checkout_service"


def _remove_readonly(func, path: str, _exc: OSError) -> None:
    """Let --reset remove Git objects marked read-only on Windows."""
    Path(path).chmod(stat.S_IWRITE | stat.S_IREAD)
    func(path)

REQUIREMENTS_TXT = """fastapi==0.115.6
uvicorn==0.34.0
prometheus-client==0.21.1
pydantic==2.10.4
pytest==8.3.4
httpx==0.28.1
"""

DOCKERFILE = """FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN mkdir -p /var/log/checkout

EXPOSE 8000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
"""

PRICING_V1 = '''"""Core pricing logic for checkout-api."""

from __future__ import annotations

PROMO_DISCOUNTS: dict[str, float] = {
    "SAVE10": 0.10,
    "SAVE20": 0.20,
}

TAX_RATE = 0.08


def calculate_order_total(
    items: list[dict[str, float | int]],
    promo_code: str | None = None,
) -> dict[str, float]:
    subtotal = sum(float(item["unit_price"]) * int(item["quantity"]) for item in items)
    discount_rate = PROMO_DISCOUNTS.get(promo_code.upper(), 0.0) if promo_code else 0.0
    discount = round(subtotal * discount_rate, 2)
    taxable = round(subtotal - discount, 2)
    tax = round(taxable * TAX_RATE, 2)
    total = round(taxable + tax, 2)
    return {
        "subtotal": round(subtotal, 2),
        "discount": discount,
        "tax": tax,
        "total": total,
        "effective_margin_ratio": 1.0,
    }
'''

# Realistic bug: WELCOME100 sets discount == subtotal, making net_subtotal == 0.0
# and triggering ZeroDivisionError on margin analytics. Existing tests miss WELCOME100.
PRICING_V2_BUGGY = '''"""Core pricing logic for checkout-api."""

from __future__ import annotations

PROMO_DISCOUNTS: dict[str, float] = {
    "SAVE10": 0.10,
    "SAVE20": 0.20,
    "WELCOME100": 1.00,
}

TAX_RATE = 0.08


def calculate_order_total(
    items: list[dict[str, float | int]],
    promo_code: str | None = None,
) -> dict[str, float]:
    subtotal = sum(float(item["unit_price"]) * int(item["quantity"]) for item in items)
    discount_rate = PROMO_DISCOUNTS.get(promo_code.upper(), 0.0) if promo_code else 0.0
    discount = round(subtotal * discount_rate, 2)
    net_subtotal = round(subtotal - discount, 2)

    # Margin ratio added in v1.1.0 for finance telemetry
    effective_margin_ratio = round(subtotal / net_subtotal, 4)

    tax = round(net_subtotal * TAX_RATE, 2)
    total = round(net_subtotal + tax, 2)
    return {
        "subtotal": round(subtotal, 2),
        "discount": discount,
        "tax": tax,
        "total": total,
        "effective_margin_ratio": effective_margin_ratio,
    }
'''

APP_PY = '''"""Checkout microservice with Prometheus metrics and JSON logs for Loki."""

from __future__ import annotations

import json
import logging
import os
import time
import traceback
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from pricing import calculate_order_total

LOG_PATH = os.getenv("CHECKOUT_LOG_PATH", "/var/log/checkout/app.log")
os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)

logger = logging.getLogger("checkout_api")
logger.setLevel(logging.INFO)
logger.handlers.clear()

for handler in (logging.FileHandler(LOG_PATH), logging.StreamHandler()):
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

HTTP_REQUESTS = Counter(
    "checkout_http_requests_total",
    "Total HTTP requests handled by checkout-api",
    ["method", "endpoint", "status"],
)
HTTP_LATENCY = Histogram(
    "checkout_http_request_duration_seconds",
    "Request latency in seconds",
    ["endpoint"],
)

app = FastAPI(title="checkout-api", version="1.1.0")


class CartItem(BaseModel):
    sku: str
    unit_price: float = Field(..., gt=0)
    quantity: int = Field(..., ge=1)


class CheckoutRequest(BaseModel):
    order_id: str
    items: list[CartItem] = Field(..., min_length=1)
    promo_code: str | None = None


def log_json(level: str, event: str, **fields: object) -> None:
    payload = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "level": level,
        "service": "checkout-api",
        "event": event,
        **fields,
    }
    line = json.dumps(payload)
    if level == "ERROR":
        logger.error(line)
    else:
        logger.info(line)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "checkout-api"}


@app.get("/metrics")
def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/checkout")
def checkout(payload: CheckoutRequest, request: Request) -> JSONResponse:
    start = time.perf_counter()
    request_id = str(uuid.uuid4())[:8]
    user_agent = request.headers.get("user-agent", "unknown")

    try:
        items_data = [item.model_dump() for item in payload.items]
        result = calculate_order_total(items_data, promo_code=payload.promo_code)
        elapsed = time.perf_counter() - start

        HTTP_REQUESTS.labels("POST", "/checkout", "200").inc()
        HTTP_LATENCY.labels("/checkout").observe(elapsed)
        log_json(
            "INFO",
            "checkout_succeeded",
            request_id=request_id,
            order_id=payload.order_id,
            promo_code=payload.promo_code,
            total=result["total"],
            duration_ms=round(elapsed * 1000, 2),
        )
        return JSONResponse(status_code=200, content={"request_id": request_id, **result})

    except Exception as exc:
        elapsed = time.perf_counter() - start
        HTTP_REQUESTS.labels("POST", "/checkout", "500").inc()
        HTTP_LATENCY.labels("/checkout").observe(elapsed)
        log_json(
            "ERROR",
            "checkout_failed",
            request_id=request_id,
            order_id=payload.order_id,
            promo_code=payload.promo_code,
            user_agent=user_agent,
            error_type=type(exc).__name__,
            error_message=str(exc),
            traceback=traceback.format_exc(),
        )
        return JSONResponse(
            status_code=500,
            content={"request_id": request_id, "error": "internal_server_error"},
        )
'''

TESTS_PY = '''"""Baseline unit tests (intentionally missing WELCOME100 edge case)."""

from pricing import calculate_order_total


def test_standard_checkout_without_promo():
    res = calculate_order_total([{"unit_price": 50.0, "quantity": 2}])
    assert res["subtotal"] == 100.0
    assert res["discount"] == 0.0
    assert res["tax"] == 8.0
    assert res["total"] == 108.0


def test_checkout_with_save10_promo():
    res = calculate_order_total(
        [{"unit_price": 100.0, "quantity": 1}],
        promo_code="SAVE10",
    )
    assert res["discount"] == 10.0
    assert res["total"] == 97.2
'''


def run_git(args: list[str]) -> None:
    subprocess.run(["git", *args], cwd=REPO_DIR, check=True, capture_output=True, text=True)


def main() -> None:
    reset = "--reset" in sys.argv
    if REPO_DIR.exists():
        if not reset:
            print(f"{REPO_DIR} already exists. Pass --reset to rebuild it.")
            return
        shutil.rmtree(REPO_DIR, onexc=_remove_readonly)

    (REPO_DIR / "tests").mkdir(parents=True)
    (REPO_DIR / "requirements.txt").write_text(REQUIREMENTS_TXT, encoding="utf-8")
    (REPO_DIR / "Dockerfile").write_text(DOCKERFILE, encoding="utf-8")
    (REPO_DIR / "app.py").write_text(APP_PY, encoding="utf-8")
    (REPO_DIR / "pricing.py").write_text(PRICING_V1, encoding="utf-8")
    (REPO_DIR / "tests" / "test_pricing.py").write_text(TESTS_PY, encoding="utf-8")

    # Initialize local Git repo with realistic commit history
    run_git(["init", "-b", "main"])
    run_git(["config", "user.name", "Release Bot"])
    run_git(["config", "user.email", "release-bot@chaoslab.local"])

    run_git(["add", "."])
    run_git(["commit", "-m", "chore: initial checkout-api v1.0.0 baseline"])
    run_git(["tag", "v1.0.0"])

    # Introduce the realistic v1.1.0 regression
    (REPO_DIR / "pricing.py").write_text(PRICING_V2_BUGGY, encoding="utf-8")
    run_git(["add", "pricing.py"])
    run_git(["commit", "-m", "feat(pricing): add WELCOME100 voucher and margin ratio telemetry"])
    run_git(["tag", "v1.1.0"])

    print(f"Initialized chaos repo at {REPO_DIR}")
    log = subprocess.run(
        ["git", "log", "--oneline", "--decorate"],
        cwd=REPO_DIR,
        check=True,
        capture_output=True,
        text=True,
    )
    print(log.stdout)


if __name__ == "__main__":
    main()
