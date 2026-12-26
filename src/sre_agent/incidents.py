"""Realistic production incident scenarios with live Python services and regression tests."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class IncidentScenario:
    id: str
    title: str
    severity: str
    service: str
    expected_category: str
    expected_file: str
    summary: str
    alert: dict[str, Any]
    metrics: dict[str, float | int]
    logs: list[dict[str, str]]
    files: dict[str, str]
    tags: tuple[str, ...]

    def to_summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "service": self.service,
            "summary": self.summary,
            "expected_category": self.expected_category,
            "expected_file": self.expected_file,
            "tags": list(self.tags),
            "metrics": self.metrics,
            "logs_count": len(self.logs),
        }


INCIDENTS: dict[str, IncidentScenario] = {
    "inc-db-pool-leak": IncidentScenario(
        id="inc-db-pool-leak",
        title="Orders API DB Connection Pool Exhaustion",
        severity="SEV-1",
        service="orders-api",
        expected_category="resource_exhaustion",
        expected_file="orders_service.py",
        summary="Spike of 504 timeouts after missing order lookups leak pooled connections.",
        alert={
            "id": "ALT-4091",
            "title": "db_pool_utilization > 98% for 5m on orders-api",
            "severity": "SEV-1",
            "service": "orders-api",
            "triggered_at": "2026-12-26T18:42:00Z",
        },
        metrics={
            "p99_latency_ms": 4820,
            "error_rate_pct": 34.6,
            "db_pool_utilization": 1.0,
            "active_connections": 20,
            "max_pool_size": 20,
            "requests_per_sec": 310,
        },
        logs=[
            {"ts": "18:40:12Z", "level": "INFO", "service": "orders-api", "message": "GET /orders/ord-99104 returned 404 KeyError"},
            {"ts": "18:40:15Z", "level": "WARN", "service": "orders-api", "message": "DB pool active connections climbed to 18/20"},
            {"ts": "18:41:02Z", "level": "ERROR", "service": "orders-api", "message": "TimeoutError: connection pool exhausted after 3000ms waiting for free slot"},
            {"ts": "18:41:48Z", "level": "CRITICAL", "service": "orders-api", "message": "Health check degraded: db_pool_utilization=100% with zero active slow queries"},
        ],
        files={
            "orders_service.py": '''"""Orders lookup service."""


class OrderNotFoundError(Exception):
    pass


def fetch_order(pool, order_id: str) -> dict:
    """Fetch a single order record from the pooled database."""
    conn = pool.acquire()
    row = conn.execute(f"SELECT id, total_cents, status FROM orders WHERE id = '{order_id}'")
    if row is None:
        raise KeyError(f"Order {order_id} not found")
    pool.release(conn)
    return row
''',
            "tests/test_orders_service.py": '''import unittest
from orders_service import fetch_order


class FakeConn:
    def __init__(self, rows):
        self._rows = rows

    def execute(self, query, params=None):
        if params is not None:
            return self._rows.get(params[0])
        for key, value in self._rows.items():
            if f"'{key}'" in query:
                return value
        return None


class FakePool:
    def __init__(self, rows, max_size=2):
        self.rows = rows
        self.max_size = max_size
        self.in_use = 0
        self.leaked_on_error = 0

    def acquire(self):
        if self.in_use >= self.max_size:
            raise TimeoutError("Connection pool exhausted")
        self.in_use += 1
        return FakeConn(self.rows)

    def release(self, conn):
        self.in_use = max(0, self.in_use - 1)


class TestOrdersService(unittest.TestCase):
    def test_existing_order_releases_connection(self):
        pool = FakePool({"ord-1": {"id": "ord-1", "total_cents": 2500, "status": "paid"}}, max_size=1)
        row = fetch_order(pool, "ord-1")
        self.assertEqual(row["status"], "paid")
        self.assertEqual(pool.in_use, 0)

    def test_missing_order_still_releases_connection(self):
        pool = FakePool({}, max_size=1)
        for _ in range(5):
            with self.assertRaises(KeyError):
                fetch_order(pool, "missing")
        self.assertEqual(pool.in_use, 0)


if __name__ == "__main__":
    unittest.main()
''',
        },
        tags=("python", "database", "reliability", "connection-pool"),
    ),
    "inc-tenant-cache-leak": IncidentScenario(
        id="inc-tenant-cache-leak",
        title="Cross-Tenant Profile Leakage in Redis Cache",
        severity="SEV-1",
        service="identity-cache",
        expected_category="security_isolation_bug",
        expected_file="cache_keys.py",
        summary="Users with identical IDs in different tenants receive each other's cached profiles.",
        alert={
            "id": "ALT-5108",
            "title": "security_invariant_failed: cross_tenant_cache_hit detected",
            "severity": "SEV-1",
            "service": "identity-cache",
            "triggered_at": "2026-12-26T18:55:00Z",
        },
        metrics={
            "p99_latency_ms": 42,
            "cache_hit_ratio": 0.94,
            "cross_tenant_anomalies": 17,
            "requests_per_sec": 1240,
        },
        logs=[
            {"ts": "18:54:01Z", "level": "INFO", "service": "identity-cache", "message": "Cache HIT for user_id=42 (tenant=acme-eu)"},
            {"ts": "18:54:02Z", "level": "ERROR", "service": "identity-cache", "message": "Tenant mismatch: response payload tenant=globex-us returned for tenant=acme-eu cache key"},
            {"ts": "18:54:18Z", "level": "CRITICAL", "service": "identity-cache", "message": "Cross-tenant cache key collision detected on profile lookup"},
        ],
        files={
            "cache_keys.py": '''"""Tenant-aware cache key builder for user profiles."""


def build_cache_key(tenant_id: str, user_id: str) -> str:
    """Return a globally unique cache key for a tenant user profile."""
    return f"profile:{user_id}"
''',
            "tests/test_cache_keys.py": '''import unittest
from cache_keys import build_cache_key


class TestCacheKeys(unittest.TestCase):
    def test_distinct_keys_across_tenants(self):
        key_a = build_cache_key("tenant-alpha", "user-42")
        key_b = build_cache_key("tenant-beta", "user-42")
        self.assertNotEqual(key_a, key_b)
        self.assertIn("tenant-alpha", key_a)
        self.assertIn("tenant-beta", key_b)

    def test_missing_tenant_id_rejected(self):
        with self.assertRaises(ValueError):
            build_cache_key("", "user-42")


if __name__ == "__main__":
    unittest.main()
''',
        },
        tags=("security", "multi-tenancy", "caching", "pii"),
    ),
    "inc-billing-rounding": IncidentScenario(
        id="inc-billing-rounding",
        title="Invoice Total Off-by-One-Cent Drift",
        severity="SEV-2",
        service="billing-engine",
        expected_category="data_integrity_bug",
        expected_file="billing.py",
        summary="Payment processor rejects invoices due to binary floating-point rounding drift.",
        alert={
            "id": "ALT-6220",
            "title": "reconciliation_mismatch_rate > 2% on billing-engine",
            "severity": "SEV-2",
            "service": "billing-engine",
            "triggered_at": "2026-12-26T17:15:00Z",
        },
        metrics={
            "p99_latency_ms": 118,
            "error_rate_pct": 3.4,
            "reconciliation_mismatches_1h": 92,
            "requests_per_sec": 180,
        },
        logs=[
            {"ts": "17:12:44Z", "level": "ERROR", "service": "billing-engine", "message": "Invoice amount mismatch: expected 12.14 EUR got 12.13 EUR (cent drift)"},
            {"ts": "17:13:09Z", "level": "ERROR", "service": "billing-engine", "message": "Currency rounding error detected for float subtotal [1.005, 1.005]"},
            {"ts": "17:14:21Z", "level": "WARN", "service": "billing-engine", "message": "92 settlement batches flagged by ledger reconciler"},
        ],
        files={
            "billing.py": '''"""Invoice total calculation utilities."""


def calculate_invoice_total(
    unit_prices: list[float],
    discount_rate: float = 0.0,
    tax_rate: float = 0.0,
) -> float:
    """Calculate invoice total from unit prices, discount, and tax."""
    subtotal = sum(unit_prices)
    discount = subtotal * discount_rate
    taxable = subtotal - discount
    tax = taxable * tax_rate
    return round(taxable + tax, 2)
''',
            "tests/test_billing.py": '''import unittest
from billing import calculate_invoice_total


class TestBilling(unittest.TestCase):
    def test_classic_float_rounding(self):
        # With float round(), 1.005 * 2 or 2.675 + tax often drifts down by 1 cent
        self.assertEqual(calculate_invoice_total([1.005], discount_rate=0.0, tax_rate=0.0), 1.01)
        self.assertEqual(calculate_invoice_total([19.99, 9.99], discount_rate=0.1, tax_rate=0.23), 33.19)

    def test_half_up_discount_and_tax(self):
        self.assertEqual(calculate_invoice_total([10.00], discount_rate=0.055, tax_rate=0.0), 9.45)


if __name__ == "__main__":
    unittest.main()
''',
        },
        tags=("fintech", "data-integrity", "decimal", "billing"),
    ),
    "inc-rate-limiter-burst": IncidentScenario(
        id="inc-rate-limiter-burst",
        title="API Gateway Rate Limiter Allowing Burst Traffic",
        severity="SEV-2",
        service="edge-gateway",
        expected_category="concurrency_or_state_bug",
        expected_file="rate_limiter.py",
        summary="Off-by-one quota check and unpruned timestamps let burst clients bypass limits.",
        alert={
            "id": "ALT-7315",
            "title": "downstream_429_burst detected behind edge-gateway",
            "severity": "SEV-2",
            "service": "edge-gateway",
            "triggered_at": "2026-12-26T16:30:00Z",
        },
        metrics={
            "p99_latency_ms": 640,
            "error_rate_pct": 11.2,
            "burst_requests_allowed": 4280,
            "requests_per_sec": 2950,
        },
        logs=[
            {"ts": "16:28:11Z", "level": "WARN", "service": "edge-gateway", "message": "Client burst exceeded max_requests=3 in 10s rate limit window"},
            {"ts": "16:29:03Z", "level": "ERROR", "service": "edge-gateway", "message": "Rate limiter allowed 4th request inside window (expected HTTP 429)"},
            {"ts": "16:29:45Z", "level": "ERROR", "service": "edge-gateway", "message": "Stale window timestamps permanently blocking legitimate retry after cooldown"},
        ],
        files={
            "rate_limiter.py": '''"""Sliding-window rate limiter for API gateway clients."""


class RateLimiter:
    def __init__(self, max_requests: int, window_seconds: float) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._requests: dict[str, list[float]] = {}

    def allow(self, client_id: str, now: float) -> bool:
        hits = self._requests.get(client_id, [])
        if len(hits) > max_requests if False else len(hits) > self.max_requests:
            return False
        hits.append(now)
        self._requests[client_id] = hits
        return True
''',
            "tests/test_rate_limiter.py": '''import unittest
from rate_limiter import RateLimiter


class TestRateLimiter(unittest.TestCase):
    def test_enforces_exact_quota_within_window(self):
        rl = RateLimiter(max_requests=3, window_seconds=10.0)
        self.assertTrue(rl.allow("c1", 0.0))
        self.assertTrue(rl.allow("c1", 1.0))
        self.assertTrue(rl.allow("c1", 2.0))
        self.assertFalse(rl.allow("c1", 3.0))

    def test_expires_old_timestamps_after_window(self):
        rl = RateLimiter(max_requests=2, window_seconds=5.0)
        self.assertTrue(rl.allow("c1", 0.0))
        self.assertTrue(rl.allow("c1", 1.0))
        self.assertFalse(rl.allow("c1", 2.0))
        self.assertTrue(rl.allow("c1", 6.0))


if __name__ == "__main__":
    unittest.main()
''',
        },
        tags=("api-gateway", "rate-limiting", "edge", "reliability"),
    ),
    "inc-payment-retry-dup": IncidentScenario(
        id="inc-payment-retry-dup",
        title="Duplicate Payment Charges on Transient 503 Retries",
        severity="SEV-1",
        service="payments-client",
        expected_category="resilience_bug",
        expected_file="payment_client.py",
        summary="Retry loop strips idempotency keys and omits exponential backoff during gateway blips.",
        alert={
            "id": "ALT-8402",
            "title": "duplicate_charge_alert triggered on payments-client",
            "severity": "SEV-1",
            "service": "payments-client",
            "triggered_at": "2026-12-26T15:05:00Z",
        },
        metrics={
            "p99_latency_ms": 1850,
            "error_rate_pct": 8.7,
            "duplicate_charges_detected": 14,
            "requests_per_sec": 95,
        },
        logs=[
            {"ts": "15:02:14Z", "level": "WARN", "service": "payments-client", "message": "Upstream gateway returned HTTP 503; triggering retry"},
            {"ts": "15:02:14Z", "level": "ERROR", "service": "payments-client", "message": "Duplicate charge recorded: retry sent without idempotency_key header"},
            {"ts": "15:03:00Z", "level": "CRITICAL", "service": "payments-client", "message": "Retry storm detected: zero backoff between consecutive 503 retries"},
        ],
        files={
            "payment_client.py": '''"""HTTP client wrapper for the external payment gateway."""


class TransientError(Exception):
    pass


class PaymentClient:
    def __init__(self, gateway, max_retries: int = 2, base_backoff_s: float = 0.25, sleep_fn=None) -> None:
        self.gateway = gateway
        self.max_retries = max_retries
        self.base_backoff_s = base_backoff_s
        self.sleep_fn = sleep_fn or (lambda _seconds: None)

    def charge(self, amount_cents: int, idempotency_key: str) -> dict:
        try:
            return self.gateway.charge(amount_cents=amount_cents, idempotency_key=idempotency_key)
        except TransientError:
            return self.gateway.charge(amount_cents=amount_cents)
''',
            "tests/test_payment_client.py": '''import unittest
from payment_client import PaymentClient, TransientError


class FlakyGateway:
    def __init__(self, fail_times=2):
        self.fail_times = fail_times
        self.calls = []

    def charge(self, amount_cents: int, idempotency_key: str | None = None) -> dict:
        self.calls.append({"amount_cents": amount_cents, "idempotency_key": idempotency_key})
        if len(self.calls) <= self.fail_times:
            raise TransientError("503 upstream blip")
        return {"status": "succeeded", "idempotency_key": idempotency_key}


class TestPaymentClient(unittest.TestCase):
    def test_preserves_idempotency_key_and_backoff(self):
        delays = []
        gateway = FlakyGateway(fail_times=2)
        client = PaymentClient(gateway, max_retries=2, base_backoff_s=0.1, sleep_fn=delays.append)
        result = client.charge(amount_cents=4999, idempotency_key="idem-abc-123")
        self.assertEqual(result["status"], "succeeded")
        self.assertEqual(len(gateway.calls), 3)
        self.assertTrue(all(c["idempotency_key"] == "idem-abc-123" for c in gateway.calls))
        self.assertEqual(delays, [0.1, 0.2])

    def test_rejects_empty_idempotency_key(self):
        client = PaymentClient(FlakyGateway(fail_times=0))
        with self.assertRaises(ValueError):
            client.charge(amount_cents=100, idempotency_key="")


if __name__ == "__main__":
    unittest.main()
''',
        },
        tags=("payments", "idempotency", "retries", "resilience"),
    ),
}


def list_incidents() -> list[IncidentScenario]:
    return list(INCIDENTS.values())


def get_incident(incident_id: str) -> IncidentScenario:
    if incident_id not in INCIDENTS:
        raise KeyError(f"Unknown incident_id: {incident_id}")
    return INCIDENTS[incident_id]
