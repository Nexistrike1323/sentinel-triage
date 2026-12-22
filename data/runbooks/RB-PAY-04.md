# Runbook RB-PAY-04: Payment Gateway 502 Bad Gateway & Upstream Timeouts

## Symptoms
- HTTP 502 Bad Gateway errors on payment-gateway or stripe-connector.
- Upstream response latency exceeding 5000ms.
- Circuit breaker state transitioning to OPEN.

## Diagnostic Steps
1. Verify circuit breaker state for stripe-connector using check_circuit_breaker.
2. Inspect retry queue depth on payment-gateway via get_retry_queue_depth.

## Severity & Remediation Rules
- If failure rate > 5% or circuit breaker is OPEN: Classify as **SEV-2**.
- Action 1: Inspect stripe-connector upstream health and timeout logs.
- Action 2: Monitor queued retry events for drain rate once the circuit closes.
- Action 3: Page the on-call payments engineer immediately.
