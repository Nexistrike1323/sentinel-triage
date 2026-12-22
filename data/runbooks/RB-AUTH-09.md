# Runbook RB-AUTH-09: Credential Stuffing & Spike in 401/403 Auth Failures

## Symptoms
- Sudden surge in HTTP 401 Unauthorized or 403 Forbidden responses on uth-service.
- Repeated failed login attempts from concentrated IP ranges or anomalous user-agents.

## Diagnostic Steps
1. Check current rate-limiter status and blocked IP count using check_rate_limiter.
2. Query active session anomaly score via get_auth_anomaly_metrics.

## Severity & Remediation Rules
- If failed auth rate > 500 req/min or brute-force pattern confirmed: Classify as **SEV-1**.
- Action 1: Enable strict adaptive rate-limiting on uth-service edge gateway.
- Action 2: Revoke suspicious refresh tokens issued within the last 30 minutes.
- Action 3: Escalate to Security Operations (SecOps) on-call.
