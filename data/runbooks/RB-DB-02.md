# Runbook RB-DB-02: PostgreSQL Connection Pool Exhaustion

## Symptoms
- FATAL: remaining connection slots are reserved or psycopg2.OperationalError: timeout expired.
- Elevated query latency across order-service and inventory-worker.

## Diagnostic Steps
1. Check active vs. idle database connections using check_db_pool_status.
2. Identify long-running transactions exceeding 30 seconds.

## Severity & Remediation Rules
- If active connection utilization > 90%: Classify as **SEV-2**.
- Action 1: Terminate idle-in-transaction connections older than 60 seconds.
- Action 2: Scale PgBouncer pooler replicas if traffic spike is legitimate.
- Action 3: Notify Database Reliability Engineering (DBRE).
