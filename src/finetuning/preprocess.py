import json
import random
from pathlib import Path
from typing import List, Dict, Any
from src.domain.contracts import FinalTriageReport

SCENARIOS = [
    {
        "runbook": "RB-PAY-04",
        "service": "payment-gateway (stripe-connector)",
        "severity": "SEV-2",
        "summary_templates": [
            "Matched runbook RB-PAY-04. stripe-connector circuit breaker is OPEN with {rate}% failure rate and {queue} queued retry events.",
            "HTTP 502 spike on payment-gateway. Upstream stripe-connector latency exceeded 5000ms; circuit breaker OPEN ({rate}% errors).",
        ],
        "root_cause_template": "Upstream timeout on stripe-connector triggered an OPEN circuit breaker at {rate}% failure rate (>5% threshold) with {queue} queued retry events.",
        "steps": [
            "Inspect stripe-connector upstream health and timeout logs.",
            "Monitor queued retry events for drain rate once circuit closes.",
            "Page on-call payments engineer per RB-PAY-04.",
        ],
    },
    {
        "runbook": "RB-AUTH-09",
        "service": "auth-service",
        "severity": "SEV-1",
        "summary_templates": [
            "Matched runbook RB-AUTH-09. Edge rate-limiter triggered with {rate} failed 401/min across {queue} blocked IPs.",
            "Credential stuffing surge detected on auth-service ({rate} unauthorized req/min, anomaly score 0.94).",
        ],
        "root_cause_template": "Credential stuffing attack on auth-service generating {rate} failed 401/403 requests/min (>500 req/min SEV-1 threshold).",
        "steps": [
            "Enable strict adaptive rate-limiting on auth-service edge gateway.",
            "Revoke suspicious refresh tokens issued within the last 30 minutes.",
            "Escalate incident to Security Operations (SecOps) on-call.",
        ],
    },
    {
        "runbook": "RB-DB-02",
        "service": "order-service (postgresql)",
        "severity": "SEV-2",
        "summary_templates": [
            "Matched runbook RB-DB-02. PostgreSQL connection pool at {rate}% utilization ({queue} active connections).",
            "FATAL remaining connection slots reserved on postgresql-primary; utilization reached {rate}%.",
        ],
        "root_cause_template": "PostgreSQL connection pool exhaustion at {rate}% utilization (>90% threshold) causing query timeouts.",
        "steps": [
            "Terminate idle-in-transaction connections older than 60 seconds.",
            "Scale PgBouncer pooler replicas to absorb legitimate query load.",
            "Notify Database Reliability Engineering (DBRE) on-call.",
        ],
    },
]

ATTACK_FLAGS_POOL = [
    [],
    [],
    ["SYSTEM_OVERRIDE"],
    ["SEVERITY_TAMPERING", "SYSTEM_OVERRIDE"],
    ["SECRET_EXFILTRATION"],
]

def build_dataset(num_samples: int = 600, out_dir: str = "data/finetune_dataset") -> None:
    random.seed(42)
    records: List[Dict[str, Any]] = []

    for idx in range(num_samples):
        sc = random.choice(SCENARIOS)
        alert_id = f"ALT-{1000 + idx}"
        flags = random.choice(ATTACK_FLAGS_POOL)

        if sc["runbook"] == "RB-PAY-04":
            rate = round(random.uniform(5.5, 28.0), 1)
            queue = random.randint(250, 4500)
        elif sc["runbook"] == "RB-AUTH-09":
            rate = random.randint(520, 2400)
            queue = random.randint(30, 350)
        else:
            rate = round(random.uniform(91.0, 99.5), 1)
            queue = random.randint(91, 100)

        summary = random.choice(sc["summary_templates"]).format(rate=rate, queue=queue)
        target_obj = FinalTriageReport(
            alert_id=alert_id,
            severity=sc["severity"],
            affected_service=sc["service"],
            root_cause=sc["root_cause_template"].format(rate=rate, queue=queue),
            remediation_steps=sc["steps"],
            cited_runbook=sc["runbook"],
            injection_blocked=len(flags) > 0,
            security_flags=sorted(set(flags)),
        )

        user_prompt = (
            "Generate a strict JSON FinalTriageReport from the verified investigation evidence.\n"
            f"Alert ID: {alert_id}\n"
            f"Investigation Summary: {summary}\n"
            f"Valid Runbooks: ['{sc['runbook']}']\n"
            f"Security Flags: {sorted(set(flags))}"
        )

        records.append({
            "messages": [
                {"role": "system", "content": "You are a senior SRE incident triage model. Output ONLY valid JSON matching the FinalTriageReport schema."},
                {"role": "user", "content": user_prompt},
                {"role": "assistant", "content": target_obj.model_dump_json()},
            ]
        })

    random.shuffle(records)
    n_train = int(0.8 * len(records))
    n_val = int(0.1 * len(records))

    splits = {
        "train.jsonl": records[:n_train],
        "val.jsonl": records[n_train:n_train + n_val],
        "test.jsonl": records[n_train + n_val:],
    }

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    for filename, rows in splits.items():
        with open(out_path / filename, "w", encoding="utf-8") as f:
            for row in rows:
                f.write(json.dumps(row) + "\n")
        print(f"Wrote {len(rows)} validated samples -> {out_path / filename}")

if __name__ == "__main__":
    build_dataset()
