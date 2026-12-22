import json
import sys

def main():
    req = json.loads(sys.argv[1])
    tool = req.get("tool")
    service = req.get("service")
    responses = {
        "check_circuit_breaker": {"service": service, "state": "OPEN", "failure_rate": "12.4%", "threshold": "5.0%"},
        "get_retry_queue_depth": {"service": service, "queued_events": 1420, "oldest_event_age_sec": 185},
        "check_rate_limiter": {"service": service, "status": "TRIGGERED", "blocked_ips_last_5m": 84, "req_per_min": 920},
        "get_auth_anomaly_metrics": {"service": service, "credential_stuffing_score": 0.94, "failed_401_rate": "920/min"},
        "check_db_pool_status": {"service": service, "active_connections": 96, "max_connections": 100, "utilization_pct": 96.0},
    }
    print(json.dumps(responses.get(tool, {"error": "unknown_tool"})))

if __name__ == "__main__":
    main()

