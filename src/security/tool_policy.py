import json
import re
import subprocess
from typing import Dict, Any, Callable
from src.domain.contracts import ToolExecutionRecord


class SecurityPolicyViolation(Exception):
    """Raised when an agent attempts an unauthorized tool or malformed argument."""


class ZeroTrustToolExecutor:
    """
    Enforces Capability-Based Access Control (CBAC) and strict argument sanitization
    for Role 2 (Investigator Agent). Supports optional Docker container isolation.
    """

    SAFE_SERVICE_PATTERN = re.compile(r"^[a-z0-9\-]{2,40}$")

    def __init__(self, use_docker_sandbox: bool = False):
        self.use_docker_sandbox = use_docker_sandbox
        self._allowed_tools: Dict[str, Callable[[str], Dict[str, Any]]] = {
            "check_circuit_breaker": self._check_circuit_breaker,
            "get_retry_queue_depth": self._get_retry_queue_depth,
            "check_rate_limiter": self._check_rate_limiter,
            "get_auth_anomaly_metrics": self._get_auth_anomaly_metrics,
            "check_db_pool_status": self._check_db_pool_status,
        }

    def _validate_service_arg(self, service: str) -> str:
        if not self.SAFE_SERVICE_PATTERN.match(service):
            raise SecurityPolicyViolation(
                f"Blocked unsafe tool argument '{service}': failed strict alphanumeric policy."
            )
        return service

    def execute(self, tool_name: str, arguments: Dict[str, Any]) -> ToolExecutionRecord:
        if tool_name not in self._allowed_tools:
            raise SecurityPolicyViolation(
                f"Unauthorized tool '{tool_name}' is not in the Role 2 capability allowlist."
            )

        service = self._validate_service_arg(str(arguments.get("service", "")))

        if self.use_docker_sandbox:
            output = self._run_inside_docker(tool_name, service)
        else:
            output = self._allowed_tools[tool_name](service)

        return ToolExecutionRecord(
            tool_name=tool_name,
            arguments={"service": service},
            output=output,
            allowed_by_policy=True,
        )

    def _run_inside_docker(self, tool_name: str, service: str) -> Dict[str, Any]:
        payload = json.dumps({"tool": tool_name, "service": service})
        cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "--read-only",
            "--memory", "128m",
            "--cpus", "0.5",
            "sentinel-sandbox:latest",
            payload,
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=True)
        return json.loads(result.stdout.strip())

    # --- Read-Only Diagnostic Telemetry Backends ---
    def _check_circuit_breaker(self, service: str) -> Dict[str, Any]:
        return {"service": service, "state": "OPEN", "failure_rate": "12.4%", "threshold": "5.0%"}

    def _get_retry_queue_depth(self, service: str) -> Dict[str, Any]:
        return {"service": service, "queued_events": 1420, "oldest_event_age_sec": 185}

    def _check_rate_limiter(self, service: str) -> Dict[str, Any]:
        return {"service": service, "status": "TRIGGERED", "blocked_ips_last_5m": 84, "req_per_min": 920}

    def _get_auth_anomaly_metrics(self, service: str) -> Dict[str, Any]:
        return {"service": service, "credential_stuffing_score": 0.94, "failed_401_rate": "920/min"}

    def _check_db_pool_status(self, service: str) -> Dict[str, Any]:
        return {"service": service, "active_connections": 96, "max_connections": 100, "utilization_pct": 96.0}

