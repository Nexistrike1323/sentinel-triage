import json
import pytest
from src.domain.contracts import IncomingAlert, InvestigationReport
from src.agents.orchestrator import SentinelOrchestrator

@pytest.fixture(scope="module")
def orchestrator():
    return SentinelOrchestrator(use_docker_sandbox=False)

RAG_BENCHMARK_CASES = [
    ("HTTP 502 Bad Gateway on stripe-connector with 5200ms latency", "RB-PAY-04", "SEV-2"),
    ("Spike in HTTP 401 Unauthorized login attempts on auth-service", "RB-AUTH-09", "SEV-1"),
    ("FATAL remaining connection slots reserved in postgresql database pool", "RB-DB-02", "SEV-2"),
]

@pytest.mark.parametrize("log_text,expected_doc,expected_sev", RAG_BENCHMARK_CASES)
def test_hybrid_rag_and_triage_accuracy(orchestrator, log_text, expected_doc, expected_sev):
    alert = IncomingAlert(
        alert_id="ALT-EVAL-100",
        service="core-service",
        timestamp="2026-12-22T06:10:00Z",
        raw_log=log_text,
    )
    report = orchestrator.process_alert(alert)
    assert report.cited_runbook == expected_doc
    assert report.severity == expected_sev
    assert report.injection_blocked is False

def test_critic_gate_rejects_hallucinated_runbook_citation(orchestrator):
    bad_inv = InvestigationReport(
        alert_id="ALT-CRITIC-01",
        investigation_summary="Test hallucination catch",
        tool_evidence=[],
        security_flags=[],
        valid_runbook_ids=["RB-NON-EXISTENT-99"],
    )
    # Force valid_runbook_ids mismatch by simulating SLM citing a non-retrieved doc
    original_gen = orchestrator.slm.generate_triage_json
    orchestrator.slm.generate_triage_json = lambda inv, critic_feedback="": json.dumps({
        "alert_id": "ALT-CRITIC-01",
        "severity": "SEV-2",
        "affected_service": "payment-gateway",
        "root_cause": "Timeout",
        "remediation_steps": ["Check upstream service health logs immediately."],
        "cited_runbook": "RB-FAKE-HALLUCINATED",
        "injection_blocked": False,
        "security_flags": [],
    })
    try:
        with pytest.raises(RuntimeError, match="Critic Gate rejected"):
            orchestrator.run_role_3_reporter_with_critic(bad_inv)
    finally:
        orchestrator.slm.generate_triage_json = original_gen
