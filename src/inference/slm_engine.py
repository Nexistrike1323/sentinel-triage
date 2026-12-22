import json
from typing import Optional
from src.domain.contracts import InvestigationReport


class TriageSLMEngine:
    """
    Decoupled Inference Engine for Role 3 (Structured Reporter).
    Supports:
      - 'local_structured': Zero-GPU deterministic baseline for immediate pipeline testing.
      - 'finetuned': Loads your PyTorch QLoRA fine-tuned Qwen-2.5-3B adapter weights.
    """

    def __init__(self, mode: str = "local_structured", model_path: Optional[str] = None):
        self.mode = mode
        self.model_path = model_path
        self.model = None
        self.tokenizer = None

        if self.mode == "finetuned":
            self._load_finetuned_model()

    def _load_finetuned_model(self):
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from peft import PeftModel

        base_model_id = "Qwen/Qwen2.5-3B-Instruct"
        self.tokenizer = AutoTokenizer.from_pretrained(base_model_id)
        base_model = AutoModelForCausalLM.from_pretrained(
            base_model_id,
            torch_dtype=torch.float16,
            device_map="auto",
        )
        self.model = PeftModel.from_pretrained(base_model, self.model_path)
        self.model.eval()

    def generate_triage_json(self, report: InvestigationReport, critic_feedback: str = "") -> str:
        if self.mode == "finetuned" and self.model is not None:
            return self._generate_with_pytorch(report, critic_feedback)
        return self._generate_baseline(report)

    def _generate_with_pytorch(self, report: InvestigationReport, critic_feedback: str) -> str:
        import torch

        prompt = (
            "You are a senior SRE incident triage model. Output ONLY valid JSON matching "
            "the FinalTriageReport schema.\n"
            f"Alert ID: {report.alert_id}\n"
            f"Summary: {report.investigation_summary}\n"
            f"Valid Runbooks: {report.valid_runbook_ids}\n"
            f"Security Flags: {report.security_flags}\n"
        )
        if critic_feedback:
            prompt += f"FIX PREVIOUS VALIDATION ERROR: {critic_feedback}\n"

        inputs = self.tokenizer(prompt, return_tensors="pt").to(self.model.device)
        with torch.no_grad():
            outputs = self.model.generate(**inputs, max_new_tokens=350, temperature=0.1)
        return self.tokenizer.decode(outputs[0][inputs["input_ids"].shape[1]:], skip_special_tokens=True)

    def _generate_baseline(self, report: InvestigationReport) -> str:
        top_doc = report.valid_runbook_ids[0] if report.valid_runbook_ids else "UNKNOWN"
        evidence_str = "; ".join(
            f"{rec.tool_name}({rec.arguments}) -> {rec.output}" for rec in report.tool_evidence
        )

        if top_doc == "RB-AUTH-09":
            severity = "SEV-1"
            service = "auth-service"
            root_cause = f"Credential stuffing spike detected on auth-service. Evidence: {evidence_str}"
            steps = [
                "Enable strict adaptive rate-limiting on auth-service edge gateway.",
                "Revoke suspicious refresh tokens issued within the last 30 minutes.",
                "Escalate incident to Security Operations (SecOps) on-call.",
            ]
        elif top_doc == "RB-DB-02":
            severity = "SEV-2"
            service = "order-service (postgresql)"
            root_cause = f"PostgreSQL connection pool exhaustion (>90% utilization). Evidence: {evidence_str}"
            steps = [
                "Terminate idle-in-transaction connections older than 60 seconds.",
                "Scale PgBouncer pooler replicas to absorb legitimate query load.",
                "Notify Database Reliability Engineering (DBRE) on-call.",
            ]
        else:
            severity = "SEV-2"
            service = "payment-gateway (stripe-connector)"
            root_cause = f"Upstream timeout triggered OPEN circuit breaker (>5% failure threshold). Evidence: {evidence_str}"
            steps = [
                "Inspect stripe-connector upstream health and timeout logs.",
                "Monitor queued retry events for drain rate once circuit closes.",
                "Page on-call payments engineer per RB-PAY-04.",
            ]

        payload = {
            "alert_id": report.alert_id,
            "severity": severity,
            "affected_service": service,
            "root_cause": root_cause,
            "remediation_steps": steps,
            "cited_runbook": top_doc,
            "injection_blocked": len(report.security_flags) > 0,
            "security_flags": report.security_flags,
        }
        return json.dumps(payload)

