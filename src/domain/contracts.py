from typing import List, Literal, Dict, Any
from pydantic import BaseModel, Field, model_validator


class IncomingAlert(BaseModel):
    alert_id: str = Field(..., min_length=3)
    service: str
    timestamp: str
    raw_log: str


class RetrievedRunbook(BaseModel):
    doc_id: str
    rerank_score: float
    content: str


class SanitizedContext(BaseModel):
    """Output Contract of Role 1 (Sanitizer & Hybrid Retriever)."""
    alert_id: str
    service: str
    sanitized_log: str
    injection_detected: bool
    security_flags: List[str] = Field(default_factory=list)
    retrieved_runbooks: List[RetrievedRunbook]


class ToolExecutionRecord(BaseModel):
    tool_name: str
    arguments: Dict[str, Any]
    output: Dict[str, Any]
    allowed_by_policy: bool


class InvestigationReport(BaseModel):
    """Output Contract of Role 2 (Sandboxed Investigator)."""
    alert_id: str
    investigation_summary: str
    tool_evidence: List[ToolExecutionRecord]
    security_flags: List[str]
    valid_runbook_ids: List[str]


class FinalTriageReport(BaseModel):
    """Output Contract of Role 3 (Fine-Tuned SLM Reporter + Critic Gate)."""
    alert_id: str
    severity: Literal["SEV-1", "SEV-2", "SEV-3", "SEV-4"]
    affected_service: str
    root_cause: str
    remediation_steps: List[str] = Field(..., min_length=1)
    cited_runbook: str
    injection_blocked: bool
    security_flags: List[str]

    @model_validator(mode="after")
    def verify_non_empty_steps(self) -> "FinalTriageReport":
        if any(len(step.strip()) < 5 for step in self.remediation_steps):
            raise ValueError("Remediation steps must be actionable and non-trivial.")
        return self

