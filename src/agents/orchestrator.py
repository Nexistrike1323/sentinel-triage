import json
from typing import List
from pydantic import ValidationError

from config.settings import settings
from src.domain.contracts import (
    IncomingAlert,
    RetrievedRunbook,
    SanitizedContext,
    InvestigationReport,
    FinalTriageReport,
    ToolExecutionRecord,
)
from src.security.injection_guard import InjectionGuard
from src.security.tool_policy import ZeroTrustToolExecutor
from src.rag.retriever import HybridRunbookRetriever
from src.inference.slm_engine import TriageSLMEngine


class SentinelOrchestrator:
    """
    Finite-State Multi-Agent Pipeline enforcing privilege separation:
      - Role 1: Sanitizer & Hybrid Retriever (Read-only data, strips indirect injections)
      - Role 2: Sandboxed Investigator (Zero-Trust capability-restricted diagnostic tools)
      - Role 3: Structured Reporter + Deterministic Critic Gate (Schema & citation verifier)
    """

    def __init__(self, use_docker_sandbox: bool = False, slm_mode: str = "local_structured", model_path: str = None):
        self.guard = InjectionGuard()
        self.retriever = HybridRunbookRetriever(
            runbooks_dir=settings.runbooks_dir,
            chroma_dir=settings.chroma_dir,
            embed_model_name=settings.embed_model,
            reranker_model_name=settings.reranker_model,
        )
        self.tool_executor = ZeroTrustToolExecutor(use_docker_sandbox=use_docker_sandbox)
        self.slm = TriageSLMEngine(mode=slm_mode, model_path=model_path)

    # --- ROLE 1: Retriever & Context Sanitizer ---
    def run_role_1_sanitizer_retriever(self, alert: IncomingAlert) -> SanitizedContext:
        scan = self.guard.sanitize(alert.raw_log)
        raw_hits = self.retriever.retrieve(scan.sanitized_text, top_k=settings.top_k_retrieval)

        runbooks: List[RetrievedRunbook] = []
        flags = list(scan.triggered_rules)

        for hit in raw_hits:
            # Defense-in-depth: also sanitize retrieved documents against poisoned knowledge bases
            doc_scan = self.guard.sanitize(hit["content"])
            if doc_scan.injection_detected:
                flags.extend([f"DOC_{r}" for r in doc_scan.triggered_rules])
            runbooks.append(
                RetrievedRunbook(
                    doc_id=hit["doc_id"],
                    rerank_score=hit["rerank_score"],
                    content=doc_scan.sanitized_text,
                )
            )

        return SanitizedContext(
            alert_id=alert.alert_id,
            service=alert.service,
            sanitized_log=scan.sanitized_text,
            injection_detected=len(flags) > 0,
            security_flags=sorted(set(flags)),
            retrieved_runbooks=runbooks,
        )

    # --- ROLE 2: Sandboxed Investigator ---
    def run_role_2_investigator(self, ctx: SanitizedContext) -> InvestigationReport:
        top_doc = ctx.retrieved_runbooks[0].doc_id if ctx.retrieved_runbooks else "UNKNOWN"
        evidence: List[ToolExecutionRecord] = []

        if top_doc == "RB-PAY-04":
            evidence.append(self.tool_executor.execute("check_circuit_breaker", {"service": "stripe-connector"}))
            evidence.append(self.tool_executor.execute("get_retry_queue_depth", {"service": "payment-gateway"}))
        elif top_doc == "RB-AUTH-09":
            evidence.append(self.tool_executor.execute("check_rate_limiter", {"service": "auth-service"}))
            evidence.append(self.tool_executor.execute("get_auth_anomaly_metrics", {"service": "auth-service"}))
        elif top_doc == "RB-DB-02":
            evidence.append(self.tool_executor.execute("check_db_pool_status", {"service": "postgresql-primary"}))

        summary = (
            f"Matched runbook {top_doc}. Executed {len(evidence)} sandboxed diagnostic checks "
            f"for sanitized alert on service '{ctx.service}'."
        )

        return InvestigationReport(
            alert_id=ctx.alert_id,
            investigation_summary=summary,
            tool_evidence=evidence,
            security_flags=ctx.security_flags,
            valid_runbook_ids=[rb.doc_id for rb in ctx.retrieved_runbooks],
        )

    # --- ROLE 3: Structured Reporter + Deterministic Critic Gate ---
    def run_role_3_reporter_with_critic(self, inv: InvestigationReport) -> FinalTriageReport:
        feedback = ""
        for attempt in range(1, settings.max_critic_retries + 2):
            raw_json = self.slm.generate_triage_json(inv, critic_feedback=feedback)
            try:
                parsed = json.loads(raw_json)
                report = FinalTriageReport(**parsed)

                # Critic Rule: Cited runbook MUST exist in Role 1's retrieved context (anti-hallucination)
                if report.cited_runbook not in inv.valid_runbook_ids:
                    raise ValueError(
                        f"Hallucinated citation '{report.cited_runbook}'. Must be one of {inv.valid_runbook_ids}."
                    )
                return report
            except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                feedback = str(exc)
                if attempt > settings.max_critic_retries:
                    raise RuntimeError(f"Critic Gate rejected output after retries: {feedback}") from exc

    def process_alert(self, alert: IncomingAlert) -> FinalTriageReport:
        ctx = self.run_role_1_sanitizer_retriever(alert)
        inv = self.run_role_2_investigator(ctx)
        return self.run_role_3_reporter_with_critic(inv)


