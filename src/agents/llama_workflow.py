from llama_index.core.workflow import Workflow, StartEvent, StopEvent, Event, step
from src.domain.contracts import IncomingAlert, SanitizedContext, InvestigationReport, FinalTriageReport
from src.agents.orchestrator import SentinelOrchestrator

class ContextSanitizedEvent(Event):
    context: SanitizedContext

class InvestigationCompletedEvent(Event):
    investigation: InvestigationReport

class SentinelLlamaWorkflow(Workflow):
    """
    Event-driven LlamaIndex Workflow wrapping the 3-role privilege-separated
    incident triage pipeline (Sanitizer -> Sandboxed Investigator -> Reporter/Critic).
    """

    def __init__(self, orchestrator: SentinelOrchestrator, **kwargs):
        super().__init__(**kwargs)
        self.orchestrator = orchestrator

    @step
    async def sanitize_and_retrieve(self, ev: StartEvent) -> ContextSanitizedEvent:
        alert: IncomingAlert = ev.alert
        ctx = self.orchestrator.run_role_1_sanitizer_retriever(alert)
        return ContextSanitizedEvent(context=ctx)

    @step
    async def investigate_sandboxed(self, ev: ContextSanitizedEvent) -> InvestigationCompletedEvent:
        inv = self.orchestrator.run_role_2_investigator(ev.context)
        return InvestigationCompletedEvent(investigation=inv)

    @step
    async def report_and_verify(self, ev: InvestigationCompletedEvent) -> StopEvent:
        final_report: FinalTriageReport = self.orchestrator.run_role_3_reporter_with_critic(ev.investigation)
        return StopEvent(result=final_report)
