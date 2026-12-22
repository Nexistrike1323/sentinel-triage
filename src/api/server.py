import os
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from src.domain.contracts import IncomingAlert, FinalTriageReport
from src.agents.orchestrator import SentinelOrchestrator
from src.agents.llama_workflow import SentinelLlamaWorkflow

app = FastAPI(
    title="SentinelTriage Enterprise AI Security & Triage API",
    version="1.0.0",
    description="Privilege-separated multi-agent incident triage with hybrid reranked RAG and QLoRA SLM inference.",
)

USE_FINETUNED = os.path.exists("models/sentinel-qwen2.5-3b-lora")
orchestrator = SentinelOrchestrator(
    use_docker_sandbox=False,
    slm_mode="local_structured",
    model_path="models/sentinel-qwen2.5-3b-lora" if USE_FINETUNED else None,
)
workflow = SentinelLlamaWorkflow(orchestrator=orchestrator, timeout=60)

@app.get("/", response_class=HTMLResponse)
async def serve_console():
    html_path = Path("src/api/ui.html")
    return html_path.read_text(encoding="utf-8")

@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "slm_mode": orchestrator.slm.mode,
        "finetuned_adapter_present": USE_FINETUNED,
    }

@app.post("/api/v1/triage", response_model=FinalTriageReport)
async def triage_alert(alert: IncomingAlert):
    try:
        result = await workflow.run(alert=alert)
        return result
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
