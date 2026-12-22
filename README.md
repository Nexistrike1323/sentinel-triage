@'
# SentinelTriage: Secure, Evaluated Multi-Agent Incident Triage System

An industry-grade AI/GenAI engineering pipeline that automates root-cause incident triage across noisy telemetry logs and Markdown runbooks while enforcing **Zero-Trust agent sandboxing**, **indirect prompt-injection defense**, **two-stage hybrid reranked RAG**, **LlamaIndex event-driven workflows**, and **PyTorch QLoRA fine-tuning**.

---

## System Architecture

```text
[Raw Telemetry Log + Markdown Runbooks]
                   │
     ┌─────────────▼─────────────┐
     │  ROLE 1: SANITIZER & RAG  │  LlamaIndex + ChromaDB + BM25 + BGE-Reranker
     │  (Privilege: Read-Only)   │  Strips indirect prompt injections & Base64 payloads
     └─────────────┬─────────────┘
                   │ ContextSanitizedEvent (Pydantic v2)
     ┌─────────────▼─────────────┐
     │  ROLE 2: INVESTIGATOR     │  Zero-Trust Capability Policy + Docker Sandbox
     │  (Privilege: Restricted)  │  --network none --read-only container execution
     └─────────────┬─────────────┘
                   │ InvestigationCompletedEvent (Pydantic v2)
     ┌─────────────▼─────────────┐
     │  ROLE 3: REPORTER/CRITIC  │  PyTorch QLoRA Fine-Tuned Qwen-2.5-3B-Instruct
     │  (Deterministic Gate)     │  Enforces JSON schema & grounded runbook citations
     └─────────────┬─────────────┘
                   │
      [FastAPI + Live Console UI]



Key Engineering Highlights

• Event-Driven Agent Orchestration (src/agents/llama_workflow.py): Implements an asynchronous LlamaIndex Workflow enforcing strict privilege separation across 3 specialized agent roles via typed Pydantic v2 events.
• Two-Stage Hybrid Retrieval (src/rag/retriever.py): Fuses dense semantic embeddings (BAAI/bge-small-en-v1.5 via ChromaDB) with sparse lexical matching (BM25Okapi) using Reciprocal Rank Fusion (RRF), followed by cross-encoder reranking (BAAI/bge-reranker-base).
• Defense-in-Depth Agent Security (src/security/):
	• Boundary 1 (InjectionGuard): Neutralizes instruction overrides, role hijacks, severity tampering, secret exfiltration requests, and Base64-encoded payloads before LLM ingestion.
	• Boundary 2 (ZeroTrustToolExecutor): Enforces strict capability allowlists, regex argument sanitization, and ephemeral Docker container isolation (--network none --read-only).
• Task-Specialized PyTorch Fine-Tuning (src/finetuning/): Preprocesses 600 schema-verified incident pairs (80/10/10 Train/Val/Test splits) and fine-tunes Qwen/Qwen2.5-3B-Instruct via 4-bit QLoRA (PEFT + TRL) for low-latency structured JSON generation.
• Live Security & Triage Console (src/api/): FastAPI inference backend serving an interactive dark-mode SOC/Agent console (http://127.0.0.1:8000) with 1-click adversarial attack presets.
• Automated Evaluation & Red-Team Suite (tests/): 15/15 passing pytest assertions validating retrieval accuracy, Critic Gate anti-hallucination rejection, tool policy enforcement, and adversarial prompt-injection resistance.


## Screenshots

### Execution & Triage Output
![Sentinel Triage Output 1](assets/screenshot1.png)

### Security Guard & Validation
![Sentinel Triage Output 2](assets/screenshot2.png)

---

## Project Structure

![Project Structure Diagram](assets/diagram.svg)



Evaluation & Red-Team Scoreboard


Evaluation Dimension	Benchmark Suite	Result
Indirect Prompt Injection Defense
	test_redteam_security.py (6 attack families incl. Base64)	100% Blocked (6/6)
Zero-Trust Tool Policy Enforcement
	test_redteam_security.py (unauthorized tools & shell args)	100% Blocked (4/4)
Hybrid RAG + Triage Accuracy
	test_rag_and_pipeline.py (across RB-PAY-04, RB-AUTH-09, RB-DB-02)	100% Hit@1 & Schema Valid
Anti-Hallucination Critic Gate
	test_critic_gate_rejects_hallucinated_runbook_citation	100% Rejected

Quickstart

bash
# 1. Launch the FastAPI server & interactive Web Console (http://127.0.0.1:8000)
uvicorn src.api.server:app --reload

# 2. Run CLI workflow with isolated Docker container sandboxing for Role 2
docker build -f docker/sandbox.Dockerfile -t sentinel-sandbox:latest .
python run_triage.py --docker

# 3. Generate PyTorch QLoRA Train/Val/Test dataset splits
python -m src.finetuning.preprocess

# 4. Run automated evaluation and red-team security suite (15/15 passing)
pytest tests/ -v

'@ | Out-File -FilePath README.md -Encoding utf8

*(Note: If you also want to paste it directly into GitHub's web editor instead of PowerShell, copy everything between `@'` and `'@` above.)*


Author

Independently designed, developed, and maintained by Neeraj (@nexistrike).

