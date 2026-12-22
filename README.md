# SentinelTriage: Secure, Evaluated Multi-Agent Incident Triage System

📄 **[View Full Project Report, Architecture & Live Console Screenshots (PDF)](docs/SentinelTriage-README.pdf)**


An industry-grade AI/GenAI engineering pipeline that automates root-cause incident triage across noisy telemetry logs and Markdown runbooks while enforcing **Zero-Trust agent sandboxing**, **indirect prompt-injection defense**, **two-stage hybrid reranked RAG**, **LlamaIndex event-driven workflows**, and **PyTorch QLoRA fine-tuning**.

---

## Key Engineering Highlights

* **Event-Driven Agent Orchestration (`src/agents/llama_workflow.py`):** Asynchronous **LlamaIndex Workflow** enforcing strict privilege separation across 3 specialized agent roles via typed Pydantic v2 events.
* **Two-Stage Hybrid Retrieval (`src/rag/retriever.py`):** Fuses dense semantic embeddings (`BAAI/bge-small-en-v1.5` via ChromaDB) with sparse lexical matching (`BM25Okapi`) using **Reciprocal Rank Fusion (RRF)**, followed by cross-encoder reranking (`BAAI/bge-reranker-base`).
* **Defense-in-Depth Agent Security (`src/security/`):** Neutralizes indirect prompt injections, secret exfiltration attempts, and Base64 payloads before LLM ingestion (`InjectionGuard`), and runs diagnostic tools inside an isolated `--network none --read-only` Docker sandbox (`ZeroTrustToolExecutor`).
* **Task-Specialized PyTorch Fine-Tuning (`src/finetuning/`):** Preprocesses 600 schema-verified incident pairs (`80/10/10` splits) and fine-tunes `Qwen/Qwen2.5-3B-Instruct` via **4-bit QLoRA (`PEFT` + `TRL`)**.
* **Automated Evaluation & Red-Team Suite (`tests/`):** **15/15 passing `pytest` assertions** validating retrieval accuracy, Critic Gate anti-hallucination rejection, tool policy enforcement, and adversarial prompt-injection resistance.

---

## Quickstart

```bash
# 1. Launch FastAPI Server & Interactive Web Console (http://127.0.0.1:8000)
uvicorn src.api.server:app --reload

# 2. Run CLI Workflow with Isolated Docker Container Sandboxing
docker build -f docker/sandbox.Dockerfile -t sentinel-sandbox:latest .
python run_triage.py --docker

# 3. Run Automated Evaluation & Red-Team Security Suite (15/15 Passing)
pytest tests/ -v
