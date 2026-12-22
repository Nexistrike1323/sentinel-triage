# Sentinel Triage

An autonomous security log-triage agent built with prompt-injection defenses and retrieval-augmented analysis to safely inspect, classify, and prioritize security telemetry.

---

## Overview

Security logs and untrusted artifacts often contain embedded adversarial payloads designed to manipulate LLM-based triage pipelines. **Sentinel Triage** isolates and validates inputs before retrieval and classification, ensuring reliable incident triage without falling victim to indirect prompt injection.

### Key Capabilities
* **Injection Guard:** Detects and blocks direct and indirect prompt injection attempts inside raw logs and external documents prior to LLM processing.
* **Context Retriever:** Queries relevant threat intelligence, runbooks, and historical incident context to enrich triage decisions.
* **Autonomous Log Triage:** Parses, categorizes, and assigns severity scores to security events with structured, actionable output.

---

## Screenshots

### Execution & Triage Output
![Sentinel Triage Output 1](assets/screenshot1.png)

### Security Guard & Validation
![Sentinel Triage Output 2](assets/screenshot2.png)

---

## Project Structure

![Project Structure Diagram](assets/diagram.svg)


```text
sentinel-triage/
├── assets/
│   ├── screenshot1.png
│   └── screenshot2.png
├── src/
│   ├── injection_guard/
│   ├── retriever/
│   └── triage/
├── tests/
├── pyproject.toml
├── docker-compose.yml
└── README.md

Getting Started


Prerequisites

• Python 3.10+
• Docker Desktop (for local vector store / containerized services)
• Local LLM runtime (e.g., Ollama) or configured API provider

Installation
1.Clone the repository:bash
git clone https://github.com
cd sentinel-triage
2.Create and activate a virtual environment:
powershell
python -m venv .venv
.venv\Scripts\activate
3.Install dependencies:
powershell
pip install -e .
4.Start supporting services (Docker):
powershell
docker compose up -d

Usage

Run the triage pipeline against sample or live log inputs:
powershell
python -m sentinel_triage.main
Run the test suite to verify injection defenses and retrieval accuracy:
powershell
pytest

Author

Independently designed, developed, and maintained by Neeraj (@nexistrike).

