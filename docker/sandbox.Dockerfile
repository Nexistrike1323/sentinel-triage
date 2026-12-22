FROM python:3.11-slim
RUN useradd -m -u 1000 sandboxuser
USER sandboxuser
WORKDIR /app
COPY src/security/sandbox_worker.py /app/sandbox_worker.py
ENTRYPOINT ["python", "/app/sandbox_worker.py"]
