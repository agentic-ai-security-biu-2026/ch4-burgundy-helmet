# One small image for every policyc role: compiler, PEP, egress proxy, sandbox runner, demo.
# Standard library only; nothing is installed at build time.
FROM docker.io/library/python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY policyc/ policyc/
COPY policies/ policies/
COPY catalog/ catalog/
COPY demo/run_demo.py demo/
# Named volumes inherit this ownership on first use, so the services never need root.
RUN mkdir -p /compiled /audit && chown 65534:65534 /compiled /audit
USER 65534:65534
ENTRYPOINT ["python", "-m", "policyc"]
