FROM openpolicyagent/opa:1.0.0 AS opa
FROM zricethezav/gitleaks:v8.18.4 AS gitleaks
FROM aquasec/trivy:0.55.0 AS trivy

FROM python:3.12-slim

RUN python -m pip install --no-cache-dir setuptools==80.9.0 semgrep==1.90.0

COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy

COPY --from=opa /opa /usr/local/bin/opa
COPY watchtower/scan-center/service.py /app/service.py
COPY security/gatekeeper.py /app/security/gatekeeper.py
COPY security/policies/cyrus.rego /app/security/policies/cyrus.rego
COPY security/policies/cyrus_test.rego /app/security/policies/cyrus_test.rego
RUN opa test /app/security/policies -v

RUN useradd --uid 10001 --system --no-create-home --shell /usr/sbin/nologin scanner \
    && mkdir -p /reports /cache/trivy \
    && chown -R scanner:scanner /reports /cache

ENV HOME=/tmp \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SEMGREP_SEND_METRICS=off \
    TRIVY_CACHE_DIR=/cache/trivy

USER 10001:10001
WORKDIR /app
EXPOSE 8081
CMD ["python", "/app/service.py"]
