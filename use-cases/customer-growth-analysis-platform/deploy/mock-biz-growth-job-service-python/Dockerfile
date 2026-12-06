ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
WORKDIR /app
COPY src/sdk/python/requirements.txt /tmp/authguard-sdk-requirements.txt
COPY use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-python/source/requirements.txt /tmp/service-requirements.txt
ARG PIP_INDEX_URL=https://pypi.org/simple
RUN pip install --no-cache-dir -r /tmp/authguard-sdk-requirements.txt -r /tmp/service-requirements.txt
COPY src/sdk/python/sdk /app/sdk
COPY use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-python/source /app/service
ENV PYTHONPATH=/app:/app/service
RUN useradd --system --uid 65532 --no-create-home e2e-authguard-python
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["gunicorn", "--bind=0.0.0.0:8080", "--certfile=/etc/authguard/tls/tls.crt", "--keyfile=/etc/authguard/tls/tls.key", "--workers=2", "--worker-class=sync", "--access-logfile=-", "app.server:app"]
