ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
WORKDIR /app
COPY use-cases/customer-growth-analysis-platform/deploy/mock-external-idp-service/source/requirements.txt /tmp/service-requirements.txt
ARG PIP_INDEX_URL=https://pypi.org/simple
RUN pip install --no-cache-dir -r /tmp/service-requirements.txt
COPY use-cases/customer-growth-analysis-platform/deploy/mock-external-idp-service/source /app/service
ENV PYTHONPATH=/app/service
RUN useradd --system --uid 65532 --no-create-home e2e-authguard-mock-idp && mkdir -p /var/lib/mock-idp && chown 65532:65532 /var/lib/mock-idp
USER 65532:65532
EXPOSE 8080
# OAuth authorization codes are deliberately one-time in this disposable IdP;
# one worker keeps its in-memory scenario_data state coherent while the custom corporate directory owns persistent SQLite data.
ENTRYPOINT ["sh", "-ec", "exec gunicorn --bind=0.0.0.0:8080 --workers=1 --worker-class=sync --access-logfile=- --certfile=\"${TLS_CERTIFICATE_FILE}\" --keyfile=\"${TLS_PRIVATE_KEY_FILE}\" app.server:app"]
