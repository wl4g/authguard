ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
WORKDIR /app
ARG PIP_INDEX_URL=https://pypi.org/simple
COPY src/sdk/python/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY src/sdk/python/sdk /app/sdk
COPY use-cases/customer-growth-analysis-platform/deploy/mock-notification-service/source /app/service
ENV PYTHONPATH=/app:/app/service
RUN useradd --system --uid 65532 --no-create-home authguard-notification
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python", "-m", "app.server"]
