#!/bin/bash
set -euo pipefail
# PostgreSQL requires a private key owned by its runtime user and mode 0600.
install -m 600 /etc/postgresql/tls/tls.key /tmp/postgresql-tls.key
export POSTGRESQL_TLS_KEY_FILE=/tmp/postgresql-tls.key
exec /opt/bitnami/scripts/postgresql/entrypoint.sh /opt/bitnami/scripts/postgresql/run.sh "$@"
