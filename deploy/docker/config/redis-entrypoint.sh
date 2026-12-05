#!/bin/sh
set -eu
# The local stack owns one TLS-only Cluster node covering every slot.
redis-server --save '' --appendonly no --requirepass "$REDIS_PASSWORD" \
  --masterauth "$REDIS_PASSWORD" --cluster-enabled yes \
  --cluster-config-file /tmp/nodes.conf --cluster-node-timeout 5000 \
  --port 0 --tls-port 6379 --tls-cluster yes --tls-replication yes \
  --tls-auth-clients no --tls-cert-file "$REDIS_TLS_CERT_FILE" \
  --tls-key-file "$REDIS_TLS_KEY_FILE" --tls-ca-cert-file "$REDIS_TLS_CA_FILE" \
  --cluster-announce-hostname redis --cluster-preferred-endpoint-type hostname &
redis_pid=$!
trap 'kill "$redis_pid" 2>/dev/null || true' INT TERM
redis_command() {
  redis-cli --tls --cacert "$REDIS_TLS_CA_FILE" -h redis --no-auth-warning -a "$REDIS_PASSWORD" "$@"
}
until redis_command ping >/dev/null 2>&1; do
  if ! kill -0 "$redis_pid" 2>/dev/null; then wait "$redis_pid"; exit 1; fi
  sleep 0.2
done
if ! redis_command cluster info | grep -q 'cluster_slots_assigned:16384'; then
  redis_command cluster addslotsrange 0 16383
fi
wait "$redis_pid"
