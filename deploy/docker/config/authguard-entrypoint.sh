#!/bin/sh
set -eu
# The public trust anchor is derived from the role env bundle, never a private PEM mount.
umask 077
awk 'index($0,"AG_RUNTIME_TLS_CA_BASE64=")==1 {sub(/^[^=]*=/, ""); print}' "$AG_RUNTIME_CONFIG_ENV_FILE" \
  | base64 -d > /tmp/authguard-ca.crt
exec /usr/local/bin/authguard "$@"
