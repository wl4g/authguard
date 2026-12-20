#!/bin/sh
set -eu
env_file=$1
shift
# The public trust anchor is derived from the role env bundle, never a private PEM mount.
umask 077
: > /tmp/authguard-ca.crt
while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    AG_RUNTIME_TLS_CA_BASE64=*)
      printf '%s' "${line#*=}" | base64 -d >> /tmp/authguard-ca.crt
      ;;
  esac
done < "$env_file"
exec /usr/local/bin/authguard --env-file "$env_file" "$@"
