{{- define "authguard.roleSecretName" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
{{- index (index .root.Values.secrets $provider) (printf "%sSecretName" .role) | default "" -}}
{{- end -}}

{{- define "authguard.roleSecretClassName" -}}
{{- printf "%s-%s-%s-secrets" (include "authguard.fullname" .root) .role (include "authguard.secretsProvider" .root) -}}
{{- end -}}

{{- define "authguard.roleSecretEnv" -}}
- name: AG_RUNTIME_CONFIG_ENV_FILE
  value: /run/secret/authguard/{{ .role }}.env
- name: SSL_CERT_FILE
  value: /tmp/authguard-ca.crt
{{- with (index .root.Values.authguard .role).extraEnvVars }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "authguard.roleSecretMount" -}}
- name: credentials
  mountPath: /run/secret/authguard
  readOnly: true
{{- end -}}

{{- define "authguard.roleSecretVolumes" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
- name: credentials
  emptyDir: { medium: Memory }
{{- if eq $provider "kubernetes" }}
- name: credential-source
  secret:
    secretName: {{ required (printf "secrets.kubernetes.%sSecretName is required" .role) (include "authguard.roleSecretName" .) }}
    defaultMode: 0440
    items:
      - {key: env, path: env}
{{- else if has $provider (list "gcp" "aws") }}
- name: credential-source
  csi:
    driver: secrets-store.csi.k8s.io
    readOnly: true
    volumeAttributes:
      secretProviderClass: {{ include "authguard.roleSecretClassName" . }}
{{- end }}
{{- end -}}

{{- define "authguard.roleSecretProjection" -}}
{{- $settings := index .root.Values.authguard .role -}}
{{- $secret := include "authguard.certs.secretName" (dict "root" .root "component" .role) -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
- name: project-credentials
  image: "{{ $settings.image.repository }}:{{ default .root.Chart.AppVersion $settings.image.tag }}"
  imagePullPolicy: {{ $settings.image.pullPolicy }}
  command: [/bin/sh, -ec]
  args:
    - |
      umask 077
      target=/run/secret/authguard/{{ .role }}.env
      cat {{ if eq $provider "vault" }}/vault/secrets/env{{ else }}/run/authguard-source/env{{ end }} > "$target"
      printf '\nAG_RUNTIME_TLS_CERTIFICATE_BASE64=%s\nAG_RUNTIME_TLS_PRIVATE_KEY_BASE64=%s\n' \
        "$(printf '%s' "$TLS_CERTIFICATE" | base64 | tr -d '\n')" \
        "$(printf '%s' "$TLS_PRIVATE_KEY" | base64 | tr -d '\n')" >> "$target"
      printf '%s' "$TLS_CA" > /tmp/authguard-ca.crt
      ca=$(printf '%s' "$TLS_CA" | base64 | tr -d '\n')
      printf 'AG_RUNTIME_TLS_CA_BASE64=%s\n' "$ca" >> "$target"
      for domain in {{ if eq .role "authn" }}REGISTRATION_SMTP MOBILE_SMS LDAP OIDC SAML2 OAUTH2_GITHUB OAUTH2_GOOGLE OAUTH2_WECHAT OAUTH2_WECOM OAUTH2_QQ OAUTH2_ENTRAID{{ else }}LDAP SCIM KEYCLOAK CUSTOM ENTITLEMENTS{{ end }}; do
        key=AG_{{ upper .role }}_${domain}_TLS_CA
        grep -q "^${key}=" "$target" || printf '%s=%s\n' "$key" "$ca" >> "$target"
      done
      {{- include "authguard.projectMiddlewareCredentials" .root | nindent 6 }}
  env:
    - name: TLS_CERTIFICATE
      valueFrom: {secretKeyRef: {name: {{ $secret }}, key: tls.crt}}
    - name: TLS_PRIVATE_KEY
      valueFrom: {secretKeyRef: {name: {{ $secret }}, key: tls.key}}
    - name: TLS_CA
      valueFrom: {secretKeyRef: {name: {{ $secret }}, key: ca.crt}}
    {{- include "authguard.middlewareSecretEnv" .root | nindent 4 }}
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: ["ALL"]}
  resources:
    requests: {cpu: 10m, memory: 16Mi}
    limits: {cpu: 100m, memory: 64Mi}
  volumeMounts:
    - {name: credentials, mountPath: /run/secret/authguard}
    - {name: tmp, mountPath: /tmp}
    {{- if ne $provider "vault" }}
    - {name: credential-source, mountPath: /run/authguard-source, readOnly: true}
    {{- end }}
{{- end -}}

{{- define "authguard.vaultAnnotations" -}}
{{- $settings := .root.Values.secrets.vault -}}
{{- $path := required (printf "secrets.vault.%sSecretName is required" .role) (include "authguard.roleSecretName" .) -}}
vault.hashicorp.com/agent-inject: "true"
vault.hashicorp.com/agent-inject-containers: project-credentials
vault.hashicorp.com/agent-pre-populate-only: "true"
vault.hashicorp.com/role: {{ required (printf "secrets.vault.%sRole is required" .role) (index $settings (printf "%sRole" .role)) | quote }}
vault.hashicorp.com/agent-init-first: "true"
vault.hashicorp.com/agent-inject-secret-env: {{ $path | quote }}
vault.hashicorp.com/agent-inject-template-env: |
  {{ print "{{" }}- with secret {{ $path | quote }} -{{ print "}}" }}
  {{ print "{{" }} .Data.data.env {{ print "}}" }}
  {{ print "{{" }}- end -{{ print "}}" }}
{{- end -}}

{{/* Middleware owns its credential source; application role payloads need not duplicate it. */}}
{{- define "authguard.middlewareSecretEnv" -}}
{{- if .Values.postgresql.enabled -}}
{{- $native := dict "Values" .Values.postgresql "Release" .Release "Chart" (dict "Name" "postgresql") -}}
{{- $runtime := include "authguard.runtimeConfig" . | fromYaml -}}
{{- $storage := $runtime.storage -}}
{{- $postgres := $storage.postgres -}}
{{- $service := include "authguard.postgresqlFullname" . -}}
{{- $aliases := list $service (printf "%s.%s" $service .Release.Namespace) (printf "%s.%s.svc" $service .Release.Namespace) (printf "%s.%s.svc.cluster.local" $service .Release.Namespace) -}}
{{- $target := urlParse $postgres.url -}}
{{- $host := regexReplaceAll ":[0-9]+$" $target.host "" | lower -}}
{{- if and (eq (lower $storage.provider) "postgres") (eq $postgres.username (include "postgresql.v1.username" $native)) (has $host $aliases) }}
- name: AUTHGUARD__STORAGE__POSTGRES__PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "postgresql.v1.secretName" $native }}
      key: {{ include "postgresql.v1.userPasswordKey" $native }}
{{- end }}
{{- end }}
{{- if .Values.redis_cluster.enabled -}}
{{- $native := dict "Values" .Values.redis_cluster "Release" .Release "Chart" (dict "Name" "redis-cluster") }}
- name: AUTHGUARD__CACHE__REDIS__PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "redis-cluster.secretName" $native }}
      key: {{ include "redis-cluster.secretPasswordKey" $native }}
{{- end }}
{{- end -}}

{{/* TLS certificate copying only needs the configured PostgreSQL image's shell
     tools; the opt-in root volume-permissions init keeps its native image. */}}
{{- define "postgresql.v1.volumePermissions.image" -}}
{{- if and .Values.tls.enabled (not .Values.volumePermissions.enabled) -}}
{{- include "postgresql.v1.image" . -}}
{{- else -}}
{{- include "common.images.image" (dict "imageRoot" .Values.volumePermissions.image "global" .Values.global) -}}
{{- end -}}
{{- end -}}

{{- define "authguard.projectMiddlewareCredentials" -}}
if [ -n "${AUTHGUARD__STORAGE__POSTGRES__PASSWORD:-}" ]; then
  printf 'AUTHGUARD__STORAGE__POSTGRES__PASSWORD=%s\n' "$AUTHGUARD__STORAGE__POSTGRES__PASSWORD" >> "$target"
fi
if [ -n "${AUTHGUARD__CACHE__REDIS__PASSWORD:-}" ]; then
  printf 'AUTHGUARD__CACHE__REDIS__PASSWORD=%s\n' "$AUTHGUARD__CACHE__REDIS__PASSWORD" >> "$target"
fi
{{- end -}}
