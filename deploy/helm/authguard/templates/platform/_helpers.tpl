{{- define "authguard.roleSecretName" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
{{- index (index .root.Values.secrets $provider) (printf "%sSecretName" .role) | default "" -}}
{{- end -}}

{{- define "authguard.roleSecretClassName" -}}
{{- printf "%s-%s-%s-secrets" (include "authguard.fullname" .root) .role (include "authguard.secretsProvider" .root) -}}
{{- end -}}

{{- define "authguard.usesSecretCSI" -}}
{{- if has (include "authguard.secretsProvider" .) (list "gcp" "aws" "azure" "alicloud") -}}true{{- end -}}
{{- end -}}

{{- define "authguard.secretCSIProvider" -}}
{{- $provider := include "authguard.secretsProvider" . -}}
{{- if eq $provider "gcp" -}}
{{- $name := .Values.secrets.gcp.providerName -}}
{{- if not (has $name (list "gcp" "gke")) -}}
{{- fail "secrets.gcp.providerName must be gcp or gke" -}}
{{- end -}}
{{- $name -}}
{{- else if eq $provider "alicloud" -}}
alibabacloud
{{- else -}}
{{- $provider -}}
{{- end -}}
{{- end -}}

{{- define "authguard.roleEnvFile" -}}
/run/secret/authguard/{{ .role }}.env
{{- end -}}

{{- define "authguard.roleRuntimeEnv" -}}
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
- name: credential-inputs
  projected:
    defaultMode: 0440
    sources:
      - secret:
          name: {{ include "authguard.certs.secretName" (dict "root" .root "component" .role) }}
          items:
            - {key: tls.crt, path: tls.crt}
            - {key: tls.key, path: tls.key}
            - {key: ca.crt, path: ca.crt}
      {{- with (include "authguard.middlewareSecretSources" .root | trim) }}
      {{- . | nindent 6 }}
      {{- end }}
{{- if eq $provider "kubernetes" }}
- name: credential-source
  secret:
    secretName: {{ required (printf "secrets.kubernetes.%sSecretName is required" .role) (include "authguard.roleSecretName" .) }}
    defaultMode: 0440
    items:
      - {key: env, path: env}
{{- else if eq (include "authguard.usesSecretCSI" .root) "true" }}
- name: credential-source
  csi:
    driver: {{ ternary "secrets-store-gke.csi.k8s.io" "secrets-store.csi.k8s.io" (eq (include "authguard.secretCSIProvider" .root) "gke") }}
    readOnly: true
    volumeAttributes:
      secretProviderClass: {{ include "authguard.roleSecretClassName" . }}
{{- end }}
{{- end -}}

{{- define "authguard.roleSecretProjection" -}}
{{- $settings := index .root.Values.authguard .role -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
- name: project-credentials
  image: "{{ $settings.image.repository }}:{{ default .root.Chart.AppVersion $settings.image.tag }}"
  imagePullPolicy: {{ $settings.image.pullPolicy }}
  command: [/bin/sh, -ec]
  args:
    - |
      umask 077
      target={{ include "authguard.roleEnvFile" . }}
      input=/run/authguard-input
      cat {{ if eq $provider "vault" }}/vault/secrets/env{{ else }}/run/authguard-source/env{{ end }} > "$target"
      printf '\nAG_RUNTIME_TLS_CERTIFICATE_BASE64=%s\nAG_RUNTIME_TLS_PRIVATE_KEY_BASE64=%s\n' \
        "$(base64 < "$input/tls.crt" | tr -d '\n')" \
        "$(base64 < "$input/tls.key" | tr -d '\n')" >> "$target"
      cat "$input/ca.crt" > /tmp/authguard-ca.crt
      ca=$(base64 < "$input/ca.crt" | tr -d '\n')
      printf 'AG_RUNTIME_TLS_CA_BASE64=%s\n' "$ca" >> "$target"
      for domain in {{ if eq .role "authn" }}REGISTRATION_SMTP MOBILE_SMS LDAP OIDC SAML2 OAUTH2_GITHUB OAUTH2_GOOGLE OAUTH2_WECHAT OAUTH2_WECOM OAUTH2_QQ OAUTH2_ENTRAID{{ else }}LDAP SCIM KEYCLOAK CUSTOM ENTITLEMENT{{ end }}; do
        key=AG_{{ upper .role }}_${domain}_TLS_CA
        grep -q "^${key}=" "$target" || printf '%s=%s\n' "$key" "$ca" >> "$target"
      done
      if [ -s "$input/postgres-password" ]; then
        printf 'AUTHGUARD__STORAGE__POSTGRES__PASSWORD=%s\n' "$(cat "$input/postgres-password")" >> "$target"
      fi
      if [ -s "$input/redis-password" ]; then
        printf 'AUTHGUARD__CACHE__REDIS__PASSWORD=%s\n' "$(cat "$input/redis-password")" >> "$target"
      fi
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: ["ALL"]}
  resources:
    requests: {cpu: 10m, memory: 16Mi}
    limits: {cpu: 100m, memory: 64Mi}
  volumeMounts:
    - {name: credentials, mountPath: /run/secret/authguard}
    - {name: credential-inputs, mountPath: /run/authguard-input, readOnly: true}
    - {name: tmp, mountPath: /tmp}
    {{- if ne $provider "vault" }}
    - {name: credential-source, mountPath: /run/authguard-source, readOnly: true}
    {{- end }}
{{- end -}}

{{- define "authguard.vaultAnnotations" -}}
{{- $settings := .root.Values.secrets.vault -}}
{{- $path := required (printf "secrets.vault.%sSecretName is required" .role) (include "authguard.roleSecretName" .) -}}
{{- $version := toString (index $settings (printf "%sKvVersion" .role)) -}}
{{- if not (has $version (list "1" "2")) -}}
{{- fail (printf "secrets.vault.%sKvVersion must be 1 or 2" .role) -}}
{{- end -}}
vault.hashicorp.com/agent-inject: "true"
vault.hashicorp.com/agent-inject-containers: project-credentials
vault.hashicorp.com/agent-pre-populate-only: "true"
vault.hashicorp.com/role: {{ required (printf "secrets.vault.%sRole is required" .role) (index $settings (printf "%sRole" .role)) | quote }}
vault.hashicorp.com/agent-init-first: "true"
vault.hashicorp.com/agent-inject-secret-env: {{ $path | quote }}
vault.hashicorp.com/agent-inject-template-env: {{ printf "{{- with secret %q -}}{{ %s }}{{- end -}}" $path (ternary ".Data.env" ".Data.data.env" (eq $version "1")) | quote }}
{{- end -}}

{{/* Middleware owns its credential source; application role payloads need not duplicate it. */}}
{{- define "authguard.middlewareSecretSources" -}}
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
- secret:
    name: {{ include "postgresql.v1.secretName" $native }}
    items:
      - {key: {{ include "postgresql.v1.userPasswordKey" $native | quote }}, path: postgres-password}
{{- end }}
{{- end }}
{{- if .Values.redis_cluster.enabled -}}
{{- $native := dict "Values" .Values.redis_cluster "Release" .Release "Chart" (dict "Name" "redis-cluster") }}
- secret:
    name: {{ include "redis-cluster.secretName" $native }}
    items:
      - {key: {{ include "redis-cluster.secretPasswordKey" $native | quote }}, path: redis-password}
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
