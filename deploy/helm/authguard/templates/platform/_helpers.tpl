{{- define "authguard.roleSecretName" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
{{- index (index .root.Values.secrets $provider) (printf "%sSecretName" .role) | default "" -}}
{{- end -}}

{{- define "authguard.roleSecretClassName" -}}
{{- printf "%s-%s-%s-secrets" (include "authguard.fullname" .root) .role (include "authguard.secretsProvider" .root) -}}
{{- end -}}

{{- define "authguard.roleSecretEnv" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
{{- if has $provider (list "gcp" "aws") }}
- name: AUTHGUARD__SECRETS__ENV_FILE
  value: /etc/authguard/secrets/env
{{- else if eq $provider "vault" }}
- name: AUTHGUARD__SECRETS__ENV_FILE
  value: /vault/secrets/env
{{- end }}
{{- end -}}

{{- define "authguard.roleSecretMount" -}}
{{- if has (include "authguard.secretsProvider" .root) (list "kubernetes" "gcp" "aws") }}
- name: credentials
  mountPath: /etc/authguard/secrets
  readOnly: true
{{- end }}
{{- if (index .root.Values.authguard .role).caCertificates }}
- name: external-ca
  mountPath: /etc/authguard/ca
  readOnly: true
{{- end }}
{{- end -}}

{{- define "authguard.roleSecretVolumes" -}}
{{- $provider := include "authguard.secretsProvider" .root -}}
{{- if eq $provider "kubernetes" }}
- name: credentials
  secret:
    secretName: {{ required (printf "secrets.kubernetes.%sSecretName is required" .role) (include "authguard.roleSecretName" .) }}
    defaultMode: 0440
{{- else if has $provider (list "gcp" "aws") }}
- name: credentials
  csi:
    driver: secrets-store.csi.k8s.io
    readOnly: true
    volumeAttributes:
      secretProviderClass: {{ include "authguard.roleSecretClassName" . }}
{{- end }}
{{- with (index .root.Values.authguard .role).caCertificates }}
- name: external-ca
  projected:
    defaultMode: 0440
    sources:
      {{- range $file, $reference := . }}
      - secret:
          name: {{ required "caCertificates entry requires secretName" $reference.secretName }}
          items:
            - key: {{ required "caCertificates entry requires key" $reference.key }}
              path: {{ $file | quote }}
      {{- end }}
{{- end }}
{{- end -}}

{{- define "authguard.vaultAnnotations" -}}
{{- $settings := .root.Values.secrets.vault -}}
{{- $path := required (printf "secrets.vault.%sSecretName is required" .role) (include "authguard.roleSecretName" .) -}}
vault.hashicorp.com/agent-inject: "true"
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
