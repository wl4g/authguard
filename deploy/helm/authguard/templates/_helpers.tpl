{{- define "authguard.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "authguard.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "authguard.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "authguard.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "authguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "authguard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "authguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "authguard.serverSelectorLabels" -}}
{{ include "authguard.selectorLabels" . }}
app.kubernetes.io/component: authz
{{- end -}}

{{- define "authguard.authnSelectorLabels" -}}
{{ include "authguard.selectorLabels" . }}
app.kubernetes.io/component: authn
{{- end -}}

{{- define "authguard.webSelectorLabels" -}}
{{ include "authguard.selectorLabels" . }}
app.kubernetes.io/component: web
{{- end -}}

{{- define "authguard.serviceAccountName" -}}
{{- $settings := (index .root.Values.authguard .role).serviceAccount -}}
{{- if $settings.create -}}
{{- default (printf "%s-%s" (include "authguard.fullname" .root) .role) $settings.name -}}
{{- else -}}
{{- default "default" $settings.name -}}
{{- end -}}
{{- end -}}

{{- define "authguard.secretsProvider" -}}
{{- $provider := lower (default "kubernetes" .Values.secrets.provider) -}}
{{- if not (has $provider (list "kubernetes" "gcp" "aws" "azure" "alicloud" "vault")) -}}
{{- fail "secrets.provider must be one of kubernetes | gcp | aws | azure | alicloud | vault" -}}
{{- end -}}
{{- $provider -}}
{{- end -}}

{{- define "authguard.canonicalJwksConfigMapName" -}}
{{- default (printf "%s-canonical-jwks" (include "authguard.fullname" .)) .Values.authguard.authn.canonical_jwt.local_jwks.existing_config_map -}}
{{- end -}}

{{/* Render the runtime configuration once so ConfigMap content and rollout
     checksum always describe exactly the same effective configuration. */}}
{{- define "authguard.runtimeConfig" -}}
{{- $runtimeConfig := index .Values.authguard "authguard-config" | default "" -}}
{{- if not $runtimeConfig -}}
{{- fail "authguard.authguard-config must contain the full authguard.yaml content" -}}
{{- end -}}
{{- $renderedConfig := $runtimeConfig -}}
{{- $wireVariables := list "client_id" "client_secret" "code" "phone" "redirect_uri" "kind" "search" "offset" "limit" -}}
{{- range $name := $wireVariables -}}
{{- $renderedConfig = replace (printf "{{%s}}" $name) (printf "__AUTHGUARD_WIRE_%s__" (upper $name)) $renderedConfig -}}
{{- end -}}
{{- $renderedConfig = tpl $renderedConfig . -}}
{{- range $name := $wireVariables -}}
{{- $renderedConfig = replace (printf "__AUTHGUARD_WIRE_%s__" (upper $name)) (printf "{{%s}}" $name) $renderedConfig -}}
{{- end -}}
{{- $applications := (index .Values.authguard "backend-apps") | default dict -}}
{{- $managedGateway := and .Values.authguard.authn.enabled .Values.envoy_gateway.ext_authz.gateway.create -}}
{{- if or $applications $managedGateway -}}
{{- $parsedConfig := fromYaml $renderedConfig -}}
{{- if not (kindIs "map" $parsedConfig) -}}
{{- fail "authguard.authguard-config must render valid YAML" -}}
{{- end -}}
{{- if $applications -}}{{- $_ := set $parsedConfig "backend-apps" $applications -}}{{- end -}}
{{- if $managedGateway -}}
{{- $server := get $parsedConfig "server" | default dict -}}
{{- $request := get $server "request" | default dict -}}
{{- $peers := get $request "trusted_proxies" | default list -}}
{{- $peerHost := include "authguard.gatewayPeersHost" . -}}
{{- if not (has $peerHost $peers) -}}{{- $peers = append $peers $peerHost -}}{{- end -}}
{{- $_ := set $request "trusted_proxies" $peers -}}
{{- $_ := set $server "request" $request -}}
{{- $_ := set $parsedConfig "server" $server -}}
{{- end -}}
{{- $renderedConfig = toYaml $parsedConfig -}}
{{- end -}}
{{- $renderedConfig -}}
{{- end -}}

{{- define "authguard.runtimeConfigChecksum" -}}
{{- include "authguard.runtimeConfig" . | sha256sum -}}
{{- end -}}

{{- define "authguard.redisFullname" -}}
{{- $redis := .Values.redis_cluster -}}
{{- default (printf "%s-redis-cluster" .Release.Name | trunc 63 | trimSuffix "-") $redis.fullnameOverride -}}
{{- end -}}

{{- define "authguard.redisSecretName" -}}
{{- $redis := .Values.redis_cluster -}}
{{- default (include "authguard.redisFullname" .) $redis.existingSecret -}}
{{- end -}}

{{- define "authguard.redisPasswordKey" -}}
{{- $redis := .Values.redis_cluster -}}
{{- default "redis-password" $redis.existingSecretPasswordKey -}}
{{- end -}}

{{- define "authguard.postgresqlFullname" -}}
{{- $postgres := .Values.postgresql -}}
{{- default (printf "%s-postgresql" .Release.Name | trunc 63 | trimSuffix "-") $postgres.fullnameOverride -}}
{{- end -}}

{{/* The bundled database initializes its roles and database before its Service
     publishes ready endpoints. Keep that cold start outside the application
     connection timeout; external databases retain their own availability contract. */}}
{{- define "authguard.waitForPostgresql" -}}
{{- if .Values.postgresql.enabled }}
- name: wait-postgresql
  image: {{ include "common.images.image" (dict "imageRoot" .Values.postgresql.image "global" .Values.global) | quote }}
  imagePullPolicy: {{ .Values.postgresql.image.pullPolicy }}
  command:
    - /bin/sh
    - -ec
    - |
      until pg_isready --host {{ include "authguard.postgresqlFullname" . | quote }} \
        --port {{ .Values.postgresql.primary.service.ports.postgresql | quote }} \
        --username {{ default "postgres" .Values.postgresql.auth.username | quote }} \
        --dbname {{ default "postgres" .Values.postgresql.auth.database | quote }} --timeout=5; do
        sleep 1
      done
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: { drop: ["ALL"] }
  resources:
    requests: { cpu: 10m, memory: 16Mi }
    limits: { cpu: 500m, memory: 64Mi }
{{- end }}
{{- end -}}

{{- define "authguard.joinPath" -}}
{{- if eq .context "/" -}}
{{- .path -}}
{{- else -}}
{{- printf "%s%s" (trimSuffix "/" .context) .path -}}
{{- end -}}
{{- end -}}

{{- define "authguard.jaegerFullname" -}}
{{- default (printf "%s-jaeger" (include "authguard.fullname" .)) .Values.jaeger.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "authguard.serverPort" -}}
{{- $runtime := include "authguard.runtimeConfig" .root | fromYaml -}}
{{- $component := index $runtime.server .role -}}
{{- with index $component .bind -}}
{{- last (splitList ":" .) | int -}}
{{- end -}}
{{- end -}}

{{/* DNS-only peer discovery does not expose a management or data-plane port. */}}
{{- define "authguard.gatewayPeersName" -}}
{{- printf "%s-gateway-peers" (include "authguard.fullname" . | trunc 49 | trimSuffix "-") -}}
{{- end -}}

{{- define "authguard.gatewayPeersHost" -}}
{{- printf "%s.%s.svc" (include "authguard.gatewayPeersName" .) .Release.Namespace -}}
{{- end -}}

{{- define "authguard.policyManifestFile" -}}
{{- required "the AuthGuard system policy manifest is missing" (.Files.Get "files/manifests/authguard-authz.v1.policy.yaml") -}}
{{- end -}}

{{- define "authguard.bindingManifestFile" -}}
{{- required "the AuthGuard system binding manifest is missing" (.Files.Get "files/manifests/authguard-authz.v1.binding.yaml") -}}
{{- end -}}

{{- define "authguard.policyManifestChecksum" -}}
{{- printf "%s\n%s" (include "authguard.policyManifestFile" .) (include "authguard.bindingManifestFile" .) | sha256sum -}}
{{- end -}}
