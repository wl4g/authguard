{{- define "authguard.certs.config" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- if has $component (list "authn" "authz" "web") -}}
{{- toYaml (index $root.Values.authguard $component).certs -}}
{{- else if eq $component "gateway" -}}
{{- toYaml $root.Values.envoy_gateway.ext_authz.gateway.certs -}}
{{- else if has $component (list "envoy_gateway" "envoy_proxy" "envoy_rate_limit") -}}
{{- $key := index (dict "envoy_gateway" "controller" "envoy_proxy" "proxy" "envoy_rate_limit" "rateLimit") $component -}}
{{- toYaml (index $root.Values.envoy_gateway.certs $key) -}}
{{- else -}}
{{- toYaml (index $root.Values $component).certs -}}
{{- end -}}
{{- end -}}

{{- define "authguard.certs.managedIssuer" -}}
{{- $global := get .Values.global "pki" | default dict -}}
{{- empty (coalesce .Values.certmanager.pki.issuerRef $global.issuerRef) -}}
{{- end -}}

{{/* One signing policy is shared by all Authguard components. Business charts own
     their certificates and may reference the same platform Issuer/ClusterIssuer. */}}
{{- define "authguard.certs.issuerRef" -}}
{{- $global := get .Values.global "pki" | default dict -}}
{{- $reference := coalesce .Values.certmanager.pki.issuerRef $global.issuerRef -}}
{{- if $reference -}}
{{- toYaml $reference -}}
{{- else -}}
name: {{ include "authguard.fullname" . }}-ca
kind: Issuer
group: cert-manager.io
{{- end -}}
{{- end -}}

{{- define "authguard.certs.secretName" -}}
{{- $root := .root -}}
{{- $component := .component -}}
{{- $override := include "authguard.certs.config" . | fromYaml -}}
{{- if eq $component "postgresql" -}}
  {{- $native := dict "Values" $root.Values.postgresql "Release" $root.Release "Chart" (dict "Name" "postgresql") -}}
  {{- if $root.Values.postgresql.tls.certificatesSecret -}}
    {{- tpl $root.Values.postgresql.tls.certificatesSecret $native -}}
  {{- else -}}
    {{- printf "%s-tls" (include "authguard.postgresqlFullname" $root) -}}
  {{- end -}}
{{- else if eq $component "redis_cluster" -}}
  {{- $native := dict "Values" $root.Values.redis_cluster "Release" $root.Release "Chart" (dict "Name" "redis-cluster") -}}
  {{- $secret := coalesce $root.Values.redis_cluster.tls.existingSecret $root.Values.redis_cluster.tls.certificatesSecret -}}
  {{- if $secret -}}{{- tpl $secret $native -}}{{- else -}}{{- printf "%s-tls" (include "authguard.redisFullname" $root) -}}{{- end -}}
{{- else if has $component (list "envoy_gateway" "envoy_proxy" "envoy_rate_limit") -}}
  {{- index (dict "envoy_gateway" "envoy-gateway" "envoy_proxy" "envoy" "envoy_rate_limit" "envoy-rate-limit") $component -}}
{{- else -}}
  {{- default (printf "%s-%s-tls" (include "authguard.fullname" $root) $component) $override.secretName -}}
{{- end -}}
{{- end -}}

{{- define "authguard.certs.caRefs" -}}
- group: ""
  kind: Secret
  name: {{ include "authguard.certs.secretName" . }}
{{- end -}}

{{- define "authguard.certs.specs" -}}
{{- $root := . -}}
{{- $certificates := dict -}}
{{- range $component := list "authn" "authz" "web" -}}
  {{- if (index $root.Values.authguard $component).enabled -}}
    {{- $service := include "authguard.fullname" $root -}}
    {{- if ne $component "authz" -}}{{- $service = printf "%s-%s" $service $component -}}{{- end -}}
    {{- $certificate := dict "serviceName" $service -}}
    {{- if has $component (list "authn" "authz") -}}{{- $_ := set $certificate "ipAddresses" (list "127.0.0.1" "::1") -}}{{- end -}}
    {{- $_ := set $certificates $component $certificate -}}
  {{- end -}}
{{- end -}}
{{- if .Values.postgresql.enabled -}}{{- $_ := set $certificates "postgresql" (dict "serviceName" (include "authguard.postgresqlFullname" .)) -}}{{- end -}}
{{- if .Values.redis_cluster.enabled -}}
  {{- $service := include "authguard.redisFullname" . -}}
  {{- $_ := set $certificates "redis_cluster" (dict "serviceName" $service "dnsNames" (list (printf "%s-headless" $service) (printf "*.%s-headless.%s.svc" $service .Release.Namespace) (printf "*.%s-headless.%s.svc.cluster.local" $service .Release.Namespace)) "usages" (list "digital signature" "key encipherment" "server auth" "client auth")) -}}
{{- end -}}
{{- if .Values.jaeger.enabled -}}{{- $_ := set $certificates "jaeger" (dict "serviceName" (include "authguard.jaegerFullname" .)) -}}{{- end -}}
{{- if .Values.envoy_gateway.enabled -}}
  {{- $_ := set $certificates "envoy_gateway" (dict "serviceName" "envoy-gateway" "usages" (list "digital signature" "key encipherment" "server auth" "client auth")) -}}
  {{- range $component := list "envoy_proxy" "envoy_rate_limit" -}}
    {{- $_ := set $certificates $component (dict "commonName" "*" "dnsNames" (list (printf "*.%s" $root.Release.Namespace)) "usages" (list "digital signature" "key encipherment" "client auth" "server auth")) -}}
  {{- end -}}
{{- end -}}
{{- $gateway := .Values.envoy_gateway.ext_authz.gateway -}}
{{- if $gateway.create -}}
  {{- $names := concat .Values.envoy_gateway.ext_authz.authnRoute.hostnames .Values.envoy_gateway.ext_authz.authguardRoute.hostnames .Values.authguard.web.route.dashboard.hostnames -}}
  {{- $runtime := include "authguard.runtimeConfig" . | fromYaml -}}
  {{- range $application := (index $runtime "backend-apps") -}}{{- $names = concat $names $application.hosts -}}{{- end -}}
  {{- $gatewayCertificate := dict "dnsNames" (uniq (default (list "localhost") $names)) -}}
  {{- if .Values.certmanager.pki.acme.enabled -}}
    {{- $_ := set $gatewayCertificate "issuerRef" (dict "name" (printf "%s-acme" (include "authguard.fullname" .)) "kind" "Issuer" "group" "cert-manager.io") -}}
  {{- end -}}
  {{- $_ := set $certificates "gateway" $gatewayCertificate -}}
{{- end -}}
{{- range $name, $certificate := $certificates -}}
  {{- $override := include "authguard.certs.config" (dict "root" $root "component" $name) | fromYaml -}}
  {{- $_ := set $certificates $name (mergeOverwrite $certificate $override) -}}
{{- end -}}
{{- range $name, $certificate := $certificates -}}
  {{- $_ := set $certificate "secretName" (include "authguard.certs.secretName" (dict "root" $root "component" $name)) -}}
  {{- $names := default list $certificate.dnsNames -}}
  {{- with $certificate.serviceName -}}
    {{- $names = concat (list . (printf "%s.%s" . $root.Release.Namespace) (printf "%s.%s.svc" . $root.Release.Namespace) (printf "%s.%s.svc.cluster.local" . $root.Release.Namespace)) $names | uniq -}}
  {{- end -}}
  {{- if not $names -}}{{- fail (printf "%s.certs requires DNS names" $name) -}}{{- end -}}
  {{- $_ := set $certificate "dnsNames" $names -}}
  {{- if and (eq $name "gateway") $root.Values.certmanager.pki.acme.enabled -}}
    {{- if $certificate.ipAddresses -}}{{- fail "ACME DNS01 Gateway certificates require public DNS names, not IP SANs" -}}{{- end -}}
    {{- range $dnsName := $names -}}
      {{- if or (eq $dnsName "localhost") (hasSuffix ".localhost" $dnsName) (hasSuffix ".local" $dnsName) (hasSuffix ".svc" $dnsName) (hasSuffix ".cluster.local" $dnsName) -}}
        {{- fail "ACME Gateway certificates require a validated public DNS name" -}}
      {{- end -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- toYaml $certificates -}}
{{- end -}}
