{{/* A business service owns its Certificate and only references shared infrastructure PKI. */}}
{{- define "customer-growth-e2e.certificate" -}}
{{- $root := .root -}}
{{- $name := .name -}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata:
  name: {{ $name }}-tls
  labels:
    {{- include "customer-growth-e2e.labels" $root | nindent 4 }}
  annotations:
    meta.helm.sh/release-name: {{ $root.Release.Name | quote }}
    meta.helm.sh/release-namespace: {{ $root.Release.Namespace | quote }}
spec:
  secretName: {{ $name }}-tls
  dnsNames:
    - {{ $name | quote }}
    - {{ printf "%s.%s.svc" $name $root.Release.Namespace | quote }}
    - {{ printf "%s.%s.svc.cluster.local" $name $root.Release.Namespace | quote }}
  {{- with $root.Values.global.pki.ipAddresses }}
  ipAddresses:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  duration: 2160h
  renewBefore: 360h
  privateKey:
    algorithm: RSA
    size: 2048
    encoding: PKCS8
    rotationPolicy: Always
  usages: [digital signature, key encipherment, server auth]
  issuerRef:
    {{- toYaml (required "global.pki.issuerRef is required" $root.Values.global.pki.issuerRef) | nindent 4 }}
{{- end -}}
