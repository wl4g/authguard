{{/* Protocols without native TLS keep their listener on loopback; only this
     service-owned, cert-manager-backed TLS listener is exposed to the network. */}}
{{- define "customer-growth-e2e.tlsProxyConfig" -}}
{{- $root := .root -}}
{{- $name := .name -}}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ $name }}-tls-proxy
  labels:
    {{- include "customer-growth-e2e.labels" $root | nindent 4 }}
data:
  envoy.yaml: |
    static_resources:
      listeners:
      {{- range .listeners }}
        - name: {{ .name }}
          address:
            socket_address: {address: 0.0.0.0, port_value: {{ .port }}}
          filter_chains:
            - transport_socket:
                name: envoy.transport_sockets.tls
                typed_config:
                  '@type': type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
                  common_tls_context:
                    tls_certificates:
                      - certificate_chain: {filename: /etc/tls-proxy/tls/tls.crt}
                        private_key: {filename: /etc/tls-proxy/tls/tls.key}
              filters:
              {{- if eq .protocol "tcp" }}
                - name: envoy.filters.network.tcp_proxy
                  typed_config:
                    '@type': type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                    stat_prefix: {{ .name }}
                    cluster: {{ .name }}
              {{- else }}
                - name: envoy.filters.network.http_connection_manager
                  typed_config:
                    '@type': type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                    stat_prefix: {{ .name }}
                    route_config:
                      name: {{ .name }}
                      virtual_hosts:
                        - name: rpc
                          domains: ['*']
                          routes:
                            - match: {prefix: /}
                              route: {cluster: {{ .name }}, timeout: 30s}
                    http_filters:
                      - name: envoy.filters.http.router
                        typed_config:
                          '@type': type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
              {{- end }}
      {{- end }}
      clusters:
      {{- range .listeners }}
        - name: {{ .name }}
          type: STATIC
          connect_timeout: 2s
          load_assignment:
            cluster_name: {{ .name }}
            endpoints:
              - lb_endpoints:
                  - endpoint:
                      address:
                        socket_address: {address: 127.0.0.1, port_value: {{ .targetPort }}}
      {{- end }}
{{- end -}}

{{- define "customer-growth-e2e.tlsProxyContainer" -}}
- name: tls-proxy
  image: {{ required "global.images.envoy is required for RPC TLS" .root.Values.global.images.envoy | quote }}
  args: [-c, /etc/tls-proxy/config/envoy.yaml, --log-level, warning, --concurrency, '1']
  securityContext:
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities: {drop: [ALL]}
  ports:
    {{- range .listeners }}
    - {name: {{ .name }}, containerPort: {{ .port }}}
    {{- end }}
  resources:
    requests: {cpu: 10m, memory: 32Mi}
    limits: {cpu: 200m, memory: 128Mi}
  volumeMounts:
    - {name: tmp, mountPath: /tmp}
    - {name: tls-proxy-config, mountPath: /etc/tls-proxy/config, readOnly: true}
    - {name: tls-proxy-identity, mountPath: /etc/tls-proxy/tls, readOnly: true}
{{- end -}}

{{- define "customer-growth-e2e.tlsProxyVolumes" -}}
- name: tls-proxy-config
  configMap: {name: {{ .name }}-tls-proxy}
- name: tls-proxy-identity
  secret: {secretName: {{ .name }}-tls}
{{- end -}}
