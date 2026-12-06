package com.authguard.usecases.config;

import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.actuate.autoconfigure.tracing.otlp.OtlpProperties;
import org.springframework.boot.actuate.autoconfigure.tracing.otlp.OtlpTracingConnectionDetails;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "management.tracing", name = "enabled", havingValue = "true")
public class TelemetryConfiguration {
  @Bean(destroyMethod = "close")
  public OtlpHttpSpanExporter otlpHttpSpanExporter(
      OtlpProperties properties,
      OtlpTracingConnectionDetails connection,
      @Value("${OTEL_EXPORTER_OTLP_TRACES_CERTIFICATE:${OTEL_EXPORTER_OTLP_CERTIFICATE:}}")
          String certificateFile)
      throws IOException {
    var exporter = OtlpHttpSpanExporter.builder()
        .setEndpoint(connection.getUrl())
        .setTimeout(properties.getTimeout())
        .setCompression(String.valueOf(properties.getCompression()).toLowerCase(Locale.ROOT));
    properties.getHeaders().forEach(exporter::addHeader);
    if (!certificateFile.isBlank()) {
      exporter.setTrustedCertificates(Files.readAllBytes(Path.of(certificateFile)));
    }
    return exporter.build();
  }
}
