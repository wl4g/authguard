package com.authguard.usecases.notification;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.wl4g.authguard.sdk.authn.AuthguardAuthnClient;
import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Map;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import org.springframework.stereotype.Component;

@Component
public class NotificationClient {
  private final WorkloadIdentityClient authnClient = AuthguardAuthnClient.fromEnv().forWorkloadIdentity();
  private final ObjectMapper mapper = new ObjectMapper();
  private final HttpClient http;
  private final URI endpoint = URI.create(System.getenv("NOTIFICATION_URL"));

  public NotificationClient() throws Exception {
    var store = KeyStore.getInstance(KeyStore.getDefaultType());
    store.load(null);
    var defaults = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    defaults.init((KeyStore) null);
    int index = 0;
    for (var manager : defaults.getTrustManagers()) {
      if (manager instanceof X509TrustManager x509) {
        for (var certificate : x509.getAcceptedIssuers()) store.setCertificateEntry("system-" + index++, certificate);
      }
    }
    try (var input = Files.newInputStream(Path.of(System.getenv("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE")))) {
      for (var certificate : CertificateFactory.getInstance("X.509").generateCertificates(input)) store.setCertificateEntry("gateway-" + index++, certificate);
    }
    var managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    managers.init(store);
    var tls = SSLContext.getInstance("TLS");
    tls.init(null, managers.getTrustManagers(), null);
    http = HttpClient.newBuilder().sslContext(tls).connectTimeout(Duration.ofSeconds(10)).followRedirects(HttpClient.Redirect.NEVER).build();
  }

  public Map<?, ?> send(Map<String, Object> result) throws Exception {
    String token = authnClient.getAccessToken();
    var request = HttpRequest.newBuilder(endpoint).timeout(Duration.ofSeconds(10))
        .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
        .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(result))).build();
    var response = http.send(request, HttpResponse.BodyHandlers.ofString());
    if (response.statusCode() != 201) throw new IllegalStateException("notification rejected: HTTP " + response.statusCode());
    return mapper.readValue(response.body(), Map.class);
  }
}
