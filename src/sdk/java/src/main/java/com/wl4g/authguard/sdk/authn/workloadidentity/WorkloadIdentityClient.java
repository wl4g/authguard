package com.wl4g.authguard.sdk.authn.workloadidentity;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Base64;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** One workload identity, OIDC server client credentials, one single-flight memory cache. */
public final class WorkloadIdentityClient {
  private static final System.Logger LOGGER = System.getLogger(WorkloadIdentityClient.class.getName());
  private static final ObjectMapper MAPPER = new ObjectMapper();
  private final URI endpoint;
  private final String clientId;
  private final String keyId;
  private final Path privateKeyFile;
  private final String scope;
  private final long maxTtlNanos;
  private final Duration timeout;
  private final HttpClient http;
  private String token;
  private long started;
  private long refreshAfter;
  private WorkloadIdentityException failure;
  private long failedAt;

  private WorkloadIdentityClient(WorkloadIdentityBuilder options) {
    try { endpoint = URI.create(options.endpoint); }
    catch (RuntimeException error) { throw new IllegalArgumentException("Invalid Authguard token endpoint"); }
    String host = endpoint.getHost();
    boolean loopback = host != null && (host.equals("localhost")
      || host.equals("[::1]") || host.equals("::1") || host.matches("127(?:\\.[0-9]{1,3}){3}"));
    if (host == null || endpoint.getRawUserInfo() != null || endpoint.getFragment() != null
      || !("https".equals(endpoint.getScheme()) || options.allowHttp && loopback && "http".equals(endpoint.getScheme()))) {
      throw new IllegalArgumentException("Authguard token endpoint requires HTTPS");
    }
    if (options.clientId == null || options.clientId.isBlank()
      || !options.clientId.strip().equals(options.clientId)
      || options.clientId.chars().anyMatch(Character::isISOControl)) {
      throw new IllegalArgumentException("Authguard client_id must be canonical");
    }
    if (options.keyId == null || options.keyId.isEmpty() || options.keyId.length() > 128 || options.privateKeyFile == null) {
      throw new IllegalArgumentException("Configure Authguard key ID and private key file");
    }
    if (options.maxTtl.isZero() || options.maxTtl.isNegative()
      || options.timeout.isZero() || options.timeout.isNegative()) {
      throw new IllegalArgumentException("Authguard durations must be positive");
    }
    try { maxTtlNanos = options.maxTtl.toNanos(); }
    catch (ArithmeticException error) { throw new IllegalArgumentException("Authguard cache TTL is out of range"); }
    clientId = options.clientId;
    keyId = options.keyId;
    privateKeyFile = options.privateKeyFile;
    scope = options.scope;
    timeout = options.timeout;
    HttpClient.Builder builder = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(timeout);
    if (options.caFile != null) builder.sslContext(tls(options.caFile));
    http = builder.build();
  }

  public static WorkloadIdentityBuilder builder(String tokenEndpoint, String clientId) { return new WorkloadIdentityBuilder(tokenEndpoint, clientId); }

  public static WorkloadIdentityClient fromEnv() {
    WorkloadIdentityBuilder builder = builder(System.getenv().getOrDefault("AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT", ""), System.getenv().getOrDefault("AUTHGUARD__SDK__AUTHN__CLIENT_ID", ""))
      .keyId(System.getenv("AUTHGUARD__SDK__AUTHN__KEY_ID"))
      .privateKeyFile(Path.of(System.getenv().getOrDefault("AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE", "")))
      .scope(System.getenv().getOrDefault("AUTHGUARD__SDK__AUTHN__SCOPE", ""));
    String file;
    file = System.getenv("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE");
    if (file != null && !file.isEmpty()) builder.tlsCaFile(Path.of(file));
    return builder.build();
  }

  /** Reuse this client across callers. Failed refreshes never return a previous token. */
  public synchronized String getAccessToken() {
    long now = System.nanoTime();
    if (token != null && now - started < refreshAfter) return token;
    if (failure != null && now - failedAt < 1_000_000_000L) {
      throw new WorkloadIdentityException(failure.code(), failure.status());
    }
    token = null;
    failure = null;
    try {
      JsonNode reply = request();
      JsonNode value = reply.get("access_token");
      JsonNode ttl = reply.get("expires_in");
      if (value == null || !value.isTextual() || value.asText().isEmpty()
        || value.asText().length() > 262_144 || value.asText().chars().anyMatch(character -> character < 33 || character > 126)
        || !"Bearer".equalsIgnoreCase(reply.path("token_type").asText())
        || ttl == null || !ttl.isIntegralNumber() || !ttl.canConvertToLong() || ttl.asLong() <= 0) {
        throw new WorkloadIdentityException("invalid_response", 200);
      }
      long ttlNanos = ttl.asLong() > maxTtlNanos / 1_000_000_000L
        ? maxTtlNanos : Math.min(maxTtlNanos, ttl.asLong() * 1_000_000_000L);
      if (System.nanoTime() - now >= ttlNanos) throw new WorkloadIdentityException("expired_response", 200);
      started = now;
      refreshAfter = ttlNanos - Math.min(60_000_000_000L, ttlNanos / 10);
      token = value.asText();
      LOGGER.log(System.Logger.Level.DEBUG, "event=authguard.authn.token.succeeded outcome=success duration_ms={0}", (System.nanoTime() - now) / 1_000_000L);
      return token;
    } catch (WorkloadIdentityException error) {
      LOGGER.log(System.Logger.Level.WARNING, "event=authguard.authn.token.failed outcome=failure duration_ms={0}", (System.nanoTime() - now) / 1_000_000L);
      if (!Thread.currentThread().isInterrupted()) { failure = error; failedAt = System.nanoTime(); }
      throw error;
    }
  }

  /** Pass the token used by a failed request; a delayed 401 cannot evict a newer token. */
  public synchronized void invalidateAccessToken(String accessTokenUsed) {
    if (accessTokenUsed == null || accessTokenUsed.equals(token)) { token = null; failure = null; }
  }

  private JsonNode request() {
    try {
      byte[] pem;
      try (InputStream input = Files.newInputStream(privateKeyFile)) { pem = input.readNBytes(65_537); }
      if (pem.length > 65_536) throw new WorkloadIdentityException("invalid_credential_source", 0);
      String encoded = new String(pem, StandardCharsets.US_ASCII).replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", "").replaceAll("\\s", "");
      var key = java.security.KeyFactory.getInstance("RSA").generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(Base64.getDecoder().decode(encoded)));
      if (((java.security.interfaces.RSAKey) key).getModulus().bitLength() < 2048) throw new WorkloadIdentityException("invalid_credential_source", 0);
      var encoder = Base64.getUrlEncoder().withoutPadding();
      long now = java.time.Instant.now().getEpochSecond();
      String header = encoder.encodeToString(MAPPER.writeValueAsBytes(java.util.Map.of("alg", "RS256", "typ", "JWT", "kid", keyId)));
      String claims = encoder.encodeToString(MAPPER.writeValueAsBytes(java.util.Map.of("iss", clientId, "sub", clientId, "aud", endpoint.toString(), "iat", now, "exp", now + 60, "jti", java.util.UUID.randomUUID().toString())));
      String signingInput = header + "." + claims;
      var signer = java.security.Signature.getInstance("SHA256withRSA"); signer.initSign(key); signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
      String assertion = signingInput + "." + encoder.encodeToString(signer.sign());
      String form = "grant_type=client_credentials&client_id=" + encode(clientId)
        + "&client_assertion_type=" + encode("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
        + "&client_assertion=" + encode(assertion) + (scope.isEmpty() ? "" : "&scope=" + encode(scope));
      HttpRequest request = HttpRequest.newBuilder(endpoint).timeout(timeout)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("Accept", "application/json").POST(HttpRequest.BodyPublishers.ofString(form)).build();
      var future = http.sendAsync(request, info -> boundedBody());
      HttpResponse<byte[]> response;
      try { response = future.get(timeout.toNanos(), java.util.concurrent.TimeUnit.NANOSECONDS); }
      finally { future.cancel(true); }
      byte[] body = response.body();
      JsonNode data;
      try { data = MAPPER.readTree(body); }
      catch (Exception error) { throw new WorkloadIdentityException("invalid_response", response.statusCode()); }
      if (response.statusCode() != 200) {
        String code = data == null ? "" : data.path("error").asText();
        if (!java.util.Set.of("invalid_request", "invalid_client", "invalid_grant", "unauthorized_client", "unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable", "invalid_target").contains(code)) code = "token_endpoint_error";
        throw new WorkloadIdentityException(code, response.statusCode());
      }
      if (data == null || !data.isObject()) throw new WorkloadIdentityException("invalid_response", 200);
      return data;
    } catch (WorkloadIdentityException error) { throw error; }
    catch (InterruptedException error) { Thread.currentThread().interrupt(); throw new WorkloadIdentityException("interrupted", 0); }
    catch (Exception error) { throw new WorkloadIdentityException("token_transport_or_response_error", 0); }
  }

  private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8); }

  private static HttpResponse.BodySubscriber<byte[]> boundedBody() {
    return new HttpResponse.BodySubscriber<>() {
      private final java.util.concurrent.CompletableFuture<byte[]> result = new java.util.concurrent.CompletableFuture<>();
      private final java.io.ByteArrayOutputStream bytes = new java.io.ByteArrayOutputStream();
      private java.util.concurrent.Flow.Subscription subscription;
      public java.util.concurrent.CompletionStage<byte[]> getBody() { return result; }
      public void onSubscribe(java.util.concurrent.Flow.Subscription value) { subscription = value; value.request(1); }
      public void onNext(java.util.List<java.nio.ByteBuffer> buffers) {
        for (var buffer : buffers) {
          if (buffer.remaining() > 1_048_576 - bytes.size()) {
            subscription.cancel(); result.completeExceptionally(new IllegalStateException("Authguard response limit")); return;
          }
          byte[] chunk = new byte[buffer.remaining()];
          buffer.get(chunk); bytes.writeBytes(chunk);
        }
        subscription.request(1);
      }
      public void onError(Throwable error) { result.completeExceptionally(new IllegalStateException("Authguard response failed")); }
      public void onComplete() { result.complete(bytes.toByteArray()); }
    };
  }

  private static SSLContext tls(Path path) {
    try {
      KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
      store.load(null, null);
      TrustManagerFactory defaults = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      defaults.init((KeyStore) null);
      int index = 0;
      for (var manager : defaults.getTrustManagers()) {
        if (manager instanceof X509TrustManager x509) {
          for (var certificate : x509.getAcceptedIssuers()) store.setCertificateEntry("system-" + index++, certificate);
        }
      }
      try (InputStream input = Files.newInputStream(path)) {
        var certificates = CertificateFactory.getInstance("X.509").generateCertificates(input);
        if (certificates.isEmpty()) throw new IllegalArgumentException();
        for (var certificate : certificates) store.setCertificateEntry("authguard-" + index++, certificate);
      }
      TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      trust.init(store);
      SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, trust.getTrustManagers(), null);
      return context;
    } catch (Exception error) { throw new IllegalArgumentException("Authguard TLS CA file is invalid"); }
  }

  public static final class WorkloadIdentityException extends RuntimeException {
    private final String code;
    private final int status;
    private WorkloadIdentityException(String code, int status) {
      super("Authguard token request failed: " + code + " (HTTP " + status + ")");
      this.code = code; this.status = status;
    }
    public String code() { return code; }
    public int status() { return status; }
  }

  public static final class WorkloadIdentityBuilder {
    private final String endpoint;
    private final String clientId;
    private String keyId;
    private Path privateKeyFile;
    private String scope = "";
    private Duration maxTtl = Duration.ofMinutes(10);
    private Duration timeout = Duration.ofSeconds(10);
    private Path caFile;
    private boolean allowHttp;
    private WorkloadIdentityBuilder(String tokenEndpoint, String clientId) { endpoint = tokenEndpoint; this.clientId = clientId; }
    public WorkloadIdentityBuilder keyId(String value) { keyId = value; return this; }
    public WorkloadIdentityBuilder privateKeyFile(Path value) { privateKeyFile = value; return this; }
    public WorkloadIdentityBuilder scope(String value) { scope = value == null ? "" : value; return this; }
    public WorkloadIdentityBuilder maxCacheTtl(Duration value) { maxTtl = value; return this; }
    public WorkloadIdentityBuilder timeout(Duration value) { timeout = value; return this; }
    public WorkloadIdentityBuilder tlsCaFile(Path value) { caFile = value; return this; }
    public WorkloadIdentityBuilder allowInsecureLoopback(boolean value) { allowHttp = value; return this; }
    public WorkloadIdentityClient build() { return new WorkloadIdentityClient(this); }
  }
}
