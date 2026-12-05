package com.wl4g.authguard.sdk.authn;

import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.Assumptions;
import static org.junit.jupiter.api.Assertions.*;

class AuthnClientTest {
  private HttpServer server;
  private String endpoint;
  private final AtomicInteger requests = new AtomicInteger();
  private volatile String reply = "{\"access_token\":\"token-1\",\"token_type\":\"Bearer\",\"expires_in\":600}";
  private volatile int status = 200;
  private volatile String basic;
  private volatile boolean slowBody;

  @BeforeEach void start(TestInfo test) throws Exception {
    if (test.getTags().contains("e2e")) return;
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/auth/token";
    server.createContext("/auth/token", exchange -> {
      requests.incrementAndGet();
      assertNull(exchange.getRequestHeaders().getFirst("Authorization"));
      String form = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
      assertTrue(form.contains("grant_type=client_credentials"));
      assertTrue(form.contains("client_assertion_type="));
      basic = form;
      exchange.getResponseHeaders().add("Location", "https://example.invalid/steal");
      exchange.sendResponseHeaders(status, 0);
      try (var output = exchange.getResponseBody()) {
        if (slowBody) {
          output.write('{'); output.flush();
          try { Thread.sleep(350); } catch (InterruptedException error) { Thread.currentThread().interrupt(); }
        }
        output.write(reply.getBytes(StandardCharsets.UTF_8));
      } catch (java.io.IOException error) { /* Client timed out and closed its response. */ }
    });
    server.start();
  }

  @AfterEach void stop() { if (server != null) server.stop(0); }
  private WorkloadIdentityClient.WorkloadIdentityBuilder builder() { return WorkloadIdentityClient.builder(endpoint, "workload:中").keyId("primary").privateKeyFile(java.nio.file.Path.of("../testdata/workload-key.pem")).allowInsecureLoopback(true); }

  @Test void singleflightBasicEncodingAndConditionalInvalidation() throws Exception {
    var authnClient = new AuthguardAuthnClient(builder());
    var client = authnClient.forWorkloadIdentity();
    assertSame(client, authnClient.forWorkloadIdentity());
    var pool = Executors.newFixedThreadPool(16);
    try {
      var tasks = new ArrayList<java.util.concurrent.Future<String>>();
      for (int index = 0; index < 32; index++) tasks.add(pool.submit(client::getAccessToken));
      for (var task : tasks) assertEquals("token-1", task.get());
    } finally { pool.shutdownNow(); }
    assertEquals(1, requests.get());
    assertTrue(basic.contains("client_id=workload%3A%E4%B8%AD"));
    assertTrue(basic.contains("client_assertion="));
    client.invalidateAccessToken("token-1");
    reply = "{\"access_token\":\"token-2\",\"token_type\":\"Bearer\",\"expires_in\":600}";
    assertEquals("token-2", client.getAccessToken());
    client.invalidateAccessToken("token-1");
    assertEquals("token-2", client.getAccessToken());
    assertEquals(2, requests.get());
  }

  @Test void failedRefreshNeverReturnsStaleOrLeaksResponse() throws Exception {
    var client = builder().maxCacheTtl(Duration.ofSeconds(1)).build();
    assertEquals("token-1", client.getAccessToken());
    Thread.sleep(1100);
    status = 401;
    reply = "{\"error\":\"invalid_client\",\"error_description\":\"secret:+ 中 token-1\"}";
    for (int index = 0; index < 8; index++) {
      var error = assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class, client::getAccessToken);
      assertEquals("invalid_client", error.code());
      assertFalse(error.getMessage().contains("secret:"));
    }
    assertEquals(2, requests.get());
  }

  @Test void privateKeyFileIsRereadAndMissingSourceFails() throws Exception {
    var file=Files.createTempFile("authguard-sdk-", ".pem");
    byte[] key=Files.readAllBytes(java.nio.file.Path.of("../testdata/workload-key.pem"));
    try {
      Files.write(file,key);
      var client=builder().privateKeyFile(file).build(); client.getAccessToken();
      Files.writeString(file,"invalid private key"); client.invalidateAccessToken(null);
      assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class,client::getAccessToken);
      assertEquals(1,requests.get());
      Files.write(file,key); client.invalidateAccessToken(null); client.getAccessToken();
      Files.delete(file); client.invalidateAccessToken(null);
      assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class,client::getAccessToken);
    } finally { Files.deleteIfExists(file); }
  }

  @Test void malformedResponsesRedirectsAndBoundedStreamDeadline() {
    for (String value : new String[]{"null", "[]", "{}", "{\"access_token\":\"x\",\"token_type\":\"Bearer\",\"expires_in\":true}", "{\"access_token\":\"x\",\"token_type\":\"Bearer\",\"expires_in\":0}", "{\"access_token\":\"x\\nsecret\",\"token_type\":\"Bearer\",\"expires_in\":600}"}) {
      reply = value;
      assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class, new AuthguardAuthnClient(builder()).forWorkloadIdentity()::getAccessToken);
    }
    status = 302;
    assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class, new AuthguardAuthnClient(builder()).forWorkloadIdentity()::getAccessToken);
    status = 200; slowBody = true;
    var client = builder().timeout(Duration.ofMillis(60)).build();
    long started = System.nanoTime();
    assertThrows(WorkloadIdentityClient.WorkloadIdentityException.class, client::getAccessToken);
    assertTrue(System.nanoTime() - started < Duration.ofSeconds(1).toNanos(), "streaming body exceeded the total deadline");
  }

  @Test void configurationRejectsInsecureAndAmbiguousSources() {
    for (String url : new String[]{"http://example.com/auth/token", "https://user:secret@example.com/auth/token", "https://example.com/auth/token#fragment"}) {
      assertThrows(IllegalArgumentException.class, () -> WorkloadIdentityClient.builder(url, "browser").keyId("primary").privateKeyFile(java.nio.file.Path.of("../testdata/workload-key.pem")).allowInsecureLoopback(true).build());
    }
    assertThrows(IllegalArgumentException.class, () -> builder().keyId("").build());
  }

  @Test @Tag("e2e")
  void testAuthguardAuthnClientExample() {
    Assumptions.assumeTrue("true".equals(System.getenv("AUTHGUARD_E2E_SDK_EXAMPLE")), "Invoked by the platform E2E runner");
    var authnClient = AuthguardAuthnClient.fromEnv();
    var client = authnClient.forWorkloadIdentity();
    assertSame(client, authnClient.forWorkloadIdentity());
    var first = client.getAccessToken();
    if (!first.equals(client.getAccessToken())) throw new IllegalStateException("Authguard cache check failed");
    client.invalidateAccessToken(first);
    var next = client.getAccessToken();
    if (first.equals(next)) throw new IllegalStateException("Authguard refresh check failed");
    client.invalidateAccessToken(first);
    if (!next.equals(client.getAccessToken())) throw new IllegalStateException("Authguard conditional invalidation failed");
    System.out.println("AUTHGUARD_SDK_OK java-" + System.getProperty("authguard.example.stack", "jdbc"));
  }
}
