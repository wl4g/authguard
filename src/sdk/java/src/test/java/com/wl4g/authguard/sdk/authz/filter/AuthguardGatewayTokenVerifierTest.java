package com.wl4g.authguard.sdk.authz.filter;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wl4g.authguard.sdk.authz.access.AuthguardAccess;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.AccessContext;
import com.wl4g.authguard.sdk.authz.util.AuthguardUtils;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuthguardGatewayTokenVerifierTest {
  private record Fixture(JsonNode vectors, AuthguardGatewayTokenVerifier verifier) {}

  private Fixture fixture() throws Exception {
    var vectors = new ObjectMapper().readTree(Files.readString(Path.of("../testdata/gateway-token-cases.json")));
    String pem = new String(Base64.getDecoder().decode(vectors.get("public_key_base64").asText()), StandardCharsets.UTF_8);
    byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[^-]+-----", ""));
    var key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    return new Fixture(vectors, new AuthguardGatewayTokenVerifier(key, vectors.get("audience").asText()));
  }

  @Test
  void validatesSignedTokensAgainstSharedReceiverAndIdentityCases() throws Exception {
    var fixture = fixture();
    for (var sample : fixture.vectors().get("cases")) {
      String name = sample.get("name").asText();
      String token = sample.get("authorization").asText();
      if (sample.get("principal_id").isNull()) {
        assertThrows(SecurityException.class, () -> fixture.verifier().verify(token), name);
      } else {
        assertEquals(sample.get("principal_id").asText(), fixture.verifier().verify(token), name);
      }
    }
  }

  @Test
  void gatewayTokenCannotReuseAnotherPrincipalScope() throws Exception {
    var fixture = fixture();
    String key = "test-access-context-hmac-key-32-bytes-minimum";
    long now = Instant.now().getEpochSecond();
    var context = new AccessContext(com.wl4g.authguard.sdk.authz.model.AuthguardTypes.ACCESS_CONTEXT_VERSION, "revenue-analyst", "job.read", "urn:iam:default:jobs:job:job/example", List.of("urn:iam:default:jobs:job:job/*"), List.of(), 1, now, now + 30);
    String encoded = AuthguardUtils.signAccessContext(context, key);
    var guard = new AuthguardAccessFilter(fixture.verifier(), new AuthguardAccess.HeaderAccessContextResolver(key));
    for (var sample : fixture.vectors().get("cases")) {
      String name = sample.get("name").asText();
      if (!name.equals("matching_receiver") && !name.equals("another_principal")) continue;
      var headers = Map.of("authorization", sample.get("authorization").asText(), AuthguardUtils.ACCESS_CONTEXT_HEADER, encoded);
      if (name.equals("matching_receiver")) {
        try (var scope = guard.enter(headers::get)) {
          assertEquals("revenue-analyst", scope.requestAccess().principalId());
        }
      } else {
        assertThrows(SecurityException.class, () -> guard.enter(headers::get));
        assertTrue(AuthguardAccess.ContextHolder.getAccess().isEmpty());
      }
    }
  }
}
