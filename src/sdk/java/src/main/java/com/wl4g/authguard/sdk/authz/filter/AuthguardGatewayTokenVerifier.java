package com.wl4g.authguard.sdk.authz.filter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;

/** Validates the gateway's request token and its intended backend receiver. */
public final class AuthguardGatewayTokenVerifier {
  private static final ObjectMapper JSON = new ObjectMapper();
  private final PublicKey key;
  private final String audience;

  public AuthguardGatewayTokenVerifier(PublicKey key, String audience) {
    this.key = key;
    this.audience = audience;
  }

  public static AuthguardGatewayTokenVerifier fromEnv(String audience) {
    String encoded = System.getenv().getOrDefault("AUTHGUARD__SDK__AUTHZ__TOKEN_PUBLIC_KEY_BASE64", "");
    try {
      if (audience.isEmpty()) throw new IllegalArgumentException("backend audience is required");
      String pem = new String(Base64.getDecoder().decode(encoded), StandardCharsets.UTF_8);
      boolean pkcs1 = pem.contains("BEGIN RSA PUBLIC KEY");
      byte[] der = Base64.getMimeDecoder().decode(pem.replaceAll("-----[^-]+-----", ""));
      var factory = KeyFactory.getInstance("RSA");
      PublicKey key;
      if (pkcs1) {
        var sequence = ByteBuffer.wrap(element(ByteBuffer.wrap(der), 0x30));
        key = factory.generatePublic(new RSAPublicKeySpec(
            new BigInteger(1, element(sequence, 0x02)), new BigInteger(1, element(sequence, 0x02))));
      } else {
        key = factory.generatePublic(new X509EncodedKeySpec(der));
      }
      return new AuthguardGatewayTokenVerifier(key, audience);
    } catch (Exception failure) {
      throw new IllegalArgumentException("invalid gateway verification configuration", failure);
    }
  }

  private static byte[] element(ByteBuffer input, int tag) {
    if (Byte.toUnsignedInt(input.get()) != tag) throw new IllegalArgumentException("invalid RSA key");
    int length = Byte.toUnsignedInt(input.get());
    if (length > 127) {
      int bytes = length & 127;
      if (bytes == 0 || bytes > 4) throw new IllegalArgumentException("invalid DER length");
      length = 0;
      for (int i = 0; i < bytes; i++) length = Math.addExact(Math.multiplyExact(length, 256), Byte.toUnsignedInt(input.get()));
    }
    if (length > input.remaining()) throw new IllegalArgumentException("truncated RSA key");
    byte[] result = new byte[length]; input.get(result); return result;
  }

  public String verify(String authorization) {
    try {
      if (authorization == null || !authorization.startsWith("Bearer ")) throw new SecurityException();
      String[] parts = authorization.substring(7).split("\\.", -1);
      if (parts.length != 3) throw new SecurityException();
      var decoder = Base64.getUrlDecoder();
      if (!"RS256".equals(JSON.readTree(decoder.decode(parts[0])).path("alg").asText())) throw new SecurityException();
      var signature = Signature.getInstance("SHA256withRSA");
      signature.initVerify(key); signature.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
      if (!signature.verify(decoder.decode(parts[2]))) throw new SecurityException();
      JsonNode claims = JSON.readTree(decoder.decode(parts[1]));
      JsonNode aud = claims.path("aud");
      boolean receiver = aud.isTextual() && audience.equals(aud.asText());
      if (aud.isArray()) for (JsonNode value : aud) receiver |= value.isTextual() && audience.equals(value.asText());
      JsonNode principal = claims.path("principal_id");
      if (!receiver || !"authguard-authz".equals(claims.path("iss").asText())
          || !claims.path("authguardOrigin").isBoolean() || !claims.path("authguardOrigin").booleanValue()
          || !principal.isTextual() || principal.asText().isEmpty()
          || !claims.path("sub").isTextual() || !principal.asText().equals(claims.path("sub").asText())
          || !claims.path("exp").isIntegralNumber() || claims.path("exp").asLong() <= Instant.now().getEpochSecond()) throw new SecurityException();
      return principal.asText();
    } catch (Exception failure) {
      throw new SecurityException("invalid gateway token or backend audience", failure);
    }
  }
}
