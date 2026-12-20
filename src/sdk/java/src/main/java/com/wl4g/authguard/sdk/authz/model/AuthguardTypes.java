package com.wl4g.authguard.sdk.authz.model;

import com.wl4g.authguard.sdk.authz.util.AuthguardUtils;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

public final class AuthguardTypes {
  public static final int ACCESS_CONTEXT_VERSION = 5;

  private AuthguardTypes() {}

  public record SqlScope(String where, List<String> args) {
    public SqlScope {
      args = List.copyOf(args);
    }

    public static SqlScope denyAll() {
      return new SqlScope("0=1", List.of());
    }

    public static SqlScope allowAll() {
      return new SqlScope("1=1", List.of());
    }
  }

  public record SegmentMap(SegmentKind kind, String value) {
    public enum SegmentKind {
      CONSTANT,
      COLUMN
    }

    public static SegmentMap constant(String value) {
      return new SegmentMap(SegmentKind.CONSTANT, value);
    }

    public static SegmentMap column(String name) {
      return new SegmentMap(SegmentKind.COLUMN, name);
    }
  }

  public record PathMap(PathKind kind, String value) {
    public enum PathKind {
      LITERAL,
      COLUMN,
      REMAINDER_COLUMN
    }

    public static PathMap literal(String value) {
      return new PathMap(PathKind.LITERAL, value);
    }

    public static PathMap column(String name) {
      return new PathMap(PathKind.COLUMN, name);
    }

    public static PathMap remainderColumn(String name) {
      return new PathMap(PathKind.REMAINDER_COLUMN, name);
    }
  }

  public record UrnPattern(
      String partition, String service, String resourceType, List<String> path) {
    public UrnPattern {
      path = List.copyOf(path);
    }
  }

  public record ResourceSqlMapping(
      SegmentMap service, SegmentMap tenant, SegmentMap region, List<PathMap> path) {
    public ResourceSqlMapping {
      path = List.copyOf(path);
    }

    public SqlScope compile(List<String> allow, List<String> deny) {
      return AuthguardUtils.compileScope(this, allow, deny);
    }
  }

  public record ResourceFilter(
      @JsonProperty("selector") String selector,
      @JsonProperty("key_map") Map<String, String> keyMap) {
    public ResourceFilter {
      keyMap = keyMap == null ? Map.of() : Map.copyOf(keyMap);
    }
  }

  public record PolicyAccessRecord(
      @JsonProperty("urn") String urn,
      @JsonProperty("scope") String scope,
      @JsonProperty("method") String method,
      @JsonProperty("resource_filter") ResourceFilter resourceFilter,
      @JsonProperty("path_parameters") Map<String, Integer> pathParameters,
      @JsonProperty("row_constraints") Map<String, String> rowConstraints) {
    public PolicyAccessRecord {
      pathParameters = pathParameters == null ? Map.of() : Map.copyOf(pathParameters);
      rowConstraints = rowConstraints == null ? Map.of() : Map.copyOf(rowConstraints);
    }
  }

  public record AccessGrantSet(
      List<String> allowResourceUrns,
      List<String> denyResourceUrns,
      @JsonProperty("policies") List<PolicyAccessRecord> policies) {
    public AccessGrantSet {
      allowResourceUrns = List.copyOf(allowResourceUrns);
      denyResourceUrns = List.copyOf(denyResourceUrns);
      policies = policies == null ? List.of() : List.copyOf(policies);
    }

    public AccessGrantSet(List<String> allowResourceUrns, List<String> denyResourceUrns) {
      this(allowResourceUrns, denyResourceUrns, List.of());
    }

    public static AccessGrantSet empty() {
      return new AccessGrantSet(List.of(), List.of(), List.of());
    }
  }

  public record RequestAccess(
      String principalId, String action, String resourceUrn, AccessGrantSet grants) {
    public static RequestAccess fromGrants(AccessGrantSet grants) {
      return new RequestAccess("", "", "", grants);
    }
  }

  public record AccessContext(
      @JsonProperty("version") int version,
      @JsonProperty("principal_id") String principalId,
      @JsonProperty("action") String action,
      @JsonProperty("resource_urn") String resourceUrn,
      @JsonProperty("allow_resource_urns") List<String> allowResourceUrns,
      @JsonProperty("deny_resource_urns") List<String> denyResourceUrns,
      @JsonProperty("policies") List<PolicyAccessRecord> policies,
      @JsonProperty("policy_revision") long policyRevision,
      @JsonProperty("issued_at_epoch_seconds") long issuedAtEpochSeconds,
      @JsonProperty("expires_at_epoch_seconds") long expiresAtEpochSeconds) {
    public AccessContext {
      allowResourceUrns = List.copyOf(allowResourceUrns);
      denyResourceUrns = List.copyOf(denyResourceUrns);
      policies = policies == null ? List.of() : List.copyOf(policies);
    }

    public AccessContext(
        int version,
        String principalId,
        String action,
        String resourceUrn,
        List<String> allowResourceUrns,
        List<String> denyResourceUrns,
        long policyRevision,
        long issuedAtEpochSeconds,
        long expiresAtEpochSeconds) {
      this(
          version,
          principalId,
          action,
          resourceUrn,
          allowResourceUrns,
          denyResourceUrns,
          List.of(),
          policyRevision,
          issuedAtEpochSeconds,
          expiresAtEpochSeconds);
    }

    public static AccessContext active(
        String principalId,
        String action,
        String resourceUrn,
        List<String> allowResourceUrns,
        List<String> denyResourceUrns) {
      long now = Instant.now().getEpochSecond();
      return new AccessContext(
          ACCESS_CONTEXT_VERSION,
          principalId,
          action,
          resourceUrn,
          allowResourceUrns,
          denyResourceUrns,
          List.of(),
          1,
          now,
          now + Duration.ofSeconds(30).toSeconds());
    }

    public AccessGrantSet grantSet() {
      return new AccessGrantSet(allowResourceUrns, denyResourceUrns, policies);
    }

    public RequestAccess requestAccess() {
      return new RequestAccess(principalId, action, resourceUrn, grantSet());
    }
  }
}
