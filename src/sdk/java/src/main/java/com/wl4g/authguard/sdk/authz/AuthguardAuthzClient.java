package com.wl4g.authguard.sdk.authz;

import com.wl4g.authguard.sdk.authz.access.AuthguardAccess;
import com.wl4g.authguard.sdk.authz.filter.AuthguardAccessFilter;
import com.wl4g.authguard.sdk.authz.filter.AuthguardGatewayTokenVerifier;
import com.wl4g.authguard.sdk.authz.filter.AuthguardAccessInterceptor;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.RequestAccess;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.ResourceSqlMapping;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.SqlScope;
import com.wl4g.authguard.sdk.authz.util.AuthguardUtils;

/** Entry point for trusted request contexts, framework adapters and SQL scopes. */
public final class AuthguardAuthzClient implements AutoCloseable {
  private final AuthguardAccess.IAccessContextResolver[] resolvers;
  private AuthguardGatewayTokenVerifier gateway;

  public AuthguardAuthzClient(AuthguardAccess.IAccessContextResolver... resolvers) {
    this.resolvers = resolvers;
  }

  public static AuthguardAuthzClient fromEnv() {
    var header = AuthguardAccess.HeaderAccessContextResolver.fromEnvironment();
    if (AuthguardAccess.isGrpcTargetConfigured()) {
      return new AuthguardAuthzClient(header, AuthguardAccess.GrpcAccessContextResolver.fromEnvironment());
    }
    return new AuthguardAuthzClient(header);
  }

  public AuthguardAuthzClient forApplication(String application) {
    gateway = AuthguardGatewayTokenVerifier.fromEnv(application);
    return this;
  }

  public AuthguardAccessInterceptor forSpringInterceptor() {
    return new AuthguardAccessInterceptor(forAccessFilter());
  }

  public AuthguardAccessFilter forAccessFilter() {
    return new AuthguardAccessFilter(gateway, resolvers);
  }

  public static SqlScope currentScopeForAction(String action, ResourceSqlMapping mapping) {
    return AuthguardUtils.currentScopeForAction(action, mapping);
  }

  public static SqlScope scopeForAction(RequestAccess access, String action, ResourceSqlMapping mapping) {
    return AuthguardUtils.scopeForAction(access, action, mapping);
  }

  public static SqlScope currentScopeForTable(
      String action, String table, ResourceSqlMapping mapping) {
    return AuthguardUtils.currentScopeForTable(action, table, mapping);
  }

  public static SqlScope scopeForTable(
      RequestAccess access, String action, String table, ResourceSqlMapping mapping) {
    return AuthguardUtils.scopeForTable(access, action, table, mapping);
  }

  @Override
  public void close() {
    forAccessFilter().close();
  }
}
