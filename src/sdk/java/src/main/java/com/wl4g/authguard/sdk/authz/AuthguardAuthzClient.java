package com.wl4g.authguard.sdk.authz;

import com.wl4g.authguard.sdk.authz.access.AuthguardAccess;
import com.wl4g.authguard.sdk.authz.filter.AuthguardAccessFilter;
import com.wl4g.authguard.sdk.authz.filter.AuthguardAccessInterceptor;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.RequestAccess;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.ResourceSqlMapping;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.SqlScope;
import com.wl4g.authguard.sdk.authz.util.AuthguardUtils;

/** Entry point for trusted request contexts, framework adapters and SQL scopes. */
public final class AuthguardAuthzClient implements AutoCloseable {
  private final AuthguardAccessFilter accessFilter;

  public AuthguardAuthzClient(AuthguardAccess.IAccessContextResolver... resolvers) {
    accessFilter = new AuthguardAccessFilter(resolvers);
  }

  public static AuthguardAuthzClient fromEnv() {
    var header = AuthguardAccess.HeaderAccessContextResolver.fromEnvironment();
    if (AuthguardAccess.isGrpcTargetConfigured()) {
      return new AuthguardAuthzClient(header, AuthguardAccess.GrpcAccessContextResolver.fromEnvironment());
    }
    return new AuthguardAuthzClient(header);
  }

  public AuthguardAccessInterceptor forSpringInterceptor() {
    return new AuthguardAccessInterceptor(accessFilter);
  }

  public AuthguardAccessFilter forAccessFilter() {
    return accessFilter;
  }

  public static SqlScope currentScopeForAction(String action, ResourceSqlMapping mapping) {
    return AuthguardUtils.currentScopeForAction(action, mapping);
  }

  public static SqlScope scopeForAction(RequestAccess access, String action, ResourceSqlMapping mapping) {
    return AuthguardUtils.scopeForAction(access, action, mapping);
  }

  @Override
  public void close() {
    accessFilter.close();
  }
}
