package com.wl4g.authguard.sdk.authn;

import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient;
import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient.WorkloadIdentityBuilder;

/** Stateless factories; reuse each returned feature client for its token cache. */
public final class AuthguardAuthnClient {
  private AuthguardAuthnClient() {}

  public static WorkloadIdentityClient fromEnv() {
    return WorkloadIdentityClient.fromEnv();
  }

  public static WorkloadIdentityClient forWorkloadIdentity() {
    return fromEnv();
  }

  public static WorkloadIdentityClient forWorkloadIdentity(WorkloadIdentityBuilder options) {
    return options.build();
  }
}
