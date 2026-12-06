package com.wl4g.authguard.sdk.authn;

import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient;
import com.wl4g.authguard.sdk.authn.workloadidentity.WorkloadIdentityClient.WorkloadIdentityBuilder;

/** Authentication entry point; feature clients own their token caches. */
public final class AuthguardAuthnClient {
  private final WorkloadIdentityClient workloadIdentity;

  public AuthguardAuthnClient(WorkloadIdentityBuilder options) {
    this(options.build());
  }

  private AuthguardAuthnClient(WorkloadIdentityClient workloadIdentity) {
    this.workloadIdentity = workloadIdentity;
  }

  public static AuthguardAuthnClient fromEnv() {
    return new AuthguardAuthnClient(WorkloadIdentityClient.fromEnv());
  }

  public WorkloadIdentityClient forWorkloadIdentity() {
    return workloadIdentity;
  }

  public WorkloadIdentityClient forWorkloadIdentity(WorkloadIdentityBuilder options) {
    return options.build();
  }
}
