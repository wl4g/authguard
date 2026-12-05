package com.wl4g.authguard.sdk.authn;

/** Unified entry point for authentication features. */
public final class AuthnClient {
  private final WorkloadIdentityClient workloadIdentity;

  public AuthnClient(WorkloadIdentityClient workloadIdentity) {
    this.workloadIdentity = workloadIdentity;
  }

  public static AuthnClient fromEnvironment() {
    return new AuthnClient(WorkloadIdentityClient.fromEnvironment());
  }

  public WorkloadIdentityClient workloadIdentity() {
    return workloadIdentity;
  }
}
