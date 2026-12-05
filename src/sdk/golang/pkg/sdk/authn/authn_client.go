// Package authn exposes authentication clients through one entry point.
package authn

// AuthnClient owns the authentication features for one configured identity.
type AuthnClient struct {
	WorkloadIdentity *WorkloadIdentityClient
}

func NewAuthnClient(workloadIdentity *WorkloadIdentityClient) *AuthnClient {
	return &AuthnClient{WorkloadIdentity: workloadIdentity}
}

func NewAuthnClientFromEnv() (*AuthnClient, error) {
	workloadIdentity, err := NewWorkloadIdentityClientFromEnv()
	if err != nil {
		return nil, err
	}
	return NewAuthnClient(workloadIdentity), nil
}
