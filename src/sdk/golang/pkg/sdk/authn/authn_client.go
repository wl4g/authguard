// Package authn exposes stateless authentication factories.
package authn

import (
	"errors"

	"authguard/sdk/golang/pkg/sdk/authn/workloadidentity"
)

type authguardAuthnClient struct{}

// AuthguardAuthnClient is a stateless namespace; reuse each returned feature client.
var AuthguardAuthnClient authguardAuthnClient

func (authguardAuthnClient) FromEnv() (*workloadidentity.WorkloadIdentityClient, error) {
	return workloadidentity.NewWorkloadIdentityClientFromEnv()
}

func (authguardAuthnClient) ForWorkloadIdentity(options ...workloadidentity.WorkloadIdentityOptions) (*workloadidentity.WorkloadIdentityClient, error) {
	if len(options) == 0 {
		return AuthguardAuthnClient.FromEnv()
	}
	if len(options) != 1 {
		return nil, errors.New("provide one workload identity configuration")
	}
	return workloadidentity.NewWorkloadIdentityClient(options[0])
}
