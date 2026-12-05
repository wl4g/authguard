// Package authn exposes the authentication entry point.
package authn

import (
	"errors"

	"authguard/sdk/golang/pkg/sdk/authn/workloadidentity"
)

type AuthguardAuthnClient struct {
	workloadIdentity *workloadidentity.WorkloadIdentityClient
}

func NewAuthguardAuthnClient(options workloadidentity.WorkloadIdentityOptions) (*AuthguardAuthnClient, error) {
	identity, err := workloadidentity.NewWorkloadIdentityClient(options)
	if err != nil {
		return nil, err
	}
	return &AuthguardAuthnClient{workloadIdentity: identity}, nil
}

func NewAuthguardAuthnClientFromEnv() (*AuthguardAuthnClient, error) {
	identity, err := workloadidentity.NewWorkloadIdentityClientFromEnv()
	if err != nil {
		return nil, err
	}
	return &AuthguardAuthnClient{workloadIdentity: identity}, nil
}

func (client *AuthguardAuthnClient) ForWorkloadIdentity(options ...workloadidentity.WorkloadIdentityOptions) (*workloadidentity.WorkloadIdentityClient, error) {
	if len(options) == 0 {
		return client.workloadIdentity, nil
	}
	if len(options) != 1 {
		return nil, errors.New("provide one workload identity configuration")
	}
	return workloadidentity.NewWorkloadIdentityClient(options[0])
}
