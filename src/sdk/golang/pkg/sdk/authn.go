// Package sdk exposes AuthGuard's workload authentication entry point.
package sdk

import "authguard/sdk/golang/pkg/sdk/authn"

type AuthguardAuthnClient = authn.AuthguardAuthnClient
type AuthguardAuthnOptions = authn.AuthguardAuthnOptions
type AuthguardAuthnError = authn.AuthguardAuthnError

func NewAuthguardAuthnClient(options AuthguardAuthnOptions) (*AuthguardAuthnClient, error) {
	return authn.NewAuthguardAuthnClient(options)
}

func NewAuthguardAuthnClientFromEnv() (*AuthguardAuthnClient, error) {
	return authn.NewAuthguardAuthnClientFromEnv()
}
