package filter_test

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"

	"authguard/sdk/golang/pkg/sdk/authz/access"
	"authguard/sdk/golang/pkg/sdk/authz/filter"
	"authguard/sdk/golang/pkg/sdk/authz/util"
)

type gatewayVectors struct {
	PublicKey string `json:"public_key_base64"`
	Audience  string `json:"audience"`
	Cases     []struct {
		Name          string  `json:"name"`
		Authorization string  `json:"authorization"`
		Principal     *string `json:"principal_id"`
	} `json:"cases"`
}

func gatewayFixture(t *testing.T) (gatewayVectors, *filter.GatewayTokenVerifier) {
	t.Helper()
	raw, err := os.ReadFile("../../../../testdata/gateway-token-cases.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors gatewayVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	encoded, err := base64.StdEncoding.DecodeString(vectors.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(encoded)
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := filter.NewGatewayTokenVerifier(parsed.(*rsa.PublicKey), vectors.Audience)
	if err != nil {
		t.Fatal(err)
	}
	return vectors, verifier
}

func TestGatewayTokenReceiverAndIdentityVectors(t *testing.T) {
	vectors, verifier := gatewayFixture(t)
	for _, sample := range vectors.Cases {
		t.Run(sample.Name, func(t *testing.T) {
			principal, err := verifier.Verify(sample.Authorization)
			if sample.Principal == nil {
				if err == nil {
					t.Fatal("invalid token accepted")
				}
			} else if err != nil || principal != *sample.Principal {
				t.Fatalf("principal=%q err=%v", principal, err)
			}
		})
	}
}

func TestGatewayTokenCannotReuseAnotherPrincipalScope(t *testing.T) {
	vectors, verifier := gatewayFixture(t)
	guard := filter.NewAccessFilter(directResolver(t))
	guard.GatewayVerifier = verifier
	encoded := mustSign(t, sampleAccessContext())
	for _, sample := range vectors.Cases {
		if sample.Name != "matching_receiver" && sample.Name != "another_principal" {
			continue
		}
		t.Run(sample.Name, func(t *testing.T) {
			headers := map[string]string{"authorization": sample.Authorization, util.AccessContextHeader: encoded}
			ctx, authenticated, err := guard.Enter(context.Background(), filter.HeaderFunc(func(name string) string { return headers[name] }))
			if sample.Name == "matching_receiver" {
				assertAuthenticated(t, ctx, authenticated, err)
			} else {
				if err == nil || authenticated {
					t.Fatal("cross-Principal scope accepted")
				}
				if _, ok := access.RequestAccess(ctx); ok {
					t.Fatal("rejected scope leaked request access")
				}
			}
		})
	}
}
