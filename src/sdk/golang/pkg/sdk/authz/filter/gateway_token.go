package filter

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"time"
)

var errGatewayToken = errors.New("invalid gateway token or backend audience")

type GatewayTokenVerifier struct {
	key      *rsa.PublicKey
	audience string
}

func NewGatewayTokenVerifierFromEnv(audience string) (*GatewayTokenVerifier, error) {
	encoded := os.Getenv("AUTHGUARD__SDK__AUTHZ__TOKEN_PUBLIC_KEY_BASE64")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || audience == "" {
		return nil, errGatewayToken
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errGatewayToken
	}
	var key *rsa.PublicKey
	if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		key, _ = parsed.(*rsa.PublicKey)
	} else {
		key, _ = x509.ParsePKCS1PublicKey(block.Bytes)
	}
	if key == nil {
		return nil, errGatewayToken
	}
	return NewGatewayTokenVerifier(key, audience)
}

func NewGatewayTokenVerifier(key *rsa.PublicKey, audience string) (*GatewayTokenVerifier, error) {
	if key == nil || audience == "" {
		return nil, errGatewayToken
	}
	return &GatewayTokenVerifier{key: key, audience: audience}, nil
}

func (v *GatewayTokenVerifier) Verify(authorization string) (string, error) {
	if !strings.HasPrefix(authorization, "Bearer ") {
		return "", errGatewayToken
	}
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 {
		return "", errGatewayToken
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errGatewayToken
	}
	var metadata struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(header, &metadata) != nil || metadata.Alg != "RS256" {
		return "", errGatewayToken
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errGatewayToken
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(v.key, crypto.SHA256, digest[:], signature) != nil {
		return "", errGatewayToken
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errGatewayToken
	}
	var claims struct {
		Issuer      string          `json:"iss"`
		Subject     string          `json:"sub"`
		PrincipalID string          `json:"principal_id"`
		Origin      bool            `json:"authguardOrigin"`
		Expires     int64           `json:"exp"`
		Audience    json.RawMessage `json:"aud"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", errGatewayToken
	}
	var one string
	var many []string
	valid := json.Unmarshal(claims.Audience, &one) == nil && one == v.audience
	if json.Unmarshal(claims.Audience, &many) == nil {
		for _, audience := range many {
			valid = valid || audience == v.audience
		}
	}
	if !valid || claims.Issuer != "authguard-authz" || !claims.Origin || claims.PrincipalID == "" || claims.Subject != claims.PrincipalID || claims.Expires <= time.Now().Unix() {
		return "", errGatewayToken
	}
	return claims.PrincipalID, nil
}
