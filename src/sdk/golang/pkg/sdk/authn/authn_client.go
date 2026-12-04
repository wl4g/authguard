// Package authn acquires workload bearer tokens from the OIDC server using client credentials.
package authn

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// AuthguardWorkloadSAOptions describes one workload identity. Reuse one client per identity.
type AuthguardWorkloadSAOptions struct {
	TokenEndpoint         string
	ClientID              string
	KeyID                 string
	PrivateKeyFile        string
	Scope                 string
	MaxCacheTTL           time.Duration
	Timeout               time.Duration
	TLSCAFile             string
	AllowInsecureLoopback bool
}

func (options AuthguardWorkloadSAOptions) String() string {
	return "AuthguardWorkloadSAOptions{credentials:<redacted>}"
}
func (options AuthguardWorkloadSAOptions) GoString() string { return options.String() }

// AuthguardWorkloadSAError deliberately excludes response bodies, credentials and tokens.
type AuthguardWorkloadSAError struct {
	Code   string
	Status int
}

func (err AuthguardWorkloadSAError) Error() string {
	return "Authguard token request failed: " + err.Code
}

type AuthguardWorkloadSAClient struct {
	options AuthguardWorkloadSAOptions
	http    *http.Client
	gate    chan struct{}
	token   string
	refresh time.Time
	failure *AuthguardWorkloadSAError
	retry   time.Time
}

var errorCodes = map[string]bool{"invalid_request": true, "invalid_client": true, "invalid_grant": true, "unauthorized_client": true, "unsupported_grant_type": true, "invalid_scope": true, "server_error": true, "temporarily_unavailable": true, "invalid_target": true}

func NewAuthguardWorkloadSAClient(options AuthguardWorkloadSAOptions) (*AuthguardWorkloadSAClient, error) {
	endpoint, err := url.Parse(options.TokenEndpoint)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return nil, errors.New("Authguard token endpoint is invalid")
	}
	host := endpoint.Hostname()
	ip := net.ParseIP(host)
	loopback := host == "localhost" || ip != nil && ip.IsLoopback()
	if endpoint.Scheme != "https" && !(options.AllowInsecureLoopback && endpoint.Scheme == "http" && loopback) {
		return nil, errors.New("Authguard token endpoint requires HTTPS")
	}
	if options.ClientID == "" || strings.TrimSpace(options.ClientID) != options.ClientID || strings.IndexFunc(options.ClientID, unicode.IsControl) >= 0 {
		return nil, errors.New("Authguard client_id must be nonempty and canonical")
	}
	if options.KeyID == "" || len(options.KeyID) > 128 || options.PrivateKeyFile == "" {
		return nil, errors.New("configure Authguard key ID and private key file")
	}
	if options.MaxCacheTTL == 0 {
		options.MaxCacheTTL = 10 * time.Minute
	}
	if options.Timeout == 0 {
		options.Timeout = 10 * time.Second
	}
	if options.MaxCacheTTL < 0 || options.Timeout < 0 {
		return nil, errors.New("Authguard durations must be positive")
	}
	transport := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = defaultTransport.Clone()
	}
	if options.TLSCAFile != "" {
		pem, err := os.ReadFile(options.TLSCAFile)
		if err != nil {
			return nil, errors.New("Authguard TLS CA file could not be read")
		}
		roots, _ := x509.SystemCertPool()
		if roots == nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("Authguard TLS CA file is invalid")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	client := &AuthguardWorkloadSAClient{
		options: options,
		http: &http.Client{Transport: transport, Timeout: options.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		gate: make(chan struct{}, 1),
	}
	client.gate <- struct{}{}
	return client, nil
}

func NewAuthguardWorkloadSAClientFromEnv() (*AuthguardWorkloadSAClient, error) {
	return NewAuthguardWorkloadSAClient(AuthguardWorkloadSAOptions{
		TokenEndpoint: os.Getenv("AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT"), ClientID: os.Getenv("AUTHGUARD__SDK__AUTHN__CLIENT_ID"),
		KeyID: os.Getenv("AUTHGUARD__SDK__AUTHN__KEY_ID"), PrivateKeyFile: os.Getenv("AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE"),
		Scope: os.Getenv("AUTHGUARD__SDK__AUTHN__SCOPE"), TLSCAFile: os.Getenv("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE"),
	})
}

// AccessToken merges concurrent refreshes and never serves an old token after refresh failure.
func (client *AuthguardWorkloadSAClient) AccessToken(ctx context.Context) (string, error) {
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-client.gate:
	}
	defer func() { client.gate <- struct{}{} }()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := time.Now()
	if client.token != "" && now.Before(client.refresh) {
		return client.token, nil
	}
	if client.failure != nil && now.Before(client.retry) {
		return "", *client.failure
	}
	client.token = ""
	client.failure = nil
	token, ttl, err := client.request(ctx)
	if err == nil {
		if ttl > client.options.MaxCacheTTL {
			ttl = client.options.MaxCacheTTL
		}
		expiry := now.Add(ttl)
		if !time.Now().Before(expiry) {
			err = AuthguardWorkloadSAError{Code: "expired_response"}
		} else {
			margin := ttl / 10
			if margin > time.Minute {
				margin = time.Minute
			}
			client.token = token
			client.refresh = expiry.Add(-margin)
			slog.DebugContext(ctx, "authguard.authn.token.succeeded", "event", "authguard.authn.token.succeeded", "outcome", "success", "duration_ms", time.Since(now).Milliseconds())
			return token, nil
		}
	}
	var safe AuthguardWorkloadSAError
	slog.WarnContext(ctx, "authguard.authn.token.failed", "event", "authguard.authn.token.failed", "outcome", "failure", "duration_ms", time.Since(now).Milliseconds())
	if errors.As(err, &safe) && ctx.Err() == nil {
		client.failure = &safe
		client.retry = time.Now().Add(time.Second)
	}
	return "", err
}

// InvalidateAccessToken cannot evict a fresh token because an older request returned 401.
// Pass an empty token to explicitly clear both token and failed-refresh backoff.
func (client *AuthguardWorkloadSAClient) InvalidateAccessToken(used string) {
	<-client.gate
	defer func() { client.gate <- struct{}{} }()
	if used == "" || used == client.token {
		client.token = ""
		client.failure = nil
	}
}

func (client *AuthguardWorkloadSAClient) request(ctx context.Context) (string, time.Duration, error) {
	options := client.options
	file, err := os.Open(options.PrivateKeyFile)
	if err != nil {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	bytes, err := io.ReadAll(io.LimitReader(file, 65_537))
	file.Close()
	if err != nil || len(bytes) > 65_536 {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	block, _ := pem.Decode(bytes)
	if block == nil {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || key.N.BitLen() < 2048 {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	now := time.Now().Unix()
	header, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": options.KeyID})
	claims, _ := json.Marshal(map[string]any{"iss": options.ClientID, "sub": options.ClientID, "aud": options.TokenEndpoint, "iat": now, "exp": now + 60, "jti": base64.RawURLEncoding.EncodeToString(nonce)})
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_credential_source"}
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {options.ClientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {input + "." + base64.RawURLEncoding.EncodeToString(signature)}}
	if options.Scope != "" {
		form.Set("scope", options.Scope)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, options.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_request"}
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, ctx.Err()
		}
		return "", 0, AuthguardWorkloadSAError{Code: "token_transport_error"}
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1_048_577))
	if err != nil || len(body) > 1_048_576 {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_response"}
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	err = json.Unmarshal(body, &payload)
	if response.StatusCode != http.StatusOK {
		code := payload.Error
		if !errorCodes[code] {
			code = "token_endpoint_error"
		}
		return "", 0, AuthguardWorkloadSAError{Code: code, Status: response.StatusCode}
	}
	if err != nil || payload.AccessToken == "" || len(payload.AccessToken) > 262_144 || !strings.EqualFold(payload.TokenType, "Bearer") || payload.ExpiresIn <= 0 || payload.ExpiresIn > int64((1<<63-1)/time.Second) {
		return "", 0, AuthguardWorkloadSAError{Code: "invalid_response"}
	}
	for _, character := range payload.AccessToken {
		if character < 33 || character > 126 {
			return "", 0, AuthguardWorkloadSAError{Code: "invalid_response"}
		}
	}
	return payload.AccessToken, time.Duration(payload.ExpiresIn) * time.Second, nil
}
