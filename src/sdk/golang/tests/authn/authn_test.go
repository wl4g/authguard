package authn_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"authguard/sdk/golang/pkg/sdk/authn"
	"authguard/sdk/golang/pkg/sdk/authn/workloadidentity"
)

func workloadIdentity(options workloadidentity.WorkloadIdentityOptions) (*workloadidentity.WorkloadIdentityClient, error) {
	entry, err := authn.NewAuthguardAuthnClient(options)
	if err != nil {
		return nil, err
	}
	return entry.ForWorkloadIdentity()
}

func serverURL(request *http.Request) string { return "http://" + request.Host }

func TestAuthguardSingleflightEncodingAndConditionalInvalidation(test *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		request.ParseForm()
		if request.Header.Get("Authorization") != "" || request.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			test.Error("wrong client authentication method")
		}
		parts := strings.Split(request.Form.Get("client_assertion"), ".")
		if len(parts) != 3 {
			test.Fatal("invalid signed assertion")
		}
		payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims map[string]any
		json.Unmarshal(payload, &claims)
		if claims["iss"] != "workload:中" || claims["sub"] != "workload:中" || claims["aud"] != serverURL(request) {
			test.Error("assertion binding mismatch")
		}
		fmt.Fprintf(response, `{"access_token":"authguard-token-%d","token_type":"Bearer","expires_in":600}`, count.Add(1))
	}))
	defer server.Close()
	client, err := workloadIdentity(workloadidentity.WorkloadIdentityOptions{TokenEndpoint: server.URL, ClientID: "workload:中", KeyID: "primary", PrivateKeyFile: "../../../testdata/workload-key.pem", AllowInsecureLoopback: true})
	if err != nil {
		test.Fatal(err)
	}
	var wait sync.WaitGroup
	for index := 0; index < 32; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			token, err := client.AccessToken(context.Background())
			if err != nil || token != "authguard-token-1" {
				test.Errorf("token: %q, error: %v", token, err)
			}
		}()
	}
	wait.Wait()
	if count.Load() != 1 {
		test.Fatal("concurrent callers did not share refresh")
	}
	client.InvalidateAccessToken("authguard-token-1")
	token, _ := client.AccessToken(context.Background())
	if token != "authguard-token-2" {
		test.Fatal("did not refresh")
	}
	client.InvalidateAccessToken("authguard-token-1")
	client.AccessToken(context.Background())
	if count.Load() != 2 {
		test.Fatal("late 401 evicted fresh token")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.AccessToken(ctx); err == nil {
		test.Fatal("ignored canceled context")
	}
}

func TestAuthguardRefreshFailureDoesNotReturnStaleToken(test *testing.T) {
	var count atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		if count.Add(1) == 1 {
			fmt.Fprint(response, `{"access_token":"old-token","token_type":"Bearer","expires_in":600}`)
		} else {
			response.WriteHeader(401)
			fmt.Fprint(response, `{"error":"invalid_client","error_description":"secret-value old-token"}`)
		}
	}))
	defer server.Close()
	client, _ := workloadIdentity(workloadidentity.WorkloadIdentityOptions{TokenEndpoint: server.URL, ClientID: "browser", KeyID: "primary", PrivateKeyFile: "../../../testdata/workload-key.pem", AllowInsecureLoopback: true, MaxCacheTTL: time.Second})
	if _, err := client.AccessToken(context.Background()); err != nil {
		test.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	for index := 0; index < 8; index++ {
		token, err := client.AccessToken(context.Background())
		if token != "" || err == nil || strings.Contains(err.Error(), "secret-value") {
			test.Fatal("refresh failure leaked stale token or credentials")
		}
	}
	if count.Load() != 2 {
		test.Fatal("failed refresh cohort was not coalesced")
	}
}

func TestAuthguardPrivateKeyFileAndTLSCA(test *testing.T) {
	var count atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		request.ParseForm()
		if request.Form.Get("scope") != "api" || request.Form.Get("client_assertion") == "" {
			test.Error("missing assertion or scope")
		}
		count.Add(1)
		fmt.Fprint(response, `{"access_token":"token","token_type":"Bearer","expires_in":600}`)
	}))
	defer server.Close()
	directory := test.TempDir()
	file := filepath.Join(directory, "key.pem")
	ca := filepath.Join(directory, "ca.pem")
	key, _ := os.ReadFile("../../../testdata/workload-key.pem")
	os.WriteFile(file, key, 0600)
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600)
	test.Setenv("AUTHGUARD__SDK__AUTHN__TOKEN_ENDPOINT", server.URL)
	test.Setenv("AUTHGUARD__SDK__AUTHN__CLIENT_ID", "browser")
	test.Setenv("AUTHGUARD__SDK__AUTHN__KEY_ID", "primary")
	test.Setenv("AUTHGUARD__SDK__AUTHN__PRIVATE_KEY_FILE", file)
	test.Setenv("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE", ca)
	test.Setenv("AUTHGUARD__SDK__AUTHN__SCOPE", "api")
	entry, err := authn.NewAuthguardAuthnClientFromEnv()
	if err != nil {
		test.Fatal(err)
	}
	client, err := entry.ForWorkloadIdentity()
	if err != nil {
		test.Fatal(err)
	}
	again, err := entry.ForWorkloadIdentity()
	if err != nil || again != client {
		test.Fatal("entry did not reuse its workload feature")
	}
	if _, err = client.AccessToken(context.Background()); err != nil {
		test.Fatal(err)
	}
	os.WriteFile(file, []byte("invalid private key"), 0600)
	client.InvalidateAccessToken("")
	if _, err = client.AccessToken(context.Background()); err == nil || count.Load() != 1 {
		test.Fatal("private key was cached or invalid key reached endpoint")
	}
	os.WriteFile(file, key, 0600)
	client.InvalidateAccessToken("")
	if _, err = client.AccessToken(context.Background()); err != nil {
		test.Fatal(err)
	}
	os.Remove(file)
	client.InvalidateAccessToken("")
	if _, err = client.AccessToken(context.Background()); err == nil {
		test.Fatal("missing private key accepted")
	}
}

func TestAuthguardRejectsMalformedResponsesRedirectsAndTimeouts(test *testing.T) {
	for _, body := range []string{`null`, `[]`, `{}`, `{"access_token":"x","token_type":"Bearer","expires_in":true}`, `{"access_token":"x","token_type":"Bearer","expires_in":0}`, `{"access_token":"x\nsecret","token_type":"Bearer","expires_in":600}`, `{"access_token":"x","token_type":"other","expires_in":600}`} {
		test.Run(body, func(test *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
				fmt.Fprint(response, body)
			}))
			defer server.Close()
			client, _ := workloadIdentity(workloadidentity.WorkloadIdentityOptions{TokenEndpoint: server.URL, ClientID: "browser", KeyID: "primary", PrivateKeyFile: "../../../testdata/workload-key.pem", AllowInsecureLoopback: true})
			if _, err := client.AccessToken(context.Background()); err == nil {
				test.Fatal("accepted malformed token response")
			}
		})
	}
	for _, slow := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
			if slow {
				time.Sleep(80 * time.Millisecond)
			} else {
				response.Header().Set("Location", "https://example.invalid/steal")
				response.WriteHeader(302)
			}
		}))
		client, _ := workloadIdentity(workloadidentity.WorkloadIdentityOptions{TokenEndpoint: server.URL, ClientID: "browser", KeyID: "primary", PrivateKeyFile: "../../../testdata/workload-key.pem", AllowInsecureLoopback: true, Timeout: 15 * time.Millisecond})
		if _, err := client.AccessToken(context.Background()); err == nil {
			test.Fatal("accepted redirect or timeout")
		}
		server.Close()
	}
}

func TestAuthguardRejectsUnsafeConfiguration(test *testing.T) {
	for _, endpoint := range []string{"http://example.com/auth/token", "https://user:secret@example.com/auth/token", "https://example.com/auth/token#fragment"} {
		if _, err := workloadIdentity(workloadidentity.WorkloadIdentityOptions{TokenEndpoint: endpoint, ClientID: "browser", KeyID: "primary", PrivateKeyFile: "../../../testdata/workload-key.pem", AllowInsecureLoopback: true}); err == nil {
			test.Fatal("accepted unsafe endpoint")
		}
	}
}

func TestAuthguardAuthnClientExample(test *testing.T) {
	if os.Getenv("AUTHGUARD_E2E_SDK_EXAMPLE") != "true" {
		test.Skip("Invoked by the platform E2E runner")
	}
	entry, err := authn.NewAuthguardAuthnClientFromEnv()
	if err != nil {
		test.Fatal(err)
	}
	client, err := entry.ForWorkloadIdentity()
	if err != nil {
		test.Fatal(err)
	}
	again, err := entry.ForWorkloadIdentity()
	if err != nil || again != client {
		test.Fatal("entry did not reuse its workload feature")
	}
	ctx := context.Background()
	first, err := client.AccessToken(ctx)
	if err != nil {
		test.Fatal(err)
	}
	cached, err := client.AccessToken(ctx)
	if err != nil || cached != first {
		test.Fatal("Authguard cache check failed")
	}
	client.InvalidateAccessToken(first)
	next, err := client.AccessToken(ctx)
	if err != nil || next == first {
		test.Fatal("Authguard refresh check failed")
	}
	client.InvalidateAccessToken(first)
	cached, err = client.AccessToken(ctx)
	if err != nil || cached != next {
		test.Fatal("Authguard conditional invalidation failed")
	}
	fmt.Println("AUTHGUARD_SDK_OK go")
}
