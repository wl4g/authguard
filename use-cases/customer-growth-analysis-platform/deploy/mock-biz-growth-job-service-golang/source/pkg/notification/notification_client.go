package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"authguard/sdk/golang/pkg/sdk/authn"
	"authguard/sdk/golang/pkg/sdk/authn/workloadidentity"
)

type NotificationClient struct {
	authn    *workloadidentity.WorkloadIdentityClient
	http     *http.Client
	endpoint string
}

func NewNotificationClient() (*NotificationClient, error) {
	entry, err := authn.NewAuthguardAuthnClientFromEnv()
	if err != nil {
		return nil, err
	}
	client, err := entry.ForWorkloadIdentity()
	if err != nil {
		return nil, err
	}
	ca, err := os.ReadFile(os.Getenv("AUTHGUARD__SDK__AUTHN__TLS_CA_FILE"))
	if err != nil {
		return nil, err
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("invalid notification CA")
	}
	return &NotificationClient{authn: client, endpoint: os.Getenv("NOTIFICATION_URL"), http: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (client *NotificationClient) Send(ctx context.Context, result map[string]any) (map[string]any, error) {
	token, err := client.authn.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, client.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := client.http.Do(request)
	if err != nil {
		return nil, fmt.Errorf("notification transport failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		return nil, fmt.Errorf("notification rejected: HTTP %d", response.StatusCode)
	}
	var receipt map[string]any
	err = json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&receipt)
	return receipt, err
}
