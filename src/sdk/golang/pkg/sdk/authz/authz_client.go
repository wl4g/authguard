package authz

import (
	"context"
	"errors"
	"os"
	"strings"

	"authguard/sdk/golang/pkg/sdk/authz/access"
	"authguard/sdk/golang/pkg/sdk/authz/filter"
	"authguard/sdk/golang/pkg/sdk/authz/model"
)

type AuthguardAuthzClient struct {
	gateway   *filter.GatewayTokenVerifier
	resolvers []access.IAccessContextResolver
}

func NewAuthguardAuthzClient(resolvers ...access.IAccessContextResolver) *AuthguardAuthzClient {
	return &AuthguardAuthzClient{resolvers: resolvers}
}

func NewAuthguardAuthzClientFromEnv() (*AuthguardAuthzClient, error) {
	header, err := access.NewHeaderAccessContextResolverFromEnv()
	if err != nil {
		return nil, err
	}
	resolvers := []access.IAccessContextResolver{header}
	if strings.TrimSpace(os.Getenv(access.GRPCTargetEnv)) != "" {
		grpc, err := access.NewGRPCAccessContextResolverFromEnv()
		if err != nil {
			return nil, err
		}
		resolvers = append(resolvers, grpc)
	}
	return NewAuthguardAuthzClient(resolvers...), nil
}

func (client *AuthguardAuthzClient) ForApplication(application string) (*AuthguardAuthzClient, error) {
	gateway, err := filter.NewGatewayTokenVerifierFromEnv(application)
	if err != nil {
		return nil, err
	}
	client.gateway = gateway
	return client, nil
}

func (client *AuthguardAuthzClient) ForHTTPMiddleware() filter.AccessMiddleware {
	return filter.AccessMiddleware{AccessFilter: client.ForAccessFilter()}
}

func (client *AuthguardAuthzClient) ForAccessFilter() filter.AccessFilter {
	result := filter.NewAccessFilter(client.resolvers...)
	result.GatewayVerifier = client.gateway
	return result
}

func (client *AuthguardAuthzClient) CurrentScopeForAction(ctx context.Context, action string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	return access.CurrentScopeForAction(ctx, action, mapping)
}

func (client *AuthguardAuthzClient) CurrentScopeForTable(ctx context.Context, action, table string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	return access.CurrentScopeForTable(ctx, action, table, mapping)
}

func (client *AuthguardAuthzClient) ScopeForTable(request model.RequestAccess, action, table string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	return access.ScopeForTable(request, action, table, mapping)
}

func (client *AuthguardAuthzClient) ScopeForAction(request model.RequestAccess, action string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	return access.ScopeForAction(request, action, mapping)
}

func (client *AuthguardAuthzClient) Close() error {
	var result error
	for _, resolver := range client.resolvers {
		if closer, ok := resolver.(interface{ Close() error }); ok {
			result = errors.Join(result, closer.Close())
		}
	}
	return result
}
