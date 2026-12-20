package util

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"authguard/sdk/golang/pkg/sdk/authz/model"
)

const AccessContextHeader = "x-authguard-context"
const ScopeTokenHeader = "x-authguard-scope-token"
const RequestIDHeader = "x-request-id"
const signedContextPrefix = "agctx1"
const minSigningKeyBytes = 32

var configuredLogger atomic.Pointer[slog.Logger]
var telemetryObserver struct {
	sync.RWMutex
	observe func(context.Context, string, map[string]any)
}

// ConfigureTelemetryObserver installs an application-owned bridge for OTel
// counters/histograms/spans. The adapter never initializes a global exporter.
func ConfigureTelemetryObserver(observer func(context.Context, string, map[string]any)) {
	telemetryObserver.Lock()
	defer telemetryObserver.Unlock()
	telemetryObserver.observe = observer
}

// ConfigureLogger installs an application-owned structured logger. Passing nil disables logging.
func ConfigureLogger(logger *slog.Logger) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	configuredLogger.Store(logger)
}

// ResetLogger restores delegation to slog.Default.
func ResetLogger() {
	configuredLogger.Store(nil)
}

// LogDebug emits a structured adapter event without serializing request credentials.
func LogDebug(ctx context.Context, event string, args ...any) {
	adapterLogger().DebugContext(ctx, event, append([]any{"event", event}, args...)...)
	observeTelemetry(ctx, event, args)
}

// LogWarn emits a structured infrastructure-failure event.
func LogWarn(ctx context.Context, event string, args ...any) {
	adapterLogger().WarnContext(ctx, event, append([]any{"event", event}, args...)...)
	observeTelemetry(ctx, event, args)
}

func observeTelemetry(ctx context.Context, event string, args []any) {
	telemetryObserver.RLock()
	observer := telemetryObserver.observe
	telemetryObserver.RUnlock()
	if observer == nil {
		return
	}
	fields := make(map[string]any, len(args)/2)
	for index := 0; index+1 < len(args); index += 2 {
		fields[fmt.Sprint(args[index])] = args[index+1]
	}
	func() {
		defer func() { _ = recover() }()
		observer(ctx, event, fields)
	}()
}

// ErrorCategory returns a stable type name and never includes an error message.
func ErrorCategory(err error) string {
	if err == nil {
		return "unknown"
	}
	for errors.Unwrap(err) != nil {
		err = errors.Unwrap(err)
	}
	errorType := reflect.TypeOf(err)
	for errorType.Kind() == reflect.Pointer {
		errorType = errorType.Elem()
	}
	if errorType.Name() == "" {
		return "error"
	}
	return errorType.Name()
}

// SafeLogString bounds identifiers and removes control characters before logging.
func SafeLogString(value string) string {
	const maxRunes = 128
	var result strings.Builder
	for _, character := range value {
		if result.Len() >= maxRunes {
			break
		}
		if character < 0x20 || character == 0x7f {
			result.WriteByte('_')
		} else {
			result.WriteRune(character)
		}
	}
	return result.String()
}

func adapterLogger() *slog.Logger {
	if logger := configuredLogger.Load(); logger != nil {
		return logger
	}
	return slog.Default()
}

func EncodeAccessContext(accessContext model.AccessContext) (string, error) {
	if err := ValidateAccessContext(accessContext, uint64(time.Now().Unix())); err != nil {
		return "", err
	}
	payload, err := json.Marshal(accessContext)
	if err != nil {
		return "", fmt.Errorf("encode access context: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(payload), nil
}

func DecodeAccessContext(encoded string) (model.AccessContext, error) {
	started := time.Now()
	accessContext, err := decodeAccessContext(encoded)
	if err != nil {
		LogDebug(context.Background(), "authguard.access_context.decode.failed",
			"error_category", ErrorCategory(err), "duration_ms", time.Since(started).Milliseconds())
		return model.AccessContext{}, err
	}
	LogDebug(context.Background(), "authguard.access_context.decode.succeeded",
		"principal_id", SafeLogString(accessContext.PrincipalID),
		"action", SafeLogString(accessContext.Action),
		"allow_count", len(accessContext.AllowResourceURNs),
		"deny_count", len(accessContext.DenyResourceURNs),
		"policy_revision", accessContext.PolicyRevision,
		"duration_ms", time.Since(started).Milliseconds())
	return accessContext, nil
}

func decodeAccessContext(encoded string) (model.AccessContext, error) {
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return model.AccessContext{}, fmt.Errorf("decode access context base64url: %w", err)
	}
	var accessContext model.AccessContext
	if err := json.Unmarshal(payload, &accessContext); err != nil {
		return model.AccessContext{}, fmt.Errorf("decode access context json: %w", err)
	}
	if err := ValidateAccessContext(accessContext, uint64(time.Now().Unix())); err != nil {
		return model.AccessContext{}, err
	}
	return accessContext, nil
}

func SignAccessContext(accessContext model.AccessContext, signingKey string) (string, error) {
	encoded, err := EncodeAccessContext(accessContext)
	if err != nil {
		return "", err
	}
	return SignEncodedAccessContext(encoded, signingKey)
}

func SignEncodedAccessContext(encoded string, signingKey string) (string, error) {
	if len([]byte(signingKey)) < minSigningKeyBytes {
		return "", fmt.Errorf("access context signing key must contain at least %d bytes", minSigningKeyBytes)
	}
	signingInput := signedContextPrefix + "." + encoded
	mac := hmac.New(sha256.New, []byte(signingKey))
	_, _ = mac.Write([]byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

func VerifySignedAccessContext(signedContext string, signingKey string) (model.AccessContext, error) {
	started := time.Now()
	contextValue, err := verifySignedAccessContext(signedContext, signingKey)
	if err != nil {
		LogDebug(context.Background(), "authguard.access_context.verify.failed",
			"error_category", ErrorCategory(err), "duration_ms", time.Since(started).Milliseconds())
		return model.AccessContext{}, err
	}
	LogDebug(context.Background(), "authguard.access_context.verify.succeeded",
		"principal_id", SafeLogString(contextValue.PrincipalID),
		"action", SafeLogString(contextValue.Action),
		"allow_count", len(contextValue.AllowResourceURNs),
		"deny_count", len(contextValue.DenyResourceURNs),
		"duration_ms", time.Since(started).Milliseconds())
	return contextValue, nil
}

func verifySignedAccessContext(signedContext string, signingKey string) (model.AccessContext, error) {
	if len([]byte(signingKey)) < minSigningKeyBytes {
		return model.AccessContext{}, fmt.Errorf("access context signing key must contain at least %d bytes", minSigningKeyBytes)
	}
	parts := strings.Split(signedContext, ".")
	if len(parts) != 3 || parts[0] != signedContextPrefix || parts[1] == "" || parts[2] == "" {
		return model.AccessContext{}, errors.New("invalid signed access context format")
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return model.AccessContext{}, errors.New("invalid signed access context format")
	}
	signingInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte(signingKey))
	_, _ = mac.Write([]byte(signingInput))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return model.AccessContext{}, errors.New("invalid signed access context signature")
	}
	return decodeAccessContext(parts[1])
}

func ValidateAccessContext(accessContext model.AccessContext, now uint64) error {
	if accessContext.Version != model.AccessContextVersion {
		return fmt.Errorf("unsupported access context version: %d", accessContext.Version)
	}
	if accessContext.PrincipalID == "" || accessContext.Action == "" || accessContext.ResourceURN == "" {
		return fmt.Errorf("access context principal_id, action, and resource_urn are required")
	}
	if accessContext.ExpiresAtEpochSec <= accessContext.IssuedAtEpochSec {
		return fmt.Errorf("access context expiry must be later than issue time")
	}
	if accessContext.IssuedAtEpochSec > now+30 {
		return fmt.Errorf("access context issue time is in the future")
	}
	if accessContext.ExpiresAtEpochSec <= now {
		return fmt.Errorf("access context has expired")
	}
	return nil
}

func ParseURNPattern(raw string) (model.URNPattern, error) {
	parts := strings.SplitN(raw, ":", 6)
	if len(parts) != 6 || parts[0] != "urn" || parts[1] != "iam" || parts[5] == "" || strings.Contains(parts[5], ":") {
		return model.URNPattern{}, fmt.Errorf("invalid authguard urn: %s", raw)
	}
	for _, segment := range parts[2:5] {
		if segment == "" || strings.Contains(segment, "*") && segment != "*" {
			return model.URNPattern{}, fmt.Errorf("invalid authguard urn segment in %s", raw)
		}
	}
	path := strings.Split(parts[5], "/")
	parameters := map[string]bool{}
	for i, seg := range path {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "%\\?#:") ||
			strings.ContainsFunc(seg, func(r rune) bool { return r <= ' ' || r == 0x7f }) {
			return model.URNPattern{}, fmt.Errorf("non-canonical resource path segment in %s", raw)
		}
		if seg == "**" && i != len(path)-1 {
			return model.URNPattern{}, fmt.Errorf("** is only allowed as the final path segment")
		}
		if strings.Contains(seg, "*") && seg != "*" && seg != "**" {
			return model.URNPattern{}, fmt.Errorf("partial wildcard is not supported: %s", seg)
		}
		if strings.ContainsAny(seg, "{}") {
			if !pathParameter(seg) || parameters[seg] {
				return model.URNPattern{}, fmt.Errorf("invalid or duplicate path parameter: %s", seg)
			}
			parameters[seg] = true
		}
	}
	return model.URNPattern{
		Partition:    parts[2],
		Service:      parts[3],
		ResourceType: parts[4],
		Path:         path,
	}, nil
}

func CompileScope(mapping model.ResourceSQLMapping, allow []string, deny []string) (model.SqlScope, error) {
	return observeScopeCompilation(len(allow), len(deny), func() (model.SqlScope, error) {
		return compileScope(mapping, allow, deny)
	})
}

func observeScopeCompilation(allowCount, denyCount int, compile func() (model.SqlScope, error)) (model.SqlScope, error) {
	started := time.Now()
	LogDebug(context.Background(), "authguard.sql_scope.compile.started",
		"allow_count", allowCount, "deny_count", denyCount)
	scope, err := compile()
	if err != nil {
		LogDebug(context.Background(), "authguard.sql_scope.compile.failed",
			"allow_count", allowCount, "deny_count", denyCount,
			"error_category", ErrorCategory(err), "duration_ms", time.Since(started).Milliseconds())
		return model.SqlScope{}, err
	}
	LogDebug(context.Background(), "authguard.sql_scope.compile.succeeded",
		"allow_count", allowCount, "deny_count", denyCount,
		"scope_kind", scopeKind(scope), "parameter_count", len(scope.Args),
		"duration_ms", time.Since(started).Milliseconds())
	return scope, nil
}

func compileScope(mapping model.ResourceSQLMapping, allow []string, deny []string) (model.SqlScope, error) {
	allowScopes := make([]model.SqlScope, 0, len(allow))
	for _, raw := range allow {
		pattern, err := ParseURNPattern(raw)
		if err != nil {
			return model.SqlScope{}, err
		}
		scope, ok, err := compilePattern(mapping, pattern)
		if err != nil {
			return model.SqlScope{}, err
		}
		if ok {
			allowScopes = append(allowScopes, scope)
		}
	}
	if len(allowScopes) == 0 {
		return model.SqlScope{Where: "0=1", Args: []any{}}, nil
	}

	scope := orScopes(allowScopes)
	for _, raw := range deny {
		pattern, err := ParseURNPattern(raw)
		if err != nil {
			return model.SqlScope{}, err
		}
		denyScope, ok, err := compilePattern(mapping, pattern)
		if err != nil {
			return model.SqlScope{}, err
		}
		if !ok {
			continue
		}
		if denyScope.Where == "1=1" {
			return model.SqlScope{Where: "0=1", Args: []any{}}, nil
		}
		scope.Where = "(" + scope.Where + ") AND NOT (" + denyScope.Where + ")"
		scope.Args = append(scope.Args, denyScope.Args...)
	}
	return scope, nil
}

func scopeKind(scope model.SqlScope) string {
	switch scope.Where {
	case "0=1":
		return "deny_all"
	case "1=1":
		return "allow_all"
	default:
		return "filtered"
	}
}

func compilePattern(mapping model.ResourceSQLMapping, pattern model.URNPattern) (model.SqlScope, bool, error) {
	clauses := make([]string, 0, len(mapping.Path)+4)
	args := make([]any, 0, len(mapping.Path)+4)
	if !compileSegment(mapping.Service, pattern.Service, &clauses, &args) {
		return model.SqlScope{}, false, nil
	}
	ok, err := compilePath(mapping.Path, pattern.Path, &clauses, &args)
	if err != nil || !ok {
		return model.SqlScope{}, false, err
	}
	return scopeFrom(clauses, args), true, nil
}

func compileSegment(mapping model.SegmentMap, pattern string, clauses *[]string, args *[]any) bool {
	if pattern == "*" {
		return true
	}
	if mapping.Kind == model.SegmentConstant {
		return mapping.Value == pattern
	}
	*clauses = append(*clauses, mapping.Value+" = ?")
	*args = append(*args, pattern)
	return true
}

func compilePath(mappingPath []model.PathMap, pattern []string, clauses *[]string, args *[]any) (bool, error) {
	pidx := 0
	for _, mapping := range mappingPath {
		if pidx < len(pattern) && pattern[pidx] == "**" {
			return true, nil
		}
		switch mapping.Kind {
		case model.PathLiteral:
			if pidx >= len(pattern) {
				return false, nil
			}
			segment := pattern[pidx]
			if !singlePathWildcard(segment) && segment != mapping.Value {
				return false, nil
			}
			pidx++
		case model.PathColumn:
			if pidx >= len(pattern) {
				return false, nil
			}
			segment := pattern[pidx]
			if !singlePathWildcard(segment) {
				*clauses = append(*clauses, mapping.Value+" = ?")
				*args = append(*args, segment)
			}
			pidx++
		case model.PathRemainderColumn:
			if err := compileRemainder(mapping.Value, pattern[pidx:], clauses, args); err != nil {
				return false, err
			}
			pidx = len(pattern)
		}
	}
	return pidx == len(pattern) || (pidx+1 == len(pattern) && pattern[pidx] == "**"), nil
}

func compileRemainder(column string, remaining []string, clauses *[]string, args *[]any) error {
	if len(remaining) == 0 || len(remaining) == 1 && remaining[0] == "**" {
		return nil
	}
	for _, segment := range remaining {
		if singlePathWildcard(segment) {
			return fmt.Errorf("wildcard inside a remainder column is not SQL-pushdown safe")
		}
	}
	if remaining[len(remaining)-1] == "**" {
		prefix := strings.Join(remaining[:len(remaining)-1], "/")
		if prefix != "" {
			*clauses = append(*clauses, "("+column+" = ? OR "+column+" LIKE ?)")
			*args = append(*args, prefix, prefix+"/%")
		}
		return nil
	}
	*clauses = append(*clauses, column+" = ?")
	*args = append(*args, strings.Join(remaining, "/"))
	return nil
}

func scopeFrom(clauses []string, args []any) model.SqlScope {
	if len(clauses) == 0 {
		return model.SqlScope{Where: "1=1", Args: args}
	}
	return model.SqlScope{Where: strings.Join(clauses, " AND "), Args: args}
}

func orScopes(scopes []model.SqlScope) model.SqlScope {
	if len(scopes) == 1 {
		return scopes[0]
	}
	for _, scope := range scopes {
		if scope.Where == "1=1" {
			return model.SqlScope{Where: "1=1"}
		}
	}
	parts := make([]string, 0, len(scopes))
	args := make([]any, 0)
	for _, scope := range scopes {
		parts = append(parts, "("+scope.Where+")")
		args = append(args, scope.Args...)
	}
	return model.SqlScope{Where: strings.Join(parts, " OR "), Args: args}
}

// CompilePolicyScope compiles granted policy records into a parameterized
// SQL scope for table. Each record applies only to its declared table (or the
// default final path segment); path pairs map to field = value and wildcards
// contribute no predicate.
func CompilePolicyScope(records []model.PolicyAccessRecord, table string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	return observeScopeCompilation(len(records), 0, func() (model.SqlScope, error) {
		return compilePolicyScope(records, table, mapping)
	})
}

func compilePolicyScope(records []model.PolicyAccessRecord, table string, mapping model.ResourceSQLMapping) (model.SqlScope, error) {
	if !validSQLIdentifier(table) {
		return model.SqlScope{}, fmt.Errorf("unsafe SQL table identifier: %s", table)
	}
	scopes := make([]model.SqlScope, 0, len(records))
	for _, record := range records {
		pattern, err := ParseURNPattern(record.URN)
		if err != nil {
			return model.SqlScope{}, err
		}
		target := pattern.ResourceType
		if record.ResourceFilter != nil && record.ResourceFilter.Selector != "" {
			target = record.ResourceFilter.Selector
		}
		if target != table {
			continue
		}
		clauses := make([]string, 0, len(pattern.Path)+4)
		args := make([]any, 0, len(pattern.Path)+4)
		if !compileSegment(mapping.Service, pattern.Service, &clauses, &args) {
			continue
		}
		if tenant, ok := record.RowConstraints["tenant_id"]; ok && !compileSegment(mapping.Tenant, tenant, &clauses, &args) {
			continue
		}
		if region, ok := record.RowConstraints["region"]; ok && !compileSegment(mapping.Region, region, &clauses, &args) {
			continue
		}
		if project, ok := record.RowConstraints["project_id"]; ok {
			if err := appendPolicyPathFilter(mapping.Path, "project_id", project, &clauses, &args); err != nil {
				return model.SqlScope{}, err
			}
		}
		if filter := record.ResourceFilter; filter != nil && len(record.PathParameters) != 0 {
			keys := make([]string, 0, len(filter.KeyMap))
			for parameter := range filter.KeyMap {
				keys = append(keys, parameter)
			}
			sort.Strings(keys)
			for _, parameter := range keys {
				position, exists := record.PathParameters[parameter]
				if !exists || position < 0 || position >= len(pattern.Path) || pattern.Path[position] == "**" {
					return model.SqlScope{}, fmt.Errorf("invalid position for path parameter: %s", parameter)
				}
				if err := appendPolicyPathFilter(mapping.Path, filter.KeyMap[parameter], pattern.Path[position], &clauses, &args); err != nil {
					return model.SqlScope{}, err
				}
			}
			scopes = append(scopes, scopeFrom(clauses, args))
			continue
		}
		step := 2
		mappedFields := map[string]bool{}
		if record.ResourceFilter != nil {
			step = 1
		}
		for index := 0; index+1 < len(pattern.Path); index += step {
			field, value := pattern.Path[index], pattern.Path[index+1]
			if field == "*" || field == "**" {
				continue
			}
			column := field
			if record.ResourceFilter != nil {
				mapped, exists := record.ResourceFilter.KeyMap[field]
				if !exists {
					continue
				}
				if mappedFields[field] {
					return model.SqlScope{}, fmt.Errorf("ambiguous resource mapping: %s", record.URN)
				}
				mappedFields[field] = true
				column = mapped
			}
			if err := appendPolicyPathFilter(mapping.Path, column, value, &clauses, &args); err != nil {
				return model.SqlScope{}, err
			}
		}
		if record.ResourceFilter != nil && len(mappedFields) != len(record.ResourceFilter.KeyMap) {
			continue
		}
		if len(clauses) == 0 {
			scopes = append(scopes, model.SqlScope{Where: "1=1", Args: []any{}})
		} else {
			scopes = append(scopes, model.SqlScope{Where: strings.Join(clauses, " AND "), Args: args})
		}
	}
	if len(scopes) == 0 {
		return model.SqlScope{Where: "0=1", Args: []any{}}, nil
	}
	scope := scopes[0]
	for _, other := range scopes[1:] {
		if scope.Where == "1=1" || other.Where == "1=1" {
			scope = model.SqlScope{Where: "1=1", Args: []any{}}
			break
		}
		scope.Where = "(" + scope.Where + ") OR (" + other.Where + ")"
		scope.Args = append(scope.Args, other.Args...)
	}
	return scope, nil
}

func appendPolicyPathFilter(mapping []model.PathMap, field, value string, clauses *[]string, args *[]any) error {
	for index, segment := range mapping {
		if segment.Kind != model.PathColumn {
			continue
		}
		matchesLiteral := index > 0 && mapping[index-1].Kind == model.PathLiteral && mapping[index-1].Value == field
		if segment.Value != field && !matchesLiteral {
			continue
		}
		if !validSQLIdentifier(segment.Value) {
			break
		}
		if !singlePathWildcard(value) && value != "**" {
			*clauses = append(*clauses, segment.Value+" = ?")
			*args = append(*args, value)
		}
		return nil
	}
	return fmt.Errorf("unmapped SQL field: %s", field)
}

func pathParameter(segment string) bool {
	return len(segment) > 2 && segment[0] == '{' && segment[len(segment)-1] == '}' &&
		validSQLIdentifier(segment[1:len(segment)-1])
}

func singlePathWildcard(segment string) bool {
	return segment == "*" || pathParameter(segment)
}

func validSQLIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for index, character := range value {
		letter := character == '_' || character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'
		if index == 0 && !letter || index > 0 && !letter && !digit {
			return false
		}
	}
	return true
}
