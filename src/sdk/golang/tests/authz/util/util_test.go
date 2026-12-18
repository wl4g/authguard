package util_test

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"authguard/sdk/golang/pkg/sdk/authz/model"
	"authguard/sdk/golang/pkg/sdk/authz/util"
)

const exactJob = "urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/daily-churn-risk-score"
const jobWildcard = "urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/*"

func TestCompilesExactJobResourceToSQLScope(t *testing.T) {
	scope, err := util.CompileScope(customerGrowthJobMapping(), []string{exactJob}, nil)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ? AND job_id = ?",
		[]any{"example-corp", "global", "customer-insights", "retention-analytics", "daily-churn-risk-score"},
	)
}

func TestCompilesSingleSegmentJobWildcardWithoutJobPredicate(t *testing.T) {
	scope, err := util.CompileScope(customerGrowthJobMapping(), []string{jobWildcard}, nil)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ?",
		[]any{"example-corp", "global", "customer-insights", "retention-analytics"},
	)
}

func TestCombinesMultipleAllowScopesBeforeExplicitDeny(t *testing.T) {
	scope, err := util.CompileScope(
		customerGrowthJobMapping(),
		[]string{
			jobWildcard,
			"urn:iam:global:customer-growth:global:example-corp:workspace/campaign-analytics/project/campaign-attribution/job/daily-channel-attribution",
		},
		[]string{"urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/vip-retention-risk-audit"},
	)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"((tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ?) OR "+
			"(tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ? AND job_id = ?)) "+
			"AND NOT (tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ? AND job_id = ?)",
		[]any{
			"example-corp", "global", "customer-insights", "retention-analytics",
			"example-corp", "global", "campaign-analytics", "campaign-attribution", "daily-channel-attribution",
			"example-corp", "global", "customer-insights", "retention-analytics", "vip-retention-risk-audit",
		},
	)
}

func TestReturnsDenyAllWhenAllowListIsEmpty(t *testing.T) {
	scope, err := util.CompileScope(
		customerGrowthJobMapping(),
		nil,
		[]string{"urn:iam:global:customer-growth:global:example-corp:**"},
	)
	assertNoError(t, err)
	assertScope(t, scope, "0=1", nil)
}

func TestCompilesObjectKeyGlobstarToBoundarySafePrefix(t *testing.T) {
	scope, err := util.CompileScope(
		objectMapping(),
		[]string{"urn:iam:global:object-store:us-west-2:example-corp:bucket/audit-exports/object/2026/08/**"},
		nil,
	)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"account_id = ? AND region = ? AND bucket = ? AND (object_key = ? OR object_key LIKE ?)",
		[]any{"example-corp", "us-west-2", "audit-exports", "2026/08", "2026/08/%"},
	)
}

func TestRejectsSingleSegmentWildcardInsideRemainderColumn(t *testing.T) {
	_, err := util.CompileScope(
		objectMapping(),
		[]string{"urn:iam:global:object-store:us-west-2:example-corp:bucket/audit-exports/object/*/report.json"},
		nil,
	)
	if err == nil {
		t.Fatal("expected wildcard inside remainder column to fail")
	}
}

func TestAccessContextCodecRoundTrips(t *testing.T) {
	expected := sampleAccessContext()

	encoded, err := util.EncodeAccessContext(expected)
	assertNoError(t, err)
	actual, err := util.DecodeAccessContext(encoded)
	assertNoError(t, err)

	if !reflect.DeepEqual(expected, actual) {
		t.Fatalf("access context mismatch:\nwant: %#v\n got: %#v", expected, actual)
	}
}

func TestAccessContextCodecEmitsV3CanonicalFields(t *testing.T) {
	encoded, err := util.EncodeAccessContext(sampleAccessContext())
	assertNoError(t, err)
	payload := decodeEncodedPayload(t, encoded)

	if payload["version"] != float64(model.AccessContextVersion) {
		t.Fatalf("unexpected access context version: %#v", payload["version"])
	}
	if payload["principal_id"] != "revenue-analyst" || payload["policy_revision"] != float64(1) {
		t.Fatalf("canonical identity/revision fields missing: %#v", payload)
	}
	if _, exists := payload["subject_id"]; exists {
		t.Fatal("encoder must not emit noncanonical subject_id")
	}
	if _, exists := payload["policy_version"]; exists {
		t.Fatal("encoder must not emit noncanonical policy_version")
	}
}

func TestAccessContextCodecRejectsNoncanonicalFieldNames(t *testing.T) {
	encoded, err := util.EncodeAccessContext(sampleAccessContext())
	assertNoError(t, err)
	payload := decodeEncodedPayload(t, encoded)
	payload["subject_id"] = payload["principal_id"]
	delete(payload, "principal_id")
	payload["policy_version"] = payload["policy_revision"]
	delete(payload, "policy_revision")
	noncanonicalJSON, err := json.Marshal(payload)
	assertNoError(t, err)

	if _, err := util.DecodeAccessContext(base64.RawURLEncoding.EncodeToString(noncanonicalJSON)); err == nil {
		t.Fatal("noncanonical access context fields must be rejected")
	}
}

func TestParsesDescriptiveResourceURNComponents(t *testing.T) {
	pattern, err := util.ParseURNPattern(exactJob)
	assertNoError(t, err)

	if pattern.Partition != "global" || pattern.Region != "global" ||
		pattern.Service != "customer-growth" || pattern.Project != "example-corp" {
		t.Fatalf("unexpected URN components: %#v", pattern)
	}
	expectedPath := []string{
		"workspace", "customer-insights", "project", "retention-analytics", "job", "daily-churn-risk-score",
	}
	if !reflect.DeepEqual(pattern.Path, expectedPath) {
		t.Fatalf("path mismatch: want=%#v got=%#v", expectedPath, pattern.Path)
	}
}

func TestRejectsLegacyServiceFirstURNOrder(t *testing.T) {
	assertParseFails(t, "urn:iam:customer-growth:example-corp:global:workspace/customer-insights/job/1")
}

func TestRejectsNonIamUrnNamespace(t *testing.T) {
	assertParseFails(t, "urn:other:prod:customer-growth:global:example-corp:workspace/customer-insights")
}

func TestRejectsURNWithoutResourcePath(t *testing.T) {
	assertParseFails(t, "urn:iam:global:customer-growth:global:example-corp:")
}

func TestRejectsEmptyResourcePathSegment(t *testing.T) {
	assertParseFails(t, "urn:iam:global:customer-growth:global:example-corp:workspace//project/retention-analytics")
}

func TestRejectsPartialSegmentWildcard(t *testing.T) {
	assertParseFails(t, "urn:iam:global:customer-growth:global:example-corp:workspace/revenue-*/project/retention-analytics")
}

func TestRejectsNonTerminalGlobstar(t *testing.T) {
	assertParseFails(t, "urn:iam:global:customer-growth:global:example-corp:workspace/**/job/daily-churn-risk-score")
}

func TestIgnoresAllowForDifferentService(t *testing.T) {
	scope, err := util.CompileScope(
		customerGrowthJobMapping(),
		[]string{"urn:iam:global:billing:global:example-corp:workspace/customer-insights/project/retention-analytics/job/daily-churn-risk-score"},
		nil,
	)
	assertNoError(t, err)
	assertScope(t, scope, "0=1", nil)
}

func TestIgnoresDenyForDifferentService(t *testing.T) {
	scope, err := util.CompileScope(
		customerGrowthJobMapping(),
		[]string{exactJob},
		[]string{"urn:iam:global:billing:global:example-corp:**"},
	)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ? AND job_id = ?",
		[]any{"example-corp", "global", "customer-insights", "retention-analytics", "daily-churn-risk-score"},
	)
}

func TestCompilesAllSegmentWildcardsToAllowAll(t *testing.T) {
	scope, err := util.CompileScope(customerGrowthJobMapping(), []string{"urn:iam:global:*:*:*:**"}, nil)
	assertNoError(t, err)
	assertScope(t, scope, "1=1", nil)
}

func TestGlobalDenyWildcardCollapsesScopeToDenyAll(t *testing.T) {
	scope, err := util.CompileScope(
		customerGrowthJobMapping(),
		[]string{exactJob},
		[]string{"urn:iam:global:*:*:*:**"},
	)
	assertNoError(t, err)
	assertScope(t, scope, "0=1", nil)
}

func TestCompilesExactObjectKeyIntoSingleEquality(t *testing.T) {
	scope, err := util.CompileScope(
		objectMapping(),
		[]string{"urn:iam:global:object-store:us-west-2:example-corp:bucket/audit-exports/object/2026/08/report.json"},
		nil,
	)
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"account_id = ? AND region = ? AND bucket = ? AND object_key = ?",
		[]any{"example-corp", "us-west-2", "audit-exports", "2026/08/report.json"},
	)
}

func sampleAccessContext() model.AccessContext {
	return model.NewAccessContext(
		"revenue-analyst",
		"customer-growth.job.read",
		exactJob,
		[]string{jobWildcard},
		[]string{
			"urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/vip-retention-risk-audit",
		},
		1,
		30*time.Second,
	)
}

func customerGrowthJobMapping() model.ResourceSQLMapping {
	return model.ResourceSQLMapping{
		Service: model.ConstSegment("customer-growth"),
		Tenant:  model.ColumnSegment("tenant_id"),
		Region:  model.ColumnSegment("region"),
		Path: []model.PathMap{
			model.LiteralPath("workspace"),
			model.ColumnPath("workspace_id"),
			model.LiteralPath("project"),
			model.ColumnPath("project_id"),
			model.LiteralPath("job"),
			model.ColumnPath("job_id"),
		},
	}
}

func objectMapping() model.ResourceSQLMapping {
	return model.ResourceSQLMapping{
		Service: model.ConstSegment("object-store"),
		Tenant:  model.ColumnSegment("account_id"),
		Region:  model.ColumnSegment("region"),
		Path: []model.PathMap{
			model.LiteralPath("bucket"),
			model.ColumnPath("bucket"),
			model.LiteralPath("object"),
			model.RemainderColumnPath("object_key"),
		},
	}
}

func assertParseFails(t *testing.T, urn string) {
	t.Helper()
	if _, err := util.ParseURNPattern(urn); err == nil {
		t.Fatalf("expected URN to be rejected: %s", urn)
	}
}

func assertNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func assertScope(t *testing.T, scope model.SqlScope, where string, args []any) {
	t.Helper()
	if scope.Where != where {
		t.Fatalf("where mismatch:\nwant: %s\n got: %s", where, scope.Where)
	}
	if args == nil {
		args = []any{}
	}
	if !reflect.DeepEqual(scope.Args, args) {
		t.Fatalf("args mismatch:\nwant: %#v\n got: %#v", args, scope.Args)
	}
}

func decodeEncodedPayload(t *testing.T, encoded string) map[string]any {
	t.Helper()
	payloadJSON, err := base64.RawURLEncoding.DecodeString(encoded)
	assertNoError(t, err)
	var payload map[string]any
	assertNoError(t, json.Unmarshal(payloadJSON, &payload))
	return payload
}

func TestCompilesEntitlementRecordsIntoParameterizedRowFilters(t *testing.T) {
	records := []model.EntitlementAccessRecord{{
		URN:   "urn:iam:global:customer-growth:global:example-corp:workspace/customer-insights/project/retention-analytics/job/*",
		Scope: "job.get",
		ResourceFilter: &model.ResourceFilter{
			Table: "jobs",
			FieldMap: map[string]string{
				"workspace": "workspace_id",
				"project":   "project_id",
				"job":       "job_id",
			},
		},
	}}
	scope, err := util.CompileEntitlementScope(records, "jobs", customerGrowthJobMapping())
	assertNoError(t, err)
	assertScope(
		t,
		scope,
		"tenant_id = ? AND region = ? AND workspace_id = ? AND project_id = ?",
		[]any{"example-corp", "global", "customer-insights", "retention-analytics"},
	)

	scope, err = util.CompileEntitlementScope(records, "runs", customerGrowthJobMapping())
	assertNoError(t, err)
	if scope.Where != "0=1" {
		t.Fatalf("wrong-table scope: %#v", scope)
	}

	unsafe := []model.EntitlementAccessRecord{{
		URN:   "urn:iam:global:customer-growth:global:example-corp:job/1",
		Scope: "job.unsafe",
		ResourceFilter: &model.ResourceFilter{
			Table:    "jobs",
			FieldMap: map[string]string{"job": "job_id = 'x'"},
		},
	}}
	if _, err := util.CompileEntitlementScope(unsafe, "jobs", customerGrowthJobMapping()); err == nil {
		t.Fatal("unsafe column identifier must be rejected")
	}
}
