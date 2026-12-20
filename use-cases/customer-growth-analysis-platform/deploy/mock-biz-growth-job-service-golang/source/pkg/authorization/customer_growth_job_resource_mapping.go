package authorization

import "authguard/sdk/golang/pkg/sdk/authz/model"

const (
	ActionCreate = "customer-growth.job.create"
	ActionRead   = "customer-growth.job.read"
	ActionList   = "customer-growth.job.list"
	ActionUpdate = "customer-growth.job.update"
	ActionDelete = "customer-growth.job.delete"
)

func CustomerGrowthJobResourceMapping() model.ResourceSQLMapping {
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
