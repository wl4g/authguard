package job

import (
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/notification"
	"context"
	"log/slog"
)

type CustomerGrowthAnalysisJob struct {
	notification *notification.NotificationClient
}

func NewCustomerGrowthAnalysisJob(client *notification.NotificationClient) *CustomerGrowthAnalysisJob {
	return &CustomerGrowthAnalysisJob{notification: client}
}

func (job *CustomerGrowthAnalysisJob) Execute(ctx context.Context, jobRunID string) (map[string]any, error) {
	result := map[string]any{"jobRunId": jobRunID, "growthRate": 0.25, "component": "go-sqlx"}
	slog.Info("customer_growth.analysis.completed", "job_run_id", jobRunID, "growth_rate", 0.25)
	return job.notification.Send(ctx, result)
}
