use crate::notification::NotificationClient;
use serde_json::{json, Value};

#[derive(Clone)]
pub struct CustomerGrowthAnalysisJob {
    notification: NotificationClient,
}

impl CustomerGrowthAnalysisJob {
    #[must_use]
    pub fn new(notification: NotificationClient) -> Self {
        Self { notification }
    }

    /// Simulates customer growth analysis and delivers its result.
    ///
    /// # Errors
    /// Returns token acquisition or notification delivery failures.
    pub async fn execute(&self, job_run_id: &str) -> anyhow::Result<Value> {
        tracing::info!(
            event = "customer_growth.analysis.completed",
            job_run_id,
            growth_rate = 0.25
        );
        self.notification
            .send(json!({"jobRunId": job_run_id, "growthRate": 0.25, "component": "rust-sqlx"}))
            .await
    }
}
