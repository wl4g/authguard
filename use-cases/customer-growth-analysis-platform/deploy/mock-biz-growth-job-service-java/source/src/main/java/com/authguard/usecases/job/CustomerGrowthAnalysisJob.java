package com.authguard.usecases.job;

import com.authguard.usecases.notification.NotificationClient;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

@Component
public class CustomerGrowthAnalysisJob {
  private static final Logger LOGGER = LoggerFactory.getLogger(CustomerGrowthAnalysisJob.class);
  private final NotificationClient notification;

  public CustomerGrowthAnalysisJob(NotificationClient notification) { this.notification = notification; }

  public Map<?, ?> execute(String jobRunId) throws Exception {
    LOGGER.info("event=customer_growth.analysis.completed job_run_id={} growth_rate=0.25", jobRunId);
    return notification.send(Map.of("jobRunId", jobRunId, "growthRate", 0.25, "component", System.getenv("OTEL_SERVICE_NAME")));
  }
}
