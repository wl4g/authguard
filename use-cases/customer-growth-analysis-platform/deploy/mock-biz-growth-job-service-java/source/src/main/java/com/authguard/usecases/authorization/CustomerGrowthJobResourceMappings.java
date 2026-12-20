package com.authguard.usecases.authorization;

import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.PathMap;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.ResourceSqlMapping;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.SegmentMap;
import java.util.List;

public final class CustomerGrowthJobResourceMappings {
  public static final String ACTION_CREATE = "customer-growth.job.create";
  public static final String ACTION_READ = "customer-growth.job.read";
  public static final String ACTION_LIST = "customer-growth.job.list";
  public static final String ACTION_UPDATE = "customer-growth.job.update";
  public static final String ACTION_DELETE = "customer-growth.job.delete";

  private CustomerGrowthJobResourceMappings() {}

  public static ResourceSqlMapping customerGrowthJob() {
    return new ResourceSqlMapping(
        SegmentMap.constant("customer-growth"),
        SegmentMap.column("tenant_id"),
        SegmentMap.column("region"),
        List.of(
            PathMap.literal("workspace"),
            PathMap.column("workspace_id"),
            PathMap.literal("project"),
            PathMap.column("project_id"),
            PathMap.literal("job"),
            PathMap.column("job_id")));
  }
}
