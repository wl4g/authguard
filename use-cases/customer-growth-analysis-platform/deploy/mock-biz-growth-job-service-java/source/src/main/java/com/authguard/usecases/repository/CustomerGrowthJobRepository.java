package com.authguard.usecases.repository;

import com.authguard.usecases.entity.CustomerGrowthJobEntity;
import com.authguard.usecases.entity.CustomerGrowthJobEntity.CustomerGrowthJobQueryCriteria;
import com.wl4g.authguard.sdk.authz.model.AuthguardTypes.SqlScope;
import java.util.List;
import java.util.Optional;

public interface CustomerGrowthJobRepository {
  CustomerGrowthJobEntity create(CustomerGrowthJobEntity job);
  Optional<CustomerGrowthJobEntity> findByIdVisible(SqlScope scope, Long id);
  CustomerGrowthJobEntity updateVisible(SqlScope scope, CustomerGrowthJobEntity job);
  void deleteByIdVisible(SqlScope scope, Long id);
  boolean isCandidateVisible(SqlScope scope, CustomerGrowthJobEntity job);
  List<CustomerGrowthJobEntity> findVisibleJobs(SqlScope scope, CustomerGrowthJobQueryCriteria criteria);
}
