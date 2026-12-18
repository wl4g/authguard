package service

import (
	"context"

	"authguard/sdk/golang/pkg/sdk/authz"
	"authguard/sdk/golang/pkg/sdk/authz/model"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/authorization"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/dto"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/entity"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/repository"
)

type CustomerGrowthJobService struct {
	repository *repository.CustomerGrowthJobRepository
	authz      *authz.AuthguardAuthzClient
}

func NewCustomerGrowthJobService(repository *repository.CustomerGrowthJobRepository, authzClient *authz.AuthguardAuthzClient) *CustomerGrowthJobService {
	return &CustomerGrowthJobService{repository: repository, authz: authzClient}
}

func (s *CustomerGrowthJobService) CreateJob(ctx context.Context, request dto.CreateCustomerGrowthJobRequest) (dto.CustomerGrowthJobDTO, error) {
	scope, err := s.scopeForAction(ctx, authorization.ActionCreate)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	entity := toEntity(request)
	visible, err := s.repository.IsCandidateVisible(scope, entity)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	if !visible {
		return dto.CustomerGrowthJobDTO{}, repository.ErrCustomerGrowthJobNotFound
	}
	job, err := s.repository.Create(entity)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	return toDTO(job), nil
}

func (s *CustomerGrowthJobService) GetJob(ctx context.Context, id int64) (dto.CustomerGrowthJobDTO, bool, error) {
	scope, err := s.scopeForAction(ctx, authorization.ActionRead)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, false, err
	}
	job, ok, err := s.repository.FindByIDVisible(scope, id)
	if err != nil || !ok {
		return dto.CustomerGrowthJobDTO{}, ok, err
	}
	return toDTO(job), true, nil
}

func (s *CustomerGrowthJobService) UpdateJob(ctx context.Context, id int64, request dto.UpdateCustomerGrowthJobRequest) (dto.CustomerGrowthJobDTO, error) {
	scope, err := s.scopeForAction(ctx, authorization.ActionUpdate)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	job, ok, err := s.repository.FindByIDVisible(scope, id)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	if !ok {
		return dto.CustomerGrowthJobDTO{}, repository.ErrCustomerGrowthJobNotFound
	}
	job.DisplayName = request.DisplayName
	job.Status = request.Status
	job.OwnerUserID = request.OwnerUserID
	updated, err := s.repository.UpdateVisible(scope, job)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	return toDTO(updated), nil
}

func (s *CustomerGrowthJobService) DeleteJob(ctx context.Context, id int64) error {
	scope, err := s.scopeForAction(ctx, authorization.ActionDelete)
	if err != nil {
		return err
	}
	return s.repository.DeleteByIDVisible(scope, id)
}

func (s *CustomerGrowthJobService) ScopedJob(ctx context.Context, method, workspace, project, job string) (dto.CustomerGrowthJobDTO, error) {
	action := map[string]string{"GET": authorization.ActionList, "HEAD": authorization.ActionList,
		"PUT": authorization.ActionUpdate, "DELETE": authorization.ActionDelete}[method]
	scope, err := s.scopeForAction(ctx, action)
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	rows, err := s.repository.FindVisibleJobs(scope, entity.CustomerGrowthJobQueryCriteria{
		WorkspaceID: workspace, ProjectID: project, JobID: job,
	})
	if err != nil {
		return dto.CustomerGrowthJobDTO{}, err
	}
	if len(rows) != 1 {
		return dto.CustomerGrowthJobDTO{}, repository.ErrCustomerGrowthJobNotFound
	}
	return toDTO(rows[0]), nil
}

func (s *CustomerGrowthJobService) ListVisibleJobs(ctx context.Context, request dto.CustomerGrowthJobSearchRequest) ([]dto.CustomerGrowthJobDTO, error) {
	scope, err := s.scopeForAction(ctx, authorization.ActionList)
	if err != nil {
		return nil, err
	}
	criteria := entity.CustomerGrowthJobQueryCriteria{
		WorkspaceID: request.WorkspaceID,
		ProjectID:   request.ProjectID,
		Status:      request.Status,
		OwnerUserID: request.OwnerUserID,
	}
	entities, err := s.repository.FindVisibleJobs(scope, criteria)
	if err != nil {
		return nil, err
	}
	return toDTOs(entities), nil
}

func (s *CustomerGrowthJobService) scopeForAction(ctx context.Context, action string) (model.SqlScope, error) {
	return s.authz.CurrentScopeForTable(ctx, action, "jobs", authorization.CustomerGrowthJobResourceMapping())
}

func toEntity(request dto.CreateCustomerGrowthJobRequest) entity.CustomerGrowthJobEntity {
	return entity.CustomerGrowthJobEntity{
		ID:          request.ID,
		Region:      request.Region,
		TenantID:    request.TenantID,
		WorkspaceID: request.WorkspaceID,
		ProjectID:   request.ProjectID,
		JobID:       request.JobID,
		DisplayName: request.DisplayName,
		Status:      request.Status,
		OwnerUserID: request.OwnerUserID,
	}
}

func toDTOs(entities []entity.CustomerGrowthJobEntity) []dto.CustomerGrowthJobDTO {
	jobs := make([]dto.CustomerGrowthJobDTO, 0, len(entities))
	for _, job := range entities {
		jobs = append(jobs, toDTO(job))
	}
	return jobs
}

func toDTO(job entity.CustomerGrowthJobEntity) dto.CustomerGrowthJobDTO {
	return dto.CustomerGrowthJobDTO{
		ID:          job.ID,
		Region:      job.Region,
		TenantID:    job.TenantID,
		WorkspaceID: job.WorkspaceID,
		ProjectID:   job.ProjectID,
		JobID:       job.JobID,
		DisplayName: job.DisplayName,
		Status:      job.Status,
		OwnerUserID: job.OwnerUserID,
	}
}
