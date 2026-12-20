package com.authguard.usecases.controller;

import com.authguard.usecases.authorization.CustomerGrowthJobResourceMappings;
import com.authguard.usecases.dto.CustomerGrowthJobDto;
import com.authguard.usecases.dto.CustomerGrowthJobSearchRequest;
import com.authguard.usecases.dto.CreateCustomerGrowthJobRequest;
import com.authguard.usecases.dto.UpdateCustomerGrowthJobRequest;
import com.authguard.usecases.job.CustomerGrowthAnalysisJob;
import java.util.Map;
import com.authguard.usecases.service.CustomerGrowthJobService;
import java.util.List;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/customer-growth")
public class CustomerGrowthJobController {
  private final CustomerGrowthJobService service;

  private final CustomerGrowthAnalysisJob analysis;

  public CustomerGrowthJobController(CustomerGrowthJobService service, CustomerGrowthAnalysisJob analysis) {
    this.analysis = analysis;
    this.service = service;
  }

  @PostMapping("/jobs/analysis/execute")
  public Map<?, ?> executeAnalysis(@RequestBody Map<String, String> request) throws Exception {
    String jobRunId = request.get("jobRunId");
    if (jobRunId == null || jobRunId.isBlank()) throw new IllegalArgumentException("jobRunId is required");
    return analysis.execute(jobRunId);
  }

  @PostMapping("/workspace/{workspace}/project/{project}/jobs")
  public CustomerGrowthJobDto createJob(
      @PathVariable("workspace") String workspace,
      @PathVariable("project") String project,
      @RequestBody CreateCustomerGrowthJobRequest request) {
    if (!workspace.equals(request.workspaceId()) || !project.equals(request.projectId())) {
      throw new ResponseStatusException(HttpStatus.FORBIDDEN, "job scope must match the request path");
    }
    if (request.jobId() == null || !request.jobId().matches("[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}")) {
      throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "job_id must be a valid path key");
    }
    return service.createJob(request);
  }

  @GetMapping("/jobs/{id}")
  public ResponseEntity<CustomerGrowthJobDto> getJob(@PathVariable("id") Long id) {
    return service.getJob(id).map(ResponseEntity::ok).orElseGet(() -> ResponseEntity.notFound().build());
  }

  @GetMapping("/workspace/{workspace}/project/{project}/jobs/{job}")
  public ResponseEntity<CustomerGrowthJobDto> getScopedJob(
      @PathVariable("workspace") String workspace, @PathVariable("project") String project,
      @PathVariable("job") String job) {
    return service.scopedJob(CustomerGrowthJobResourceMappings.ACTION_LIST, workspace, project, job)
        .map(ResponseEntity::ok).orElseGet(() -> ResponseEntity.notFound().build());
  }

  @PutMapping("/workspace/{workspace}/project/{project}/jobs/{job}")
  public ResponseEntity<CustomerGrowthJobDto> updateJob(
      @PathVariable("workspace") String workspace, @PathVariable("project") String project,
      @PathVariable("job") String job, @RequestBody UpdateCustomerGrowthJobRequest request) {
    return service.scopedJob(CustomerGrowthJobResourceMappings.ACTION_UPDATE, workspace, project, job)
        .map(existing -> ResponseEntity.ok(service.updateJob(existing.id(), request)))
        .orElseGet(() -> ResponseEntity.notFound().build());
  }

  @DeleteMapping("/workspace/{workspace}/project/{project}/jobs/{job}")
  public ResponseEntity<Void> deleteJob(
      @PathVariable("workspace") String workspace, @PathVariable("project") String project,
      @PathVariable("job") String job) {
    var existing = service.scopedJob(CustomerGrowthJobResourceMappings.ACTION_DELETE, workspace, project, job);
    if (existing.isEmpty()) return ResponseEntity.notFound().build();
    service.deleteJob(existing.get().id());
    return ResponseEntity.noContent().build();
  }

  @GetMapping("/workspace/{workspace}/project/{project}/jobs")
  public List<CustomerGrowthJobDto> listVisibleJobs(
      @PathVariable("workspace") String workspace,
      @PathVariable("project") String project,
      @RequestParam(name = "workspace_id", required = false) String workspaceId,
      @RequestParam(name = "project_id", required = false) String projectId,
      @RequestParam(name = "status", required = false) String status,
      @RequestParam(name = "owner_user_id", required = false) String ownerUserId) {
    if ((workspaceId != null && !workspace.equals(workspaceId))
        || (projectId != null && !project.equals(projectId))) {
      return List.of();
    }
    return service.listVisibleJobs(
        new CustomerGrowthJobSearchRequest(workspace, project, status, ownerUserId));
  }
}
