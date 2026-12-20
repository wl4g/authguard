package main

import (
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/job"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/notification"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"authguard/sdk/golang/pkg/sdk/authz"
	"authguard/sdk/golang/pkg/sdk/authz/access"
	"authguard/sdk/golang/pkg/sdk/authz/util"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/controller"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/dto"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/repository"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/service"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/telemetry"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jmoiron/sqlx"
	_ "modernc.org/sqlite"
)

var jobKey = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$`)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelDebug}))
	slog.SetDefault(logger)
	util.ConfigureLogger(logger)
	database := openDatabase()
	defer database.Close()
	tracer, err := telemetry.Initialize(context.Background())
	if err != nil {
		log.Fatalf("initialize OpenTelemetry: %v", err)
	}
	defer tracer.Shutdown(context.Background())

	authzClient, err := authz.NewAuthguardAuthzClientFromEnv()
	if err != nil {
		log.Fatalf("initialize Authguard authorization client: %v", err)
	}
	authzClient, err = authzClient.ForApplication("growth-job-service-golang")
	if err != nil {
		log.Fatalf("initialize business token receiver: %v", err)
	}
	defer authzClient.Close()
	jobRepository := repository.NewCustomerGrowthJobRepository(database)
	jobService := service.NewCustomerGrowthJobService(jobRepository, authzClient)
	jobController := controller.NewCustomerGrowthJobController(jobService)

	notificationClient, err := notification.NewNotificationClient()
	if err != nil {
		log.Fatalf("initialize notification client: %v", err)
	}
	analysis := job.NewCustomerGrowthAnalysisJob(notificationClient)
	authorized := authzClient.ForHTTPMiddleware().Wrap(newJobHandler(jobController, analysis))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte("ok"))
	})
	mux.Handle("/customer-growth/jobs/", authorized)
	mux.Handle("GET /customer-growth/workspace/{workspace}/project/{project}/jobs", authorized)
	mux.Handle("POST /customer-growth/workspace/{workspace}/project/{project}/jobs", authorized)
	for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
		mux.Handle(method+" /customer-growth/workspace/{workspace}/project/{project}/jobs/{job}", authorized)
	}

	server := &http.Server{
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		Addr:              ":" + environmentOrDefault("PORT", "8080"),
		Handler:           telemetry.HTTP(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("customer-growth-job service listening on %s", server.Addr)
	if err := server.ListenAndServeTLS(requiredEnvironment("TLS_CERTIFICATE_FILE"), requiredEnvironment("TLS_PRIVATE_KEY_FILE")); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func openDatabase() *sqlx.DB {
	driver := environmentOrDefault("DATABASE_DRIVER", "pgx")
	database, err := sqlx.Open(driver, requiredEnvironment("DATABASE_URL"))
	if err != nil {
		log.Fatalf("open customer growth database: %v", err)
	}
	database.SetMaxOpenConns(16)
	database.SetMaxIdleConns(4)
	database.SetConnMaxLifetime(30 * time.Minute)
	if err := database.Ping(); err != nil {
		log.Fatalf("ping customer growth database: %v", err)
	}
	return database
}

func newJobHandler(controller *controller.CustomerGrowthJobController, analysis *job.CustomerGrowthAnalysisJob) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodPost && request.URL.Path == "/customer-growth/jobs/analysis/execute" {
			var input struct {
				JobRunID string `json:"jobRunId"`
			}
			if !decodeJSON(response, request, &input) {
				return
			}
			if input.JobRunID == "" {
				writeError(response, http.StatusBadRequest, errors.New("jobRunId is required"))
				return
			}
			receipt, err := analysis.Execute(request.Context(), input.JobRunID)
			if err != nil {
				writeError(response, http.StatusBadGateway, err)
				return
			}
			writeJSONResult(response, receipt, nil)
			return
		}
		if workspace := request.PathValue("workspace"); workspace != "" {
			project := request.PathValue("project")
			if key := request.PathValue("job"); key != "" {
				job, err := controller.ScopedJob(request.Context(), request.Method, workspace, project, key)
				if err != nil {
					writeServiceError(response, err)
					return
				}
				switch request.Method {
				case http.MethodPut:
					var input dto.UpdateCustomerGrowthJobRequest
					if decodeJSON(response, request, &input) {
						job, err := controller.UpdateJob(request.Context(), job.ID, input)
						writeJSONResult(response, job, err)
					}
				case http.MethodDelete:
					if err := controller.DeleteJob(request.Context(), job.ID); err != nil {
						writeServiceError(response, err)
						return
					}
					response.WriteHeader(http.StatusNoContent)
				default:
					writeJSONResult(response, job, nil)
				}
				return
			}
			if request.Method == http.MethodGet || request.Method == http.MethodHead {
				query := request.URL.Query()
				if (query.Has("workspace_id") && query.Get("workspace_id") != workspace) ||
					(query.Has("project_id") && query.Get("project_id") != project) {
					writeJSONResult(response, []dto.CustomerGrowthJobDTO{}, nil)
					return
				}
				jobs, err := controller.ListVisibleJobs(request.Context(), dto.CustomerGrowthJobSearchRequest{
					WorkspaceID: workspace,
					ProjectID:   project,
					Status:      query.Get("status"),
					OwnerUserID: query.Get("owner_user_id"),
				})
				writeJSONResult(response, jobs, err)
				return
			}
			var input dto.CreateCustomerGrowthJobRequest
			if !decodeJSON(response, request, &input) {
				return
			}
			if input.WorkspaceID != workspace || input.ProjectID != project {
				writeError(response, http.StatusForbidden, errors.New("job scope must match the request path"))
				return
			}
			if !jobKey.MatchString(input.JobID) {
				writeError(response, http.StatusBadRequest, errors.New("job_id must be a valid path key"))
				return
			}
			job, err := controller.CreateJob(request.Context(), input)
			writeJSONResult(response, job, err)
			return
		}
		id, hasID, err := pathID(request.URL.Path)
		if err != nil {
			writeError(response, http.StatusBadRequest, err)
			return
		}
		switch {
		case request.Method == http.MethodGet && hasID:
			job, found, err := controller.GetJob(request.Context(), id)
			if err == nil && !found {
				err = repository.ErrCustomerGrowthJobNotFound
			}
			writeJSONResult(response, job, err)
		default:
			writeError(response, http.StatusMethodNotAllowed, errors.New("unsupported operation"))
		}
	})
}

func pathID(path string) (int64, bool, error) {
	value := strings.TrimPrefix(path, "/customer-growth/jobs")
	if value == "" || value == "/" {
		return 0, false, nil
	}
	value = strings.TrimPrefix(value, "/")
	if strings.Contains(value, "/") {
		return 0, false, errors.New("invalid customer growth job path")
	}
	id, err := strconv.ParseInt(value, 10, 64)
	return id, true, err
}

func decodeJSON(response http.ResponseWriter, request *http.Request, output any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(response, request.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(output); err != nil {
		writeError(response, http.StatusBadRequest, err)
		return false
	}
	return true
}

func writeJSONResult(response http.ResponseWriter, value any, err error) {
	if err != nil {
		writeServiceError(response, err)
		return
	}
	response.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(response).Encode(value); err != nil {
		log.Printf("encode response: %v", err)
	}
}

func writeServiceError(response http.ResponseWriter, err error) {
	if errors.Is(err, repository.ErrCustomerGrowthJobNotFound) {
		writeError(response, http.StatusNotFound, err)
		return
	}
	if errors.Is(err, access.ErrAccessContextUnavailable) {
		writeError(response, http.StatusUnauthorized, err)
		return
	}
	writeError(response, http.StatusForbidden, err)
}

func writeError(response http.ResponseWriter, status int, err error) {
	http.Error(response, fmt.Sprintf("%d: %s", status, err), status)
}

func requiredEnvironment(name string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		log.Fatalf("%s is required", name)
	}
	return value
}

func environmentOrDefault(name string, fallback string) string {
	value := strings.TrimSpace(os.Getenv(name))
	if value == "" {
		return fallback
	}
	return value
}
