package main

import (
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/job"
	"authguard/use-cases/customer-growth-analysis-platform/deploy/mock-biz-growth-job-service-golang/source/pkg/notification"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"authguard/sdk/golang/pkg/sdk/authz/access"
	authfilter "authguard/sdk/golang/pkg/sdk/authz/filter"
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

	jobRepository := repository.NewCustomerGrowthJobRepository(database)
	jobService := service.NewCustomerGrowthJobService(jobRepository)
	jobController := controller.NewCustomerGrowthJobController(jobService)
	headerResolver, err := access.NewHeaderAccessContextResolverFromEnv()
	if err != nil {
		log.Fatalf("initialize Authguard direct-context resolver: %v", err)
	}
	resolvers := []access.IAccessContextResolver{headerResolver}
	var tokenResolver *access.GRPCAccessContextResolver
	if strings.TrimSpace(os.Getenv(access.GRPCTargetEnv)) != "" {
		resolver, err := access.NewGRPCAccessContextResolverFromEnv()
		if err != nil {
			log.Fatalf("initialize Authguard scope resolver: %v", err)
		}
		tokenResolver = &resolver
		resolvers = append(resolvers, resolver)
	}
	if tokenResolver != nil {
		defer tokenResolver.Close()
	}

	notificationClient, err := notification.NewNotificationClient()
	if err != nil {
		log.Fatalf("initialize notification client: %v", err)
	}
	analysis := job.NewCustomerGrowthAnalysisJob(notificationClient)
	authorized := authfilter.NewAccessMiddleware(resolvers...).Wrap(newJobHandler(jobController, analysis))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		response.WriteHeader(http.StatusOK)
		_, _ = response.Write([]byte("ok"))
	})
	mux.Handle("/customer-growth/jobs", authorized)
	mux.Handle("/customer-growth/jobs/", authorized)

	server := &http.Server{
		Addr:              ":" + environmentOrDefault("PORT", "8080"),
		Handler:           telemetry.HTTP(mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	log.Printf("customer-growth-job service listening on %s", server.Addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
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
		id, hasID, err := pathID(request.URL.Path)
		if err != nil {
			writeError(response, http.StatusBadRequest, err)
			return
		}
		switch {
		case request.Method == http.MethodGet && !hasID:
			jobs, err := controller.ListVisibleJobs(request.Context(), dto.CustomerGrowthJobSearchRequest{
				WorkspaceID: request.URL.Query().Get("workspace_id"),
				ProjectID:   request.URL.Query().Get("project_id"),
				Status:      request.URL.Query().Get("status"),
				OwnerUserID: request.URL.Query().Get("owner_user_id"),
			})
			writeJSONResult(response, jobs, err)
		case request.Method == http.MethodGet && hasID:
			job, found, err := controller.GetJob(request.Context(), id)
			if err == nil && !found {
				err = repository.ErrCustomerGrowthJobNotFound
			}
			writeJSONResult(response, job, err)
		case request.Method == http.MethodPost && !hasID:
			var input dto.CreateCustomerGrowthJobRequest
			if !decodeJSON(response, request, &input) {
				return
			}
			job, err := controller.CreateJob(request.Context(), input)
			writeJSONResult(response, job, err)
		case request.Method == http.MethodPut && hasID:
			var input dto.UpdateCustomerGrowthJobRequest
			if !decodeJSON(response, request, &input) {
				return
			}
			job, err := controller.UpdateJob(request.Context(), id, input)
			writeJSONResult(response, job, err)
		case request.Method == http.MethodDelete && hasID:
			err := controller.DeleteJob(request.Context(), id)
			if err != nil {
				writeServiceError(response, err)
				return
			}
			response.WriteHeader(http.StatusNoContent)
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
