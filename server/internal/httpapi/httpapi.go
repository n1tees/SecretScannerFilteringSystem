package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog/log"

	"mws-ai-dev-server/internal/analyze"
	"mws-ai-dev-server/internal/config"
	codecontext "mws-ai-dev-server/internal/context"
	"mws-ai-dev-server/internal/domain"
	"mws-ai-dev-server/internal/pipeline"
	"mws-ai-dev-server/internal/sarif"
	"mws-ai-dev-server/internal/store"
)

type resultReader interface {
	GetScanRun(ctx context.Context, id uuid.UUID) (store.ScanRunRow, error)
	ListFindingResults(ctx context.Context, scanRunID uuid.UUID) ([]domain.AnalyzeResultDTO, error)
	GetFindingResult(ctx context.Context, findingID uuid.UUID) (domain.AnalyzeResultDTO, error)
	ApplyManualDecision(ctx context.Context, findingID uuid.UUID, fin store.FinalInsert) (domain.AnalyzeResultDTO, error)
}

func Register(app *fiber.App, cfg config.Config, pool *pgxpool.Pool) {
	registerSwagger(app)

	api := app.Group("/api")

	api.Get("/health", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})

	var st analyze.Store
	var reader resultReader
	if pool != nil {
		pg := store.New(pool)
		st = pg
		reader = pg
	} else {
		mem := store.NewMemory()
		st = mem
		reader = mem
	}

	protected := api.Group("", apiKeyMiddleware(cfg))

	clients := pipeline.NewClients(cfg.HeuristicURL, cfg.MLURL, cfg.LLMURL)

	var emu *codecontext.EmulationStore
	if cfg.CodeContextEmulationPath != "" {
		if s, err := codecontext.LoadEmulation(cfg.CodeContextEmulationPath); err != nil {
			log.Warn().Err(err).Str("path", cfg.CodeContextEmulationPath).Msg("failed to load code context emulation")
		} else {
			emu = s
			log.Info().Str("path", cfg.CodeContextEmulationPath).Msg("code context emulation loaded")
		}
	}

	an := &analyze.Analyzer{
		Store:    st,
		Clients:  clients,
		Emu:      emu,
		RepoRoot: cfg.RepoRoot,
	}

	protected.Post("/analyze", func(c *fiber.Ctx) error {
		mode := strings.ToLower(c.Query("mode", "test"))
		runMode := analyze.ModeTest
		if mode == "prod" {
			runMode = analyze.ModeProd
		}

		body := c.Body()
		if len(body) == 0 {
			return writeError(c, fiber.StatusBadRequest, "empty body", nil)
		}

		var rep sarif.Report
		if err := json.Unmarshal(body, &rep); err != nil {
			return writeError(c, fiber.StatusBadRequest, "invalid json / not sarif", err.Error())
		}

		findings, err := sarif.Normalize(rep)
		if err != nil {
			return writeError(c, fiber.StatusUnprocessableEntity, "sarif normalization failed", err.Error())
		}
		if len(findings) == 0 {
			return c.JSON(fiber.Map{"results": []any{}})
		}

		ctx, cancel := contextWithDeadline(c, 10*time.Minute)
		defer cancel()

		_, resp, err := an.Run(ctx, findings, runMode)
		if err != nil {
			return writeError(c, fiber.StatusBadGateway, "pipeline failed", err.Error())
		}

		return c.JSON(resp)
	})

	protected.Get("/scan-runs/:id", func(c *fiber.Ctx) error {
		runID, err := uuid.Parse(c.Params("id"))
		if err != nil {
			return writeError(c, fiber.StatusBadRequest, "invalid scan run id", nil)
		}

		ctx, cancel := contextWithDeadline(c, 30*time.Second)
		defer cancel()

		row, err := reader.GetScanRun(ctx, runID)
		if errors.Is(err, store.ErrNotFound) {
			return writeError(c, fiber.StatusNotFound, "scan run not found", nil)
		}
		if err != nil {
			return writeError(c, fiber.StatusInternalServerError, "failed to load scan run", err.Error())
		}

		results, err := reader.ListFindingResults(ctx, runID)
		if err != nil {
			return writeError(c, fiber.StatusInternalServerError, "failed to load findings", err.Error())
		}

		return c.JSON(domain.ScanRunResponseDTO{
			ScanRun: store.ScanRunToSummary(row),
			Results: results,
		})
	})

	protected.Get("/findings/:id", func(c *fiber.Ctx) error {
		findingID, err := uuid.Parse(c.Params("id"))
		if err != nil {
			return writeError(c, fiber.StatusBadRequest, "invalid finding id", nil)
		}

		ctx, cancel := contextWithDeadline(c, 30*time.Second)
		defer cancel()

		item, err := reader.GetFindingResult(ctx, findingID)
		if errors.Is(err, store.ErrNotFound) {
			return writeError(c, fiber.StatusNotFound, "finding not found", nil)
		}
		if err != nil {
			return writeError(c, fiber.StatusInternalServerError, "failed to load finding", err.Error())
		}

		return c.JSON(item)
	})

	protected.Post("/findings/:id/manual-decision", func(c *fiber.Ctx) error {
		findingID, err := uuid.Parse(c.Params("id"))
		if err != nil {
			return writeError(c, fiber.StatusBadRequest, "invalid finding id", nil)
		}

		var req domain.ManualDecisionRequestDTO
		if err := json.Unmarshal(c.Body(), &req); err != nil {
			return writeError(c, fiber.StatusBadRequest, "invalid json", err.Error())
		}

		verdict := strings.ToUpper(strings.TrimSpace(req.FinalVerdict))
		if verdict != "TP" && verdict != "FP" && verdict != "REVIEW" {
			return writeError(c, fiber.StatusUnprocessableEntity, "final_verdict must be TP, FP or REVIEW", nil)
		}
		if req.FinalConfidence != nil && (*req.FinalConfidence < 0 || *req.FinalConfidence > 1) {
			return writeError(c, fiber.StatusUnprocessableEntity, "final_confidence must be in [0,1]", nil)
		}

		payload := map[string]any{"source": "manual_api"}
		if req.Reviewer != nil && strings.TrimSpace(*req.Reviewer) != "" {
			payload["reviewer"] = strings.TrimSpace(*req.Reviewer)
		}

		ctx, cancel := contextWithDeadline(c, 30*time.Second)
		defer cancel()

		item, err := reader.ApplyManualDecision(ctx, findingID, store.FinalInsert{
			FinalVerdict:        verdict,
			FinalConfidence:     req.FinalConfidence,
			DecisionSource:      "manual",
			RequiresHumanReview: verdict == "REVIEW",
			Explanation:         req.Explanation,
			Payload:             payload,
		})
		if errors.Is(err, store.ErrNotFound) {
			return writeError(c, fiber.StatusNotFound, "finding not found", nil)
		}
		if err != nil {
			return writeError(c, fiber.StatusInternalServerError, "failed to apply manual decision", err.Error())
		}

		return c.JSON(item)
	})
}

func apiKeyMiddleware(cfg config.Config) fiber.Handler {
	return func(c *fiber.Ctx) error {
		if cfg.ServerAPIKey == "" {
			return c.Next()
		}
		key := strings.TrimSpace(c.Get("X-API-Key"))
		if key == "" {
			key = strings.TrimSpace(c.Get("x-api-key"))
		}
		if key != cfg.ServerAPIKey {
			return writeError(c, fiber.StatusUnauthorized, "invalid or missing API key", nil)
		}
		return c.Next()
	}
}

func writeError(c *fiber.Ctx, code int, msg string, details any) error {
	_ = c.Status(code)
	return c.JSON(fiber.Map{"error": msg, "details": details})
}

func contextWithDeadline(c *fiber.Ctx, d time.Duration) (context.Context, context.CancelFunc) {
	_ = c
	return context.WithTimeout(context.Background(), d)
}
