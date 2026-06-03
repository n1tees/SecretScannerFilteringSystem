package analyze

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog/log"

	codecontext "mws-ai-dev-server/internal/context"
	"mws-ai-dev-server/internal/domain"
	"mws-ai-dev-server/internal/pipeline"
	"mws-ai-dev-server/internal/store"
)

type Analyzer struct {
	Store    Store
	Clients  *pipeline.Clients
	Emu      *codecontext.EmulationStore
	RepoRoot string
}

type Store interface {
	CreateScanRun(ctx context.Context, source string) (uuid.UUID, error)
	UpsertFinding(ctx context.Context, scanRunID uuid.UUID, f domain.FindingDTO) (uuid.UUID, error)
	InsertStageResult(ctx context.Context, scanRunID, findingID uuid.UUID, st store.StageInsert) error
	UpsertFinalDecision(ctx context.Context, scanRunID, findingID uuid.UUID, fin store.FinalInsert) error
	FinishScanRun(ctx context.Context, scanRunID uuid.UUID, totals store.Totals, status string) error
}

type Mode string

const (
	ModeTest Mode = "test"
	ModeProd Mode = "prod"
)

func (a *Analyzer) Run(ctx context.Context, findings []domain.FindingDTO, mode Mode) (uuid.UUID, domain.AnalyzeResponseDTO, error) {
	if len(findings) == 0 {
		return uuid.Nil, domain.AnalyzeResponseDTO{Results: []domain.AnalyzeResultDTO{}}, nil
	}

	scanRunID, err := a.Store.CreateScanRun(ctx, "api")
	if err != nil {
		return uuid.Nil, domain.AnalyzeResponseDTO{}, err
	}

	type inmem struct {
		dto      domain.FindingDTO
		findingID uuid.UUID
		stages   []domain.StageResultEnvelope
		final    *domain.FinalDecisionDTO
		heur     *domain.HeuristicResultDTO
		ml       *domain.MLResultDTO
	}

	items := make([]*inmem, 0, len(findings))
	for _, f := range findings {
		fid, err := a.Store.UpsertFinding(ctx, scanRunID, f)
		if err != nil {
			return scanRunID, domain.AnalyzeResponseDTO{}, err
		}
		ff := f
		items = append(items, &inmem{dto: ff, findingID: fid, stages: []domain.StageResultEnvelope{}})
	}

	// 1) Heuristic
	hCtx, cancelH := context.WithTimeout(ctx, 20*time.Second)
	heurResults, err := a.Clients.HeuristicAnalyze(hCtx, findings)
	cancelH()
	if err != nil {
		_ = a.Store.FinishScanRun(ctx, scanRunID, store.Totals{Total: len(items)}, "failed")
		return scanRunID, domain.AnalyzeResponseDTO{}, err
	}
	heurByID := map[string]domain.HeuristicResultDTO{}
	for _, r := range heurResults {
		heurByID[r.ID] = r
	}

	toML := make([]*inmem, 0)
	for _, it := range items {
		hr, ok := heurByID[it.dto.ID]
		if !ok {
			continue
		}
		it.heur = &hr

		_ = a.Store.InsertStageResult(ctx, scanRunID, it.findingID, store.StageInsert{
			Stage:      "heuristic",
			StageOrder: 1,
			Status:     "ok",
			Verdict:    hr.HeuristicVerdict,
			Confidence: hr.HeuristicScore,
			Payload:    hr,
		})
		it.stages = append(it.stages, domain.StageResultEnvelope{Stage: "heuristic", Payload: hr})

		if hr.HeuristicVerdict == "FP" || hr.HeuristicVerdict == "TP" {
			final := domain.FinalDecisionDTO{
				ID:                 it.dto.ID,
				FinalVerdict:       hr.HeuristicVerdict,
				FinalConfidence:    hr.HeuristicScore,
				DecisionSource:     "heuristic",
				RequiresHumanReview: false,
			}
			it.final = &final
			_ = a.Store.UpsertFinalDecision(ctx, scanRunID, it.findingID, store.FinalInsert{
				FinalVerdict:        final.FinalVerdict,
				FinalConfidence:     final.FinalConfidence,
				DecisionSource:      final.DecisionSource,
				RequiresHumanReview: final.RequiresHumanReview,
				Explanation:         final.Explanation,
				Payload:             map[string]any{"stage": "heuristic"},
			})
			continue
		}
		toML = append(toML, it)
	}

	// 2) ML
	toLLM := make([]*inmem, 0)
	if len(toML) > 0 {
		reqItems := make([]domain.MLPredictItem, 0, len(toML))
		for _, it := range toML {
			if it.heur == nil {
				continue
			}
			var mli domain.MLPredictItem
			mli.ID = it.dto.ID
			mli.RuleID = it.dto.RuleID
			mli.FilePath = it.dto.FilePath
			mli.StartLine = it.dto.StartLine
			mli.Secret = it.dto.Secret
			mli.Match = it.dto.Match
			mli.Entropy = it.dto.Entropy
			mli.Heuristic.Signals = it.heur.Signals
			mli.Heuristic.HeuristicScore = it.heur.HeuristicScore
			mli.Heuristic.ConfidenceLevel = it.heur.ConfidenceLevel
			reqItems = append(reqItems, mli)
		}

		mlCtx, cancelML := context.WithTimeout(ctx, 30*time.Second)
		mlResults, err := a.Clients.MLPredict(mlCtx, reqItems)
		cancelML()
		if err != nil {
			_ = a.Store.FinishScanRun(ctx, scanRunID, store.Totals{Total: len(items)}, "failed")
			return scanRunID, domain.AnalyzeResponseDTO{}, err
		}
		mlByID := map[string]domain.MLResultDTO{}
		for _, r := range mlResults {
			mlByID[r.ID] = r
		}

		for _, it := range toML {
			mr, ok := mlByID[it.dto.ID]
			if !ok {
				continue
			}
			it.ml = &mr

			conf := mr.MLConfidence
			_ = a.Store.InsertStageResult(ctx, scanRunID, it.findingID, store.StageInsert{
				Stage:      "ml",
				StageOrder: 2,
				Status:     "ok",
				Verdict:    mr.MLVerdict,
				Confidence: &conf,
				Payload:    mr,
			})
			it.stages = append(it.stages, domain.StageResultEnvelope{Stage: "ml", Payload: mr})

			if mr.NextStage == "stop" && (mr.MLVerdict == "TP" || mr.MLVerdict == "FP") {
				final := domain.FinalDecisionDTO{
					ID:                 it.dto.ID,
					FinalVerdict:       mr.MLVerdict,
					FinalConfidence:    &conf,
					DecisionSource:     "ml",
					RequiresHumanReview: false,
				}
				it.final = &final
				_ = a.Store.UpsertFinalDecision(ctx, scanRunID, it.findingID, store.FinalInsert{
					FinalVerdict:        final.FinalVerdict,
					FinalConfidence:     final.FinalConfidence,
					DecisionSource:      final.DecisionSource,
					RequiresHumanReview: final.RequiresHumanReview,
					Explanation:         final.Explanation,
					Payload:             map[string]any{"stage": "ml"},
				})
				continue
			}
			toLLM = append(toLLM, it)
		}
	}

	// 3) LLM
	if len(toLLM) > 0 {
		req := domain.LLMClassifyRequest{Findings: make([]domain.LLMClassifyItem, 0, len(toLLM))}

		for _, it := range toLLM {
			if it.heur == nil || it.ml == nil {
				continue
			}

			ctxDTO, err := a.resolveContext(mode, it.dto)
			if err != nil {
				log.Warn().Err(err).Str("fingerprint", it.dto.Fingerprint).Msg("code_context missing; sending empty context")
				ctxDTO = domain.CodeContextDTO{SnippetStartLine: it.dto.StartLine, SnippetEndLine: it.dto.StartLine, Lines: []string{}}
			}

			item := domain.LLMClassifyItem{
				ID:         it.dto.ID,
				RuleID:     it.dto.RuleID,
				FilePath:   it.dto.FilePath,
				StartLine:  it.dto.StartLine,
				Secret:     it.dto.Secret,
				Match:      it.dto.Match,
				Entropy:    it.dto.Entropy,
				CodeContext: ctxDTO,
				Heuristic:  *it.heur,
			}
			item.ML.MLVerdict = it.ml.MLVerdict
			item.ML.MLConfidence = it.ml.MLConfidence
			req.Findings = append(req.Findings, item)
		}

		llmCtx, cancelLLM := context.WithTimeout(ctx, 3*time.Minute)
		llmResults, err := a.Clients.LLMClassify(llmCtx, req)
		cancelLLM()
		if err != nil {
			_ = a.Store.FinishScanRun(ctx, scanRunID, store.Totals{Total: len(items)}, "failed")
			return scanRunID, domain.AnalyzeResponseDTO{}, err
		}

		llmByID := map[string]domain.LLMResultDTO{}
		for _, r := range llmResults {
			llmByID[r.ID] = r
		}

		for _, it := range toLLM {
			lr, ok := llmByID[it.dto.ID]
			if !ok {
				return scanRunID, domain.AnalyzeResponseDTO{}, errors.New("missing llm result")
			}

			conf := lr.LLMConfidence
			_ = a.Store.InsertStageResult(ctx, scanRunID, it.findingID, store.StageInsert{
				Stage:      "llm",
				StageOrder: 3,
				Status:     "ok",
				Verdict:    lr.LLMVerdict,
				Confidence: &conf,
				Payload:    lr,
			})
			it.stages = append(it.stages, domain.StageResultEnvelope{Stage: "llm", Payload: lr})

			finalVerdict := "REVIEW"
			requiresReview := true
			switch lr.LLMVerdict {
			case "TP", "FP":
				finalVerdict = lr.LLMVerdict
				requiresReview = false
			}

			final := domain.FinalDecisionDTO{
				ID:                 it.dto.ID,
				FinalVerdict:       finalVerdict,
				FinalConfidence:    &conf,
				DecisionSource:     "llm",
				RequiresHumanReview: requiresReview,
				Explanation:        lr.LLMExplanation,
			}
			it.final = &final

			_ = a.Store.UpsertFinalDecision(ctx, scanRunID, it.findingID, store.FinalInsert{
				FinalVerdict:        final.FinalVerdict,
				FinalConfidence:     final.FinalConfidence,
				DecisionSource:      final.DecisionSource,
				RequiresHumanReview: final.RequiresHumanReview,
				Explanation:         final.Explanation,
				Payload:             map[string]any{"stage": "llm"},
			})
		}
	}

	// Build response + totals
	resp := domain.AnalyzeResponseDTO{Results: make([]domain.AnalyzeResultDTO, 0, len(items))}
	totals := store.Totals{Total: len(items)}
	for _, it := range items {
		if it.final == nil {
			// fallback: review
			f := domain.FinalDecisionDTO{
				ID:                 it.dto.ID,
				FinalVerdict:       "REVIEW",
				DecisionSource:     "manual",
				RequiresHumanReview: true,
			}
			it.final = &f
		}

		switch it.final.FinalVerdict {
		case "TP":
			totals.TP++
		case "FP":
			totals.FP++
		default:
			totals.Review++
		}

		resp.Results = append(resp.Results, domain.AnalyzeResultDTO{
			ID:           it.dto.ID,
			Fingerprint:  it.dto.Fingerprint,
			RuleID:       it.dto.RuleID,
			FilePath:     it.dto.FilePath,
			StartLine:    it.dto.StartLine,
			Final:        *it.final,
			StageResults: it.stages,
		})
	}

	_ = a.Store.FinishScanRun(ctx, scanRunID, totals, "done")

	resp.ScanRunID = scanRunID.String()

	// ensure response is JSON-safe (stage payloads are structs already)
	_, _ = json.Marshal(resp)

	return scanRunID, resp, nil
}

func (a *Analyzer) resolveContext(mode Mode, f domain.FindingDTO) (domain.CodeContextDTO, error) {
	switch mode {
	case ModeTest:
		if a.Emu == nil {
			return domain.CodeContextDTO{}, errors.New("emulation not configured")
		}
		return a.Emu.Get(f.ID, f.Fingerprint)
	case ModeProd:
		return codecontext.LocalContext(a.RepoRoot, f.FilePath, f.StartLine, 10)
	default:
		return domain.CodeContextDTO{}, errors.New("unknown mode")
	}
}

