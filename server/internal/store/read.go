package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"mws-ai-dev-server/internal/domain"
)

var ErrNotFound = errors.New("not found")

type ScanRunRow struct {
	ID            uuid.UUID
	Source        string
	Status        string
	CreatedAt     time.Time
	UpdatedAt     time.Time
	TotalFindings int
	TotalTP       int
	TotalFP       int
	TotalReview   int
}

func (s *Store) GetScanRun(ctx context.Context, id uuid.UUID) (ScanRunRow, error) {
	var row ScanRunRow
	err := s.pool.QueryRow(ctx, `
SELECT id, source, status, created_at, updated_at,
       total_findings, total_tp, total_fp, total_review
FROM scan_run
WHERE id = $1
`, id).Scan(
		&row.ID, &row.Source, &row.Status, &row.CreatedAt, &row.UpdatedAt,
		&row.TotalFindings, &row.TotalTP, &row.TotalFP, &row.TotalReview,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return ScanRunRow{}, ErrNotFound
	}
	return row, err
}

func (s *Store) ListFindingResults(ctx context.Context, scanRunID uuid.UUID) ([]domain.AnalyzeResultDTO, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, rule_id, file_path, start_line, fingerprint
FROM finding
WHERE scan_run_id = $1
ORDER BY created_at
`, scanRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.AnalyzeResultDTO
	for rows.Next() {
		var fid uuid.UUID
		var ruleID, filePath, fingerprint string
		var startLine int32
		if err := rows.Scan(&fid, &ruleID, &filePath, &startLine, &fingerprint); err != nil {
			return nil, err
		}
		item, err := s.loadFindingResult(ctx, fid, ruleID, filePath, int(startLine), fingerprint)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetFindingResult(ctx context.Context, findingID uuid.UUID) (domain.AnalyzeResultDTO, error) {
	var ruleID, filePath, fingerprint string
	var startLine int32
	err := s.pool.QueryRow(ctx, `
SELECT rule_id, file_path, start_line, fingerprint
FROM finding
WHERE id = $1
`, findingID).Scan(&ruleID, &filePath, &startLine, &fingerprint)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.AnalyzeResultDTO{}, ErrNotFound
	}
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}
	return s.loadFindingResult(ctx, findingID, ruleID, filePath, int(startLine), fingerprint)
}

func (s *Store) loadFindingResult(ctx context.Context, findingID uuid.UUID, ruleID, filePath string, startLine int, fingerprint string) (domain.AnalyzeResultDTO, error) {
	stages, err := s.loadStages(ctx, findingID)
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}
	final, err := s.loadFinal(ctx, findingID)
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}

	return domain.AnalyzeResultDTO{
		ID:           findingID.String(),
		Fingerprint:  fingerprint,
		RuleID:       ruleID,
		FilePath:     filePath,
		StartLine:    startLine,
		Final:        final,
		StageResults: stages,
	}, nil
}

func (s *Store) loadStages(ctx context.Context, findingID uuid.UUID) ([]domain.StageResultEnvelope, error) {
	rows, err := s.pool.Query(ctx, `
SELECT stage, payload, created_at
FROM stage_result
WHERE finding_id = $1
ORDER BY stage_order, created_at
`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []domain.StageResultEnvelope
	for rows.Next() {
		var stage string
		var payloadJSON []byte
		var createdAt time.Time
		if err := rows.Scan(&stage, &payloadJSON, &createdAt); err != nil {
			return nil, err
		}
		var payload any
		if len(payloadJSON) > 0 {
			_ = json.Unmarshal(payloadJSON, &payload)
		}
		ts := createdAt.UTC().Format(time.RFC3339Nano)
		out = append(out, domain.StageResultEnvelope{
			Stage:      stage,
			Payload:    payload,
			FinishedAt: &ts,
		})
	}
	return out, rows.Err()
}

func (s *Store) loadFinal(ctx context.Context, findingID uuid.UUID) (domain.FinalDecisionDTO, error) {
	var verdict, source string
	var confidence *float64
	var requiresReview bool
	var explanation *string
	err := s.pool.QueryRow(ctx, `
SELECT final_verdict, final_confidence, decision_source, requires_human_review, explanation
FROM final_decision
WHERE finding_id = $1
`, findingID).Scan(&verdict, &confidence, &source, &requiresReview, &explanation)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.FinalDecisionDTO{
			ID:                  findingID.String(),
			FinalVerdict:        "REVIEW",
			DecisionSource:      "manual",
			RequiresHumanReview: true,
		}, nil
	}
	if err != nil {
		return domain.FinalDecisionDTO{}, err
	}
	return domain.FinalDecisionDTO{
		ID:                  findingID.String(),
		FinalVerdict:        verdict,
		FinalConfidence:     confidence,
		DecisionSource:      source,
		RequiresHumanReview: requiresReview,
		Explanation:         explanation,
	}, nil
}

func ScanRunToSummary(row ScanRunRow) domain.ScanRunSummaryDTO {
	return domain.ScanRunSummaryDTO{
		ID:            row.ID.String(),
		Source:        row.Source,
		Status:        row.Status,
		CreatedAt:     row.CreatedAt.UTC().Format(time.RFC3339Nano),
		UpdatedAt:     row.UpdatedAt.UTC().Format(time.RFC3339Nano),
		TotalFindings: row.TotalFindings,
		TotalTP:       row.TotalTP,
		TotalFP:       row.TotalFP,
		TotalReview:   row.TotalReview,
	}
}
