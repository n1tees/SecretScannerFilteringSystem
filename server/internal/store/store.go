package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"mws-ai-dev-server/internal/domain"
)

type Store struct {
	pool *pgxpool.Pool
}

func New(pool *pgxpool.Pool) *Store {
	return &Store{pool: pool}
}

func (s *Store) CreateScanRun(ctx context.Context, source string) (uuid.UUID, error) {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx,
		`INSERT INTO scan_run (source, status) VALUES ($1,'processing') RETURNING id`,
		source,
	).Scan(&id)
	return id, err
}

func (s *Store) UpsertFinding(ctx context.Context, scanRunID uuid.UUID, f domain.FindingDTO) (uuid.UUID, error) {
	id, err := uuid.Parse(f.ID)
	if err != nil {
		id = uuid.New()
	}

	var endLine *int32
	if f.EndLine != nil {
		v := int32(*f.EndLine)
		endLine = &v
	}
	var startCol *int32
	if f.StartColumn != nil {
		v := int32(*f.StartColumn)
		startCol = &v
	}
	var endCol *int32
	if f.EndColumn != nil {
		v := int32(*f.EndColumn)
		endCol = &v
	}

	_, err = s.pool.Exec(ctx, `SET LOCAL lock_timeout = '2s'`)
	_ = err // best-effort

	var outID uuid.UUID
	err = s.pool.QueryRow(ctx, `
INSERT INTO finding (
  id, scan_run_id, rule_id, file_path, start_line, end_line, start_column, end_column,
  fingerprint, secret, match, entropy
) VALUES (
  $1,$2,$3,$4,$5,$6,$7,$8,
  $9,$10,$11,$12
)
ON CONFLICT (scan_run_id, fingerprint) DO UPDATE SET
  updated_at = now(),
  rule_id = EXCLUDED.rule_id,
  file_path = EXCLUDED.file_path,
  start_line = EXCLUDED.start_line,
  end_line = EXCLUDED.end_line,
  start_column = EXCLUDED.start_column,
  end_column = EXCLUDED.end_column,
  secret = EXCLUDED.secret,
  match = EXCLUDED.match,
  entropy = EXCLUDED.entropy
RETURNING id
`,
		id,
		scanRunID,
		f.RuleID,
		f.FilePath,
		int32(f.StartLine),
		endLine,
		startCol,
		endCol,
		f.Fingerprint,
		f.Secret,
		f.Match,
		f.Entropy,
	).Scan(&outID)

	return outID, err
}

type StageInsert struct {
	Stage      string
	StageOrder int16
	Status     string
	Verdict    string
	Confidence *float64
	Payload    any
}

func (s *Store) InsertStageResult(ctx context.Context, scanRunID, findingID uuid.UUID, st StageInsert) error {
	var payloadJSON []byte
	if st.Payload != nil {
		b, err := json.Marshal(st.Payload)
		if err != nil {
			return err
		}
		payloadJSON = b
	}

	_, err := s.pool.Exec(ctx, `
INSERT INTO stage_result (
  scan_run_id, finding_id, stage, stage_order, status, verdict, confidence, payload
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
`,
		scanRunID,
		findingID,
		st.Stage,
		st.StageOrder,
		st.Status,
		st.Verdict,
		st.Confidence,
		payloadJSON,
	)
	return err
}

type FinalInsert struct {
	FinalVerdict        string
	FinalConfidence     *float64
	DecisionSource      string
	RequiresHumanReview bool
	Explanation         *string
	Payload             any
}

func (s *Store) UpsertFinalDecision(ctx context.Context, scanRunID, findingID uuid.UUID, fin FinalInsert) error {
	var payloadJSON []byte
	if fin.Payload != nil {
		b, err := json.Marshal(fin.Payload)
		if err != nil {
			return err
		}
		payloadJSON = b
	}

	_, err := s.pool.Exec(ctx, `
INSERT INTO final_decision (
  scan_run_id, finding_id, final_verdict, final_confidence, decision_source,
  requires_human_review, explanation, payload
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (finding_id) DO UPDATE SET
  final_verdict = EXCLUDED.final_verdict,
  final_confidence = EXCLUDED.final_confidence,
  decision_source = EXCLUDED.decision_source,
  requires_human_review = EXCLUDED.requires_human_review,
  explanation = EXCLUDED.explanation,
  payload = EXCLUDED.payload
`,
		scanRunID,
		findingID,
		fin.FinalVerdict,
		fin.FinalConfidence,
		fin.DecisionSource,
		fin.RequiresHumanReview,
		fin.Explanation,
		payloadJSON,
	)
	return err
}

func (s *Store) ApplyManualDecision(ctx context.Context, findingID uuid.UUID, fin FinalInsert) (domain.AnalyzeResultDTO, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var scanRunID uuid.UUID
	err = tx.QueryRow(ctx, `
SELECT scan_run_id
FROM finding
WHERE id = $1
`, findingID).Scan(&scanRunID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.AnalyzeResultDTO{}, ErrNotFound
	}
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}

	var payloadJSON []byte
	if fin.Payload != nil {
		b, err := json.Marshal(fin.Payload)
		if err != nil {
			return domain.AnalyzeResultDTO{}, err
		}
		payloadJSON = b
	}

	_, err = tx.Exec(ctx, `
INSERT INTO final_decision (
  scan_run_id, finding_id, final_verdict, final_confidence, decision_source,
  requires_human_review, explanation, payload
) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (finding_id) DO UPDATE SET
  final_verdict = EXCLUDED.final_verdict,
  final_confidence = EXCLUDED.final_confidence,
  decision_source = EXCLUDED.decision_source,
  requires_human_review = EXCLUDED.requires_human_review,
  explanation = EXCLUDED.explanation,
  payload = EXCLUDED.payload
`,
		scanRunID,
		findingID,
		fin.FinalVerdict,
		fin.FinalConfidence,
		fin.DecisionSource,
		fin.RequiresHumanReview,
		fin.Explanation,
		payloadJSON,
	)
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}

	_, err = tx.Exec(ctx, `
UPDATE scan_run
SET updated_at = now(),
    total_findings = (SELECT COUNT(*) FROM finding WHERE scan_run_id = $1),
    total_tp = (SELECT COUNT(*) FROM final_decision WHERE scan_run_id = $1 AND final_verdict = 'TP'),
    total_fp = (SELECT COUNT(*) FROM final_decision WHERE scan_run_id = $1 AND final_verdict = 'FP'),
    total_review = (SELECT COUNT(*) FROM final_decision WHERE scan_run_id = $1 AND final_verdict = 'REVIEW')
WHERE id = $1
`, scanRunID)
	if err != nil {
		return domain.AnalyzeResultDTO{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return domain.AnalyzeResultDTO{}, err
	}

	return s.GetFindingResult(ctx, findingID)
}

func (s *Store) FinishScanRun(ctx context.Context, scanRunID uuid.UUID, totals Totals, status string) error {
	_, err := s.pool.Exec(ctx, `
UPDATE scan_run
SET updated_at = now(),
    status = $2,
    total_findings = $3,
    total_tp = $4,
    total_fp = $5,
    total_review = $6
WHERE id = $1
`,
		scanRunID,
		status,
		totals.Total,
		totals.TP,
		totals.FP,
		totals.Review,
	)
	return err
}

type Totals struct {
	Total  int
	TP     int
	FP     int
	Review int
}

func (s *Store) WithTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339Nano)
}
