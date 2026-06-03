package store

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"mws-ai-dev-server/internal/domain"
)

// MemoryStore is a dev-only fallback when Postgres is unavailable.
type MemoryStore struct {
	mu sync.Mutex

	runs     map[uuid.UUID]*memoryRun
	findings map[uuid.UUID]*memoryFinding
}

type memoryRun struct {
	source    string
	status    string
	createdAt time.Time
	totals    Totals
}

type memoryFinding struct {
	scanRunID uuid.UUID
	dto       domain.FindingDTO
	stages    []domain.StageResultEnvelope
	final     *domain.FinalDecisionDTO
}

func NewMemory() *MemoryStore {
	return &MemoryStore{
		runs:     map[uuid.UUID]*memoryRun{},
		findings: map[uuid.UUID]*memoryFinding{},
	}
}

func (s *MemoryStore) CreateScanRun(ctx context.Context, source string) (uuid.UUID, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	id := uuid.New()
	s.runs[id] = &memoryRun{source: source, status: "processing", createdAt: time.Now().UTC()}
	return id, nil
}

func (s *MemoryStore) UpsertFinding(ctx context.Context, scanRunID uuid.UUID, f domain.FindingDTO) (uuid.UUID, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()

	id, err := uuid.Parse(f.ID)
	if err != nil {
		id = uuid.New()
	}
	if existing, ok := s.findings[id]; ok && existing.scanRunID == scanRunID {
		existing.dto = f
		return id, nil
	}
	s.findings[id] = &memoryFinding{scanRunID: scanRunID, dto: f, stages: []domain.StageResultEnvelope{}}
	return id, nil
}

func (s *MemoryStore) InsertStageResult(ctx context.Context, scanRunID, findingID uuid.UUID, st StageInsert) error {
	_ = ctx
	_ = scanRunID
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return nil
	}
	var payload any = st.Payload
	f.stages = append(f.stages, domain.StageResultEnvelope{Stage: st.Stage, Payload: payload})
	return nil
}

func (s *MemoryStore) UpsertFinalDecision(ctx context.Context, scanRunID, findingID uuid.UUID, fin FinalInsert) error {
	_ = ctx
	_ = scanRunID
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return nil
	}
	final := domain.FinalDecisionDTO{
		ID:                  f.dto.ID,
		FinalVerdict:        fin.FinalVerdict,
		FinalConfidence:     fin.FinalConfidence,
		DecisionSource:      fin.DecisionSource,
		RequiresHumanReview: fin.RequiresHumanReview,
		Explanation:         fin.Explanation,
	}
	f.final = &final
	return nil
}

func (s *MemoryStore) ApplyManualDecision(ctx context.Context, findingID uuid.UUID, fin FinalInsert) (domain.AnalyzeResultDTO, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()

	f, ok := s.findings[findingID]
	if !ok {
		return domain.AnalyzeResultDTO{}, ErrNotFound
	}

	final := domain.FinalDecisionDTO{
		ID:                  f.dto.ID,
		FinalVerdict:        fin.FinalVerdict,
		FinalConfidence:     fin.FinalConfidence,
		DecisionSource:      fin.DecisionSource,
		RequiresHumanReview: fin.RequiresHumanReview,
		Explanation:         fin.Explanation,
	}
	f.final = &final

	if r, ok := s.runs[f.scanRunID]; ok {
		r.totals = s.calculateTotalsLocked(f.scanRunID)
	}

	return s.findingToDTO(findingID, f), nil
}

func (s *MemoryStore) FinishScanRun(ctx context.Context, scanRunID uuid.UUID, totals Totals, status string) error {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runs[scanRunID]
	if !ok {
		return nil
	}
	r.status = status
	r.totals = totals
	return nil
}

func (s *MemoryStore) calculateTotalsLocked(scanRunID uuid.UUID) Totals {
	var totals Totals
	for _, f := range s.findings {
		if f.scanRunID != scanRunID {
			continue
		}
		totals.Total++
		if f.final == nil {
			totals.Review++
			continue
		}
		switch f.final.FinalVerdict {
		case "TP":
			totals.TP++
		case "FP":
			totals.FP++
		default:
			totals.Review++
		}
	}
	return totals
}

func (s *MemoryStore) GetScanRun(ctx context.Context, id uuid.UUID) (ScanRunRow, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.runs[id]
	if !ok {
		return ScanRunRow{}, ErrNotFound
	}
	return ScanRunRow{
		ID:            id,
		Source:        r.source,
		Status:        r.status,
		CreatedAt:     r.createdAt,
		UpdatedAt:     time.Now().UTC(),
		TotalFindings: r.totals.Total,
		TotalTP:       r.totals.TP,
		TotalFP:       r.totals.FP,
		TotalReview:   r.totals.Review,
	}, nil
}

func (s *MemoryStore) ListFindingResults(ctx context.Context, scanRunID uuid.UUID) ([]domain.AnalyzeResultDTO, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []domain.AnalyzeResultDTO
	for fid, f := range s.findings {
		if f.scanRunID != scanRunID {
			continue
		}
		out = append(out, s.findingToDTO(fid, f))
	}
	if len(out) == 0 {
		if _, ok := s.runs[scanRunID]; !ok {
			return nil, ErrNotFound
		}
	}
	return out, nil
}

func (s *MemoryStore) GetFindingResult(ctx context.Context, findingID uuid.UUID) (domain.AnalyzeResultDTO, error) {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.findings[findingID]
	if !ok {
		return domain.AnalyzeResultDTO{}, ErrNotFound
	}
	return s.findingToDTO(findingID, f), nil
}

func (s *MemoryStore) findingToDTO(fid uuid.UUID, f *memoryFinding) domain.AnalyzeResultDTO {
	final := domain.FinalDecisionDTO{
		ID:                  f.dto.ID,
		FinalVerdict:        "REVIEW",
		DecisionSource:      "manual",
		RequiresHumanReview: true,
	}
	if f.final != nil {
		final = *f.final
	}
	stages := append([]domain.StageResultEnvelope(nil), f.stages...)
	return domain.AnalyzeResultDTO{
		ID:           f.dto.ID,
		Fingerprint:  f.dto.Fingerprint,
		RuleID:       f.dto.RuleID,
		FilePath:     f.dto.FilePath,
		StartLine:    f.dto.StartLine,
		Final:        final,
		StageResults: stages,
	}
}
