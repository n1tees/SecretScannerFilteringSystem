package domain

type FindingDTO struct {
	ID          string   `json:"id"`
	Fingerprint string   `json:"Fingerprint"`
	RuleID      string   `json:"ruleId"`
	FilePath    string   `json:"file_path"`
	StartLine   int      `json:"startLine"`
	EndLine     *int     `json:"endLine,omitempty"`
	StartColumn *int     `json:"startColumn,omitempty"`
	EndColumn   *int     `json:"endColumn,omitempty"`
	Secret      *string  `json:"Secret,omitempty"`
	Match       string   `json:"Match"`
	Entropy     *float64 `json:"Entropy,omitempty"`
}

type CodeContextDTO struct {
	SnippetStartLine int      `json:"snippet_start_line"`
	SnippetEndLine   int      `json:"snippet_end_line"`
	Lines            []string `json:"lines"`
}

type HeuristicSignalDTO struct {
	Name      string   `json:"name"`
	Direction string   `json:"direction"`
	Intensity float64  `json:"intensity"`
	WeightID  string   `json:"weight_id"`
	Score     *float64 `json:"score,omitempty"`
}

type HeuristicResultDTO struct {
	ID               string               `json:"id"`
	Signals          []HeuristicSignalDTO `json:"signals"`
	HeuristicScore   *float64             `json:"heuristic_score,omitempty"`
	ConfidenceLevel  string               `json:"confidence_level"`
	HeuristicVerdict string               `json:"heuristic_verdict"`
	Explanation      *string              `json:"explanation,omitempty"`
}

type HeuristicAnalyzeResponse struct {
	Results []HeuristicResultDTO `json:"results"`
}

type MLPredictItem struct {
	ID        string   `json:"id"`
	RuleID    string   `json:"ruleId"`
	FilePath  string   `json:"file_path"`
	StartLine int      `json:"startLine"`
	Secret    *string  `json:"Secret,omitempty"`
	Match     string   `json:"Match"`
	Entropy   *float64 `json:"Entropy,omitempty"`
	Heuristic struct {
		Signals         []HeuristicSignalDTO `json:"signals"`
		HeuristicScore  *float64             `json:"heuristic_score,omitempty"`
		ConfidenceLevel string               `json:"confidence_level"`
	} `json:"heuristic"`
}

type MLResultDTO struct {
	ID           string  `json:"id"`
	MLVerdict    string  `json:"ml_verdict"`
	MLConfidence float64 `json:"ml_confidence"`
	NextStage    string  `json:"next_stage"`
}

type MLPredictResponse struct {
	Results []MLResultDTO `json:"results"`
}

type LLMClassifyItem struct {
	ID        string   `json:"id"`
	RuleID    string   `json:"ruleId"`
	FilePath  string   `json:"file_path"`
	StartLine int      `json:"startLine"`
	Secret    *string  `json:"Secret,omitempty"`
	Match     string   `json:"Match"`
	Entropy   *float64 `json:"Entropy,omitempty"`

	CodeContext CodeContextDTO     `json:"code_context"`
	Heuristic   HeuristicResultDTO `json:"heuristic"`
	ML          struct {
		MLVerdict    string  `json:"ml_verdict"`
		MLConfidence float64 `json:"ml_confidence"`
	} `json:"ml"`
}

type LLMClassifyRequest struct {
	Findings []LLMClassifyItem `json:"findings"`
}

type LLMResultDTO struct {
	ID             string  `json:"id"`
	LLMVerdict     string  `json:"llm_verdict"`
	LLMConfidence  float64 `json:"llm_confidence"`
	LLMExplanation *string `json:"llm_explanation,omitempty"`
	NextStage      string  `json:"next_stage"`
}

type LLMClassifyResponse struct {
	Results []LLMResultDTO `json:"results"`
}

type FinalDecisionDTO struct {
	ID                  string   `json:"id"`
	FinalVerdict        string   `json:"final_verdict"`
	FinalConfidence     *float64 `json:"final_confidence,omitempty"`
	DecisionSource      string   `json:"decision_source"`
	RequiresHumanReview bool     `json:"requires_human_review"`
	Explanation         *string  `json:"explanation,omitempty"`
}

type ManualDecisionRequestDTO struct {
	FinalVerdict    string   `json:"final_verdict"`
	FinalConfidence *float64 `json:"final_confidence,omitempty"`
	Explanation     *string  `json:"explanation,omitempty"`
	Reviewer        *string  `json:"reviewer,omitempty"`
}

type StageResultEnvelope struct {
	Stage      string  `json:"stage"`
	Payload    any     `json:"payload"`
	StartedAt  *string `json:"started_at,omitempty"`
	FinishedAt *string `json:"finished_at,omitempty"`
}

type AnalyzeResultDTO struct {
	ID           string                `json:"id"`
	Fingerprint  string                `json:"Fingerprint"`
	RuleID       string                `json:"ruleId"`
	FilePath     string                `json:"file_path"`
	StartLine    int                   `json:"startLine"`
	Final        FinalDecisionDTO      `json:"final"`
	StageResults []StageResultEnvelope `json:"stage_results"`
}

type AnalyzeResponseDTO struct {
	ScanRunID string             `json:"scan_run_id,omitempty"`
	Results   []AnalyzeResultDTO `json:"results"`
}

type ScanRunSummaryDTO struct {
	ID            string `json:"id"`
	Source        string `json:"source"`
	Status        string `json:"status"`
	CreatedAt     string `json:"created_at"`
	UpdatedAt     string `json:"updated_at"`
	TotalFindings int    `json:"total_findings"`
	TotalTP       int    `json:"total_tp"`
	TotalFP       int    `json:"total_fp"`
	TotalReview   int    `json:"total_review"`
}

type ScanRunResponseDTO struct {
	ScanRun ScanRunSummaryDTO  `json:"scan_run"`
	Results []AnalyzeResultDTO `json:"results"`
}
