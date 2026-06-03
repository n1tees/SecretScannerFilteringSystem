-- db/init.sql
-- Minimal, traceable schema for cascade processing.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =========================
-- scan_run: one uploaded SARIF + processing run
-- =========================
CREATE TABLE IF NOT EXISTS scan_run (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  -- where did this run come from
  source VARCHAR(64) NOT NULL DEFAULT 'api', -- api | ci | manual

  -- repo metadata (optional, for future prod mode)
  project VARCHAR(255),
  repository VARCHAR(512),
  branch VARCHAR(255),
  commit_sha VARCHAR(64),

  status VARCHAR(32) NOT NULL DEFAULT 'processing', -- processing | done | failed

  total_findings INT NOT NULL DEFAULT 0,
  total_tp INT NOT NULL DEFAULT 0,
  total_fp INT NOT NULL DEFAULT 0,
  total_review INT NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_scan_run_status ON scan_run(status);
CREATE INDEX IF NOT EXISTS idx_scan_run_created_at ON scan_run(created_at);

-- =========================
-- finding: one scanner match (normalized)
-- =========================
CREATE TABLE IF NOT EXISTS finding (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_run_id UUID NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  -- core location + rule
  rule_id VARCHAR(255) NOT NULL,
  file_path TEXT NOT NULL,
  start_line INT NOT NULL,
  end_line INT,
  start_column INT,
  end_column INT,

  -- stable identity for dedup/trace
  fingerprint TEXT NOT NULL,

  -- stored value (prefer masked in prod, raw ok in synthetic dataset)
  secret TEXT,
  match TEXT NOT NULL,
  entropy DOUBLE PRECISION,

  -- optional git metadata
  commit_sha VARCHAR(64),
  author TEXT,
  email TEXT,
  commit_date TIMESTAMPTZ,
  commit_message TEXT,

  tags JSONB,
  symlink_file TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_finding_scan_run_fingerprint ON finding(scan_run_id, fingerprint);
CREATE INDEX IF NOT EXISTS idx_finding_scan_run ON finding(scan_run_id);
CREATE INDEX IF NOT EXISTS idx_finding_rule_id ON finding(rule_id);
CREATE INDEX IF NOT EXISTS idx_finding_file_path ON finding(file_path);

-- =========================
-- stage_result: one stage output for a finding
-- =========================
CREATE TABLE IF NOT EXISTS stage_result (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_run_id UUID NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  finding_id UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  stage VARCHAR(16) NOT NULL, -- heuristic | ml | llm
  stage_order SMALLINT NOT NULL, -- 1,2,3

  status VARCHAR(32) NOT NULL DEFAULT 'ok', -- ok | error | skipped

  verdict VARCHAR(16) NOT NULL, -- TP | FP | UNKNOWN
  confidence DOUBLE PRECISION, -- 0..1 (optional)

  -- full structured output (signals, probabilities, explanation, thresholds)
  payload JSONB
);

CREATE INDEX IF NOT EXISTS idx_stage_result_finding ON stage_result(finding_id);
CREATE INDEX IF NOT EXISTS idx_stage_result_scan_run ON stage_result(scan_run_id);
CREATE INDEX IF NOT EXISTS idx_stage_result_stage ON stage_result(stage, status);

-- =========================
-- final_decision: final output for a finding
-- =========================
CREATE TABLE IF NOT EXISTS final_decision (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  scan_run_id UUID NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
  finding_id UUID NOT NULL REFERENCES finding(id) ON DELETE CASCADE,

  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

  final_verdict VARCHAR(16) NOT NULL, -- TP | FP | REVIEW
  final_confidence DOUBLE PRECISION,
  decision_source VARCHAR(16) NOT NULL, -- heuristic | ml | llm | manual
  requires_human_review BOOLEAN NOT NULL DEFAULT FALSE,
  explanation TEXT,

  -- optional: store full aggregated view
  payload JSONB
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_final_decision_finding ON final_decision(finding_id);
CREATE INDEX IF NOT EXISTS idx_final_decision_scan_run ON final_decision(scan_run_id);

