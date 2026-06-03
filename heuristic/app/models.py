from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class FindingDTO(BaseModel):
    id: str
    Fingerprint: str
    ruleId: str
    file_path: str
    startLine: int = Field(ge=1)
    endLine: Optional[int] = Field(default=None, ge=1)
    startColumn: Optional[int] = Field(default=None, ge=1)
    endColumn: Optional[int] = Field(default=None, ge=1)
    Secret: Optional[str] = None
    Match: str
    Entropy: Optional[float] = None


SignalName = Literal[
    "path_test_demo",
    "low_entropy",
    "too_short",
    "high_entropy",
    "key_like",
    "repeated_patterns",
]

SignalDirection = Literal["positive", "negative"]
WeightID = Literal["w1", "w2", "w3", "w4", "w5", "w6"]


class HeuristicSignalDTO(BaseModel):
    name: SignalName
    direction: SignalDirection
    intensity: float = Field(ge=0.0)
    weight_id: WeightID
    score: Optional[float] = None


ConfidenceLevel = Literal["high_fp", "high_tp", "uncertain"]
Verdict = Literal["FP", "TP", "UNKNOWN"]


class HeuristicResultDTO(BaseModel):
    id: str
    signals: list[HeuristicSignalDTO]
    heuristic_score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    confidence_level: ConfidenceLevel
    heuristic_verdict: Verdict
    explanation: Optional[str] = None


class AnalyzeResponseDTO(BaseModel):
    results: list[HeuristicResultDTO]

