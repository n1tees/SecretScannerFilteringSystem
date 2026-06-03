package pipeline

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"mws-ai-dev-server/internal/domain"
)

type Clients struct {
	HeuristicURL string
	MLURL        string
	LLMURL       string
	HTTP         *http.Client
}

func NewClients(heuristicURL, mlURL, llmURL string) *Clients {
	timeout := 30 * time.Second
	if v := os.Getenv("DOWNSTREAM_TIMEOUT_S"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}
	return &Clients{
		HeuristicURL: heuristicURL,
		MLURL:        mlURL,
		LLMURL:       llmURL,
		HTTP: &http.Client{
			Timeout: timeout,
		},
	}
}

func (c *Clients) HeuristicAnalyze(ctx context.Context, findings []domain.FindingDTO) ([]domain.HeuristicResultDTO, error) {
	payload, err := json.Marshal(findings)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.HeuristicURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("heuristic status %d", resp.StatusCode)
	}

	var env domain.HeuristicAnalyzeResponse
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	return env.Results, nil
}

func (c *Clients) MLPredict(ctx context.Context, items []domain.MLPredictItem) ([]domain.MLResultDTO, error) {
	payload, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.MLURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml status %d", resp.StatusCode)
	}
	var env domain.MLPredictResponse
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	return env.Results, nil
}

func (c *Clients) LLMClassify(ctx context.Context, reqBody domain.LLMClassifyRequest) ([]domain.LLMResultDTO, error) {
	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.LLMURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("llm status %d", resp.StatusCode)
	}
	var env domain.LLMClassifyResponse
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return nil, err
	}
	return env.Results, nil
}

