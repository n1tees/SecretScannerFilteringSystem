package context

import (
	"encoding/json"
	"errors"
	"os"

	"mws-ai-dev-server/internal/domain"
)

type EmulationStore struct {
	byID         map[string]domain.CodeContextDTO
	byFingerprint map[string]domain.CodeContextDTO
}

type emulationFile struct {
	Version int            `json:"version"`
	Items   []emulationItem `json:"items"`
}

type emulationItem struct {
	ID          string `json:"id"`
	Fingerprint string `json:"Fingerprint"`
	FindingLine int    `json:"finding_line"`
	FilePath    string `json:"file_path"`
	Lines       []struct {
		LineNoInSnippet int    `json:"line_no_in_snippet"`
		Text            string `json:"text"`
	} `json:"lines"`
}

func LoadEmulation(path string) (*EmulationStore, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f emulationFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}

	s := &EmulationStore{
		byID:         make(map[string]domain.CodeContextDTO, len(f.Items)),
		byFingerprint: make(map[string]domain.CodeContextDTO, len(f.Items)),
	}

	for _, it := range f.Items {
		lines := make([]string, 0, len(it.Lines))
		for _, l := range it.Lines {
			lines = append(lines, l.Text)
		}

		// convention: snippet line 11 corresponds to finding_line
		snippetStart := it.FindingLine - 10
		if snippetStart < 1 {
			snippetStart = 1
		}
		snippetEnd := snippetStart + len(lines) - 1

		ctx := domain.CodeContextDTO{
			SnippetStartLine: snippetStart,
			SnippetEndLine:   snippetEnd,
			Lines:            lines,
		}

		if it.ID != "" {
			s.byID[it.ID] = ctx
		}
		if it.Fingerprint != "" {
			s.byFingerprint[it.Fingerprint] = ctx
		}
	}

	return s, nil
}

func (s *EmulationStore) Get(findingID, fingerprint string) (domain.CodeContextDTO, error) {
	if s == nil {
		return domain.CodeContextDTO{}, errors.New("emulation store not loaded")
	}
	if findingID != "" {
		if v, ok := s.byID[findingID]; ok {
			return v, nil
		}
	}
	if fingerprint != "" {
		if v, ok := s.byFingerprint[fingerprint]; ok {
			return v, nil
		}
	}
	return domain.CodeContextDTO{}, errors.New("context not found")
}

