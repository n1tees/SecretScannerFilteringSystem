package context

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"mws-ai-dev-server/internal/domain"
)

func LocalContext(repoRoot, filePath string, line int, radius int) (domain.CodeContextDTO, error) {
	if repoRoot == "" {
		return domain.CodeContextDTO{}, errors.New("REPO_ROOT not set")
	}
	if line <= 0 {
		return domain.CodeContextDTO{}, errors.New("invalid line")
	}
	if radius <= 0 {
		radius = 10
	}

	clean := filepath.Clean(filePath)
	clean = strings.TrimPrefix(clean, string(filepath.Separator))
	full := filepath.Join(repoRoot, clean)

	f, err := os.Open(full)
	if err != nil {
		return domain.CodeContextDTO{}, err
	}
	defer f.Close()

	start := line - radius
	if start < 1 {
		start = 1
	}
	end := line + radius

	sc := bufio.NewScanner(f)
	ln := 0
	lines := make([]string, 0, end-start+1)
	for sc.Scan() {
		ln++
		if ln < start {
			continue
		}
		if ln > end {
			break
		}
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return domain.CodeContextDTO{}, err
	}
	if len(lines) == 0 {
		return domain.CodeContextDTO{}, errors.New("empty context")
	}
	return domain.CodeContextDTO{
		SnippetStartLine: start,
		SnippetEndLine:   start + len(lines) - 1,
		Lines:            lines,
	}, nil
}

