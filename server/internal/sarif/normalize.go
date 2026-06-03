package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"

	"mws-ai-dev-server/internal/domain"
)

type props struct {
	ID          string   `json:"id"`
	Fingerprint string   `json:"Fingerprint"`
	Fingerprint2 string  `json:"fingerprint"`
	Match       string   `json:"Match"`
	Secret      *string  `json:"Secret"`
	Entropy     *float64 `json:"Entropy"`
	Snippet     string   `json:"snippet"`
}

func Normalize(report Report) ([]domain.FindingDTO, error) {
	out := make([]domain.FindingDTO, 0)
	for _, run := range report.Runs {
		for _, res := range run.Results {
			var p props
			if len(res.Properties) > 0 && string(res.Properties) != "null" {
				_ = json.Unmarshal(res.Properties, &p)
			}

			for _, loc := range res.Locations {
				r := loc.PhysicalLocation.Region
				if r.StartLine <= 0 {
					continue
				}

				filePath := loc.PhysicalLocation.ArtifactLocation.URI
				match := firstNonEmpty(p.Match, p.Snippet, res.Message.Text)
				match = strings.TrimSpace(match)
				if match == "" {
					continue
				}

				fingerprint := strings.TrimSpace(firstNonEmpty(p.Fingerprint, p.Fingerprint2))
				if fingerprint == "" {
					fingerprint = deriveFingerprint(res.RuleID, filePath, r.StartLine, match)
				}

				id := strings.TrimSpace(p.ID)
				if id == "" {
					id = deriveID(fingerprint)
				} else if _, err := uuid.Parse(id); err != nil {
					// DB uses UUID ids; keep emulation lookup via Fingerprint, but id must be UUID for storage.
					id = deriveID(fingerprint)
				}

				dto := domain.FindingDTO{
					ID:          id,
					Fingerprint: fingerprint,
					RuleID:      res.RuleID,
					FilePath:    filePath,
					StartLine:   r.StartLine,
					Match:       match,
					Secret:      p.Secret,
					Entropy:     p.Entropy,
				}

				if r.EndLine > 0 {
					v := r.EndLine
					dto.EndLine = &v
				}
				if r.StartColumn > 0 {
					v := r.StartColumn
					dto.StartColumn = &v
				}
				if r.EndColumn > 0 {
					v := r.EndColumn
					dto.EndColumn = &v
				}

				out = append(out, dto)
			}
		}
	}
	return out, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func deriveFingerprint(ruleID, filePath string, startLine int, match string) string {
	h := sha256.Sum256([]byte(ruleID + "\n" + filePath + "\n" + itoa(startLine) + "\n" + match))
	return hex.EncodeToString(h[:])
}

func deriveID(fingerprint string) string {
	// deterministic UUIDv5-like from sha256: take first 16 bytes
	sum := sha256.Sum256([]byte("finding:" + fingerprint))
	b := sum[:16]
	u, _ := uuid.FromBytes(b)
	return u.String()
}

func itoa(i int) string {
	// tiny int->string without fmt (hot path)
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [32]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

