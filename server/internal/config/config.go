package config

import (
	"os"
)

type Config struct {
	AppEnv     string
	ServerPort string
	ServerAPIKey string

	DBHost     string
	DBPort     string
	DBUser     string
	DBPassword string
	DBName     string

	HeuristicURL string
	MLURL        string
	LLMURL       string

	CodeContextEmulationPath string
	RepoRoot                 string
}

func Load() Config {
	return Config{
		AppEnv:     getenv("APP_ENV", "dev"),
		ServerPort: getenv("SERVER_PORT", "9000"),
		ServerAPIKey: os.Getenv("SERVER_API_KEY"),

		DBHost:     getenv("DB_HOST", "postgres"),
		DBPort:     getenv("DB_PORT", "5432"),
		DBUser:     getenv("DB_USER", "mws"),
		DBPassword: getenv("DB_PASSWORD", "mws"),
		DBName:     getenv("DB_NAME", "mws_ai"),

		HeuristicURL: getenv("HEURISTIC_URL", "http://heuristic:8080/analyze"),
		MLURL:        getenv("ML_URL", "http://ml:5000/predict"),
		LLMURL:       getenv("LLM_URL", "http://llm:8000/classify-findings"),

		CodeContextEmulationPath: getenv("CODE_CONTEXT_EMULATION_PATH", "/app/dev/dataset/source_code_emulation.json"),
		RepoRoot:                 getenv("REPO_ROOT", ""),
	}
}

func getenv(k, def string) string {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	return v
}

