package toolguard

import (
	"os"
	"strings"
)

var sensitiveEnvPrefixes = []string{
	"STREETZ_",
	"POSTGRES_",
	"PG",
	"DATABASE_URL",
	"AWS_",
	"AZURE_",
	"GOOGLE_",
	"GCP_",
	"OPENAI_",
	"ANTHROPIC_",
	"GEMINI_",
	"DEEPSEEK_",
}

var sensitiveEnvNames = map[string]bool{
	"KUBECONFIG":         true,
	"SSH_AUTH_SOCK":      true,
	"SSH_AGENT_PID":      true,
	"DOCKER_AUTH_CONFIG": true,
	"NETRC":              true,
}

var sensitiveEnvSuffixes = []string{
	"_API_KEY",
	"_SECRET",
	"_PASSWORD",
	"_PASSWD",
	"_TOKEN",
	"_CREDENTIAL",
	"_CREDENTIALS",
	"_PRIVATE_KEY",
	"_DSN",
}

func sensitiveEnvName(name string) bool {
	n := strings.ToUpper(name)
	if sensitiveEnvNames[n] {
		return true
	}
	for _, prefix := range sensitiveEnvPrefixes {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	for _, suffix := range sensitiveEnvSuffixes {
		if strings.HasSuffix(n, suffix) {
			return true
		}
	}
	return false
}

func SanitizedEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if sensitiveEnvName(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}
