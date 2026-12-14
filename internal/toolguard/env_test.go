package toolguard

import (
	"strings"
	"testing"
)

func TestSanitizedEnvDropsCredentialsAndKeepsTooling(t *testing.T) {
	t.Setenv("PATH", "/usr/bin")
	t.Setenv("HOME", "/home/operator")
	t.Setenv("LANG", "en_US.UTF-8")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8788")
	t.Setenv("STREETZ_PG_DSN", "postgres://streetz:secret@db:5432/streetz")
	t.Setenv("STREETZ_LLM_MODEL", "model")
	t.Setenv("OPENAI_API_KEY", "sk-test")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-test")
	t.Setenv("POSTGRES_PASSWORD", "secret")
	t.Setenv("PGPASSWORD", "secret")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("SOMETHING_TOKEN", "secret")
	t.Setenv("SSH_AUTH_SOCK", "/tmp/agent.sock")

	env := SanitizedEnv()
	seen := map[string]string{}
	for _, kv := range env {
		name, value, _ := strings.Cut(kv, "=")
		seen[name] = value
	}

	for _, name := range []string{"PATH", "HOME", "LANG", "HTTP_PROXY"} {
		if _, ok := seen[name]; !ok {
			t.Errorf("SanitizedEnv dropped %s, which tools need", name)
		}
	}
	for name := range seen {
		if sensitiveEnvName(name) {
			t.Errorf("SanitizedEnv leaked %s", name)
		}
	}
}

func TestSanitizedEnvSessionOverridesWin(t *testing.T) {
	t.Setenv("PATH", "/usr/bin")
	merged := mergedEnv([]string{"HTTP_PROXY=http://127.0.0.1:8788", "SSL_CERT_FILE=/tmp/ca.pem"})
	var proxy, ca string
	for _, kv := range merged {
		if strings.HasPrefix(kv, "HTTP_PROXY=") {
			proxy = kv
		}
		if strings.HasPrefix(kv, "SSL_CERT_FILE=") {
			ca = kv
		}
	}
	if proxy != "HTTP_PROXY=http://127.0.0.1:8788" || ca != "SSL_CERT_FILE=/tmp/ca.pem" {
		t.Fatalf("session environment not preserved: proxy=%q ca=%q", proxy, ca)
	}
	for _, kv := range merged {
		if strings.HasPrefix(kv, "STREETZ_") {
			t.Fatalf("application configuration leaked into tool environment: %q", kv)
		}
	}
}
