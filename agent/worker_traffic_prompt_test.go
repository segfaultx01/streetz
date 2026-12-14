package agent

import (
	"strings"
	"testing"
)

func TestWorkerTrafficBlockNamesProxyAwareTools(t *testing.T) {
	if got := workerTrafficBlock(""); got != "" {
		t.Fatalf("without a recording proxy the block must be empty, got %q", got)
	}
	if got := workerSystem("", "", "/data", "/run"); strings.Contains(got, "Traffic recording is on") {
		t.Fatal("forward-proxy-only setup must not claim traffic recording")
	}
	block := workerSystem("http://127.0.0.1:8788", "/ca.pem", "/data", "/run")
	for _, want := range []string{"recording proxy http://127.0.0.1:8788", "-proxy http://127.0.0.1:8788", "--proxy http://127.0.0.1:8788", "katana and dalfox ignore the environment", "nuclei also ignores the environment but must run without a proxy", "traffic_search"} {
		if !strings.Contains(block, want) {
			t.Errorf("worker system prompt missing %q", want)
		}
	}
}
