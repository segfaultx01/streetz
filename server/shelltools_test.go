package server

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"streetz/agent"
	"streetz/db"
	"streetz/internal/toolguard"
)

func TestShellToolAvailableFollowsInstalledBinary(t *testing.T) {
	prior := toolBinaryLookup
	t.Cleanup(func() { toolBinaryLookup = prior })
	toolBinaryLookup = func(name string) (string, error) {
		if name == "present" {
			return "/usr/bin/present", nil
		}
		return "", exec.ErrNotFound
	}
	cases := []struct {
		name string
		exec string
		want bool
	}{
		{"installed", `{"binary":"present"}`, true},
		{"missing", `{"binary":"absent"}`, false},
		{"declaration without binary", `{}`, true},
		{"invalid exec", `[1]`, true},
		{"blank binary", `{"binary":"  "}`, true},
	}
	for _, c := range cases {
		row := &db.Tool{Kind: "shell", Enabled: true, Exec: json.RawMessage(c.exec)}
		if got := shellToolAvailable(row); got != c.want {
			t.Errorf("%s: available=%v, want %v", c.name, got, c.want)
		}
	}
}

func TestBashDescriptionListsOnlyInstalledShellTools(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	td := t.TempDir()
	New(ctx, m, td, td, td)
	t.Cleanup(func() { agent.ToolResolve = nil })

	key := "shprobe_test"
	missing := "shprobe_missing_test"
	cleanupRows := func() { _ = m.pg.DeleteCustomTool(key); _ = m.pg.DeleteCustomTool(missing) }
	t.Cleanup(cleanupRows)
	cleanupRows()
	for key, binary := range map[string]string{key: "sh", missing: "streetz_missing_probe"} {
		if err := m.pg.CreateCustomTool(&db.Tool{Key: key, Description: "probe " + binary, Agents: []string{"worker"}, Enabled: true, Kind: "shell", Exec: json.RawMessage(`{"binary":"` + binary + `"}`)}); err != nil {
			t.Fatal(err)
		}
	}

	describe := func() string {
		for _, tool := range agent.ToolResolve(context.Background(), "worker", []actool.CoreTool{toolguard.NewBash()}) {
			if tool.Name() == "Bash" {
				return tool.Description()
			}
		}
		t.Fatal("Bash tool missing from resolved tools")
		return ""
	}
	desc := describe()
	if !strings.Contains(desc, "- "+key+":") {
		t.Fatalf("installed tool missing from Bash description: %s", desc)
	}
	if strings.Contains(desc, "- "+missing+":") {
		t.Fatalf("tool without binary is advertised: %s", desc)
	}
	rows, err := m.pg.ListTools()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		binary := shellToolBinary(row.Exec)
		if row.Kind != "shell" || binary == "" || !row.Enabled {
			continue
		}
		_, lookupErr := exec.LookPath(binary)
		if advertised := strings.Contains(desc, "- "+row.Key+":"); advertised != (lookupErr == nil) {
			t.Fatalf("%s (binary %s): advertised=%v, installed=%v", row.Key, binary, advertised, lookupErr == nil)
		}
	}
	prior := toolBinaryLookup
	toolBinaryLookup = func(string) (string, error) { return "", exec.ErrNotFound }
	t.Cleanup(func() { toolBinaryLookup = prior })
	if desc := describe(); strings.Contains(desc, "- "+key+":") {
		t.Fatal("tool advertised although its binary is missing")
	}
}

func TestBashWordlistHintFollowsTheDirectory(t *testing.T) {
	priorDir, priorOnce, priorText := wordlistDir, wordlistOnce, wordlistHintText
	t.Cleanup(func() { wordlistDir, wordlistOnce, wordlistHintText = priorDir, priorOnce, priorText })
	missing := filepath.Join(t.TempDir(), "none")
	wordlistDir, wordlistOnce, wordlistHintText = missing, &sync.Once{}, ""
	if got := bashWordlistHint(); got != "" {
		t.Fatalf("missing directory produced a hint: %q", got)
	}
	present := t.TempDir()
	if err := os.WriteFile(filepath.Join(present, "common.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wordlistDir, wordlistOnce, wordlistHintText = present, &sync.Once{}, ""
	hint := bashWordlistHint()
	if !strings.Contains(hint, present) || !strings.Contains(hint, "passwords/") {
		t.Fatalf("hint: %q", hint)
	}
	if bashWordlistHint() != hint {
		t.Fatal("hint must be computed once")
	}
}
