package db

import (
	"encoding/json"
	"testing"
)

func TestSeedBuiltinLabTools(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if err := d.seedBuiltinShellTools(); err != nil {
		t.Fatal(err)
	}
	if err := d.disableRetiredApprovalRules(); err != nil {
		t.Fatal(err)
	}
	var ruleCount int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules`).Scan(&ruleCount); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltinShellTools(); err != nil {
		t.Fatal(err)
	}
	if err := d.disableRetiredApprovalRules(); err != nil {
		t.Fatal(err)
	}
	var again int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules`).Scan(&again); err != nil {
		t.Fatal(err)
	}
	if again != ruleCount {
		t.Fatalf("second seed changed the rule count: %d -> %d", ruleCount, again)
	}

	for _, tool := range labShellTools {
		row, err := d.GetTool(tool.key)
		if err != nil || row == nil {
			t.Fatalf("shell tool %s missing: %v", tool.key, err)
		}
		if row.System || !row.Enabled || row.Kind != "shell" || row.Description != tool.description {
			t.Fatalf("shell tool %s: %+v", tool.key, row)
		}
		for _, agent := range labShellToolAgents {
			found := false
			for _, bound := range row.Agents {
				found = found || bound == agent
			}
			if !found {
				t.Fatalf("shell tool %s is not bound to %s: %v", tool.key, agent, row.Agents)
			}
		}
		if got := shellToolBinaryName(t, row.Exec); got != tool.key {
			t.Fatalf("shell tool %s declares binary %q", tool.key, got)
		}
	}

	var enabled int
	if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE enabled AND action='ask' AND name = ANY($1)`, retiredApprovalRules).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatalf("%d retired approval rules are still enabled", enabled)
	}

	for skill, agents := range builtinSkillVisibility {
		for _, agent := range agents {
			var visible int
			if err := d.QueryRow(`SELECT count(*) FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id WHERE a.key=$1 AND v.skill_name=$2 AND v.enabled`, agent, skill).Scan(&visible); err != nil {
				t.Fatal(err)
			}
			if visible != 1 {
				t.Fatalf("skill %s not visible to %s", skill, agent)
			}
		}
	}
}

func shellToolBinaryName(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var spec map[string]string
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("exec is not an object: %v", err)
	}
	return spec["binary"]
}

func TestUpdateCustomToolKeepsShellBinary(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	key := "ct_shell_binary_probe"
	_ = d.DeleteCustomTool(key)
	in := &Tool{Key: key, Description: "before", Agents: []string{"worker"}, Enabled: true, Kind: "shell", Exec: json.RawMessage(`{"binary":"zz_missing_binary"}`)}
	if err := d.CreateCustomTool(in); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteCustomTool(key) })
	in.Description = "after"
	in.Exec = json.RawMessage(`{}`)
	if err := d.UpdateCustomTool(in); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetTool(key)
	if err != nil || got == nil {
		t.Fatalf("get after update: %v", err)
	}
	if got.Description != "after" || shellToolBinaryName(t, got.Exec) != "zz_missing_binary" {
		t.Fatalf("shell binary lost on update: %+v", got)
	}
	in.Kind = "command"
	in.Exec = json.RawMessage(`{"command":"echo hi"}`)
	if err := d.UpdateCustomTool(in); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetTool(key)
	if err != nil || got == nil {
		t.Fatalf("get after kind change: %v", err)
	}
	if got.Kind != "command" || shellToolBinaryName(t, got.Exec) != "" {
		t.Fatalf("exec must follow the new kind: %+v", got)
	}
}
