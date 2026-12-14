package llmdsml

import (
	"context"
	"encoding/json"
	"iter"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

func dsml(s string) string {
	return strings.ReplaceAll(s, "|DSML|", "\uFF5CDSML\uFF5C")
}

const scopeBlock = `<|DSML| calls>
<|DSML| invoke name="add_task_scope">
<|DSML| parameter name="reason" string="true">The task explicitly states "The only target is http://streetz-lab-target:8080", giving the exact hostname streetz-lab-target.</|DSML| parameter>
<|DSML| parameter name="kind" string="true">subdomain</|DSML| parameter>
<|DSML| parameter name="value" string="true">streetz-lab-target</|DSML| parameter>
</|DSML| invoke>
<|DSML| invoke name="set_constraints">
<|DSML| parameter name="constraints" string="false">[{"text": "Only test the target http://streetz-lab-target:8080 (port 8080 on host streetz-lab-target); do not scan any other host.", "type": "allow"}, {"text": "Do not brute-force anything.", "type": "deny"}, {"text": "Fetch the home page only once with curl; do not perform additional requests or scans.", "type": "deny"}]</|DSML| parameter>
</|DSML| invoke>
<|DSML| invoke name="set_goals">
<|DSML| parameter name="text" string="true">Fetch the home page of http://streetz-lab-target:8080 once with curl and record the HTTP status code and page title as a fact.</|DSML| parameter>
<|DSML| parameter name="vulnclass" string="true"></|DSML| parameter>
</|DSML| invoke>
</|DSML| calls>
`

const intentBlock = `
<|DSML| calls>
<|DSML| invoke name="add_intent">
<|DSML| parameter name="summary" string="true">Fetch http://streetz-lab-target:8080/ exactly once with curl, record the HTTP status code and the page <title> as a fact, then finish.</|DSML| parameter>
<|DSML| parameter name="priority" string="false">8</|DSML| parameter>
</|DSML| invoke>
</|DSML| calls>
`

type fakeProvider struct {
	deltas  []string
	stop    string
	message llm.Message
}

func (f fakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, delta := range f.deltas {
			if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: delta}, nil) {
				return
			}
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: f.stop}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (f fakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return f.message, f.stop, llm.Usage{}, nil
}

func bytesOf(s string) []string {
	out := make([]string, len(s))
	for i := 0; i < len(s); i++ {
		out[i] = s[i : i+1]
	}
	return out
}

func runStream(t *testing.T, prov llm.Provider) (*llm.Accumulator, llm.Message) {
	t.Helper()
	acc := llm.NewAccumulator()
	for ev, err := range prov.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		acc.Add(ev)
	}
	return acc, acc.Message()
}

func sameJSON(t *testing.T, got json.RawMessage, want string) bool {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("input is not JSON: %v (%s)", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("fixture is not JSON: %v", err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("input = %s, want %s", got, want)
		return false
	}
	return true
}

func TestExtractModelSamples(t *testing.T) {
	prose := "I'll register the scope, constraints, and goal for this smoke test."
	text, calls := Extract(prose + "\n\n" + dsml(scopeBlock) + "\n")
	if strings.TrimSpace(text) != prose {
		t.Fatalf("text = %q", text)
	}
	if len(calls) != 3 {
		t.Fatalf("calls = %d, want 3", len(calls))
	}
	want := []struct {
		name  string
		input string
	}{
		{"add_task_scope", `{"reason":"The task explicitly states \"The only target is http://streetz-lab-target:8080\", giving the exact hostname streetz-lab-target.","kind":"subdomain","value":"streetz-lab-target"}`},
		{"set_constraints", `{"constraints":[{"text":"Only test the target http://streetz-lab-target:8080 (port 8080 on host streetz-lab-target); do not scan any other host.","type":"allow"},{"text":"Do not brute-force anything.","type":"deny"},{"text":"Fetch the home page only once with curl; do not perform additional requests or scans.","type":"deny"}]}`},
		{"set_goals", `{"text":"Fetch the home page of http://streetz-lab-target:8080 once with curl and record the HTTP status code and page title as a fact.","vulnclass":""}`},
	}
	for i, w := range want {
		if calls[i].Name != w.name || !strings.HasPrefix(calls[i].ID, "call_dsml_") {
			t.Errorf("call %d = %s/%s", i, calls[i].Name, calls[i].ID)
		}
		sameJSON(t, calls[i].Input, w.input)
	}

	text, calls = Extract(dsml(intentBlock))
	if strings.TrimSpace(text) != "" || len(calls) != 1 || calls[0].Name != "add_intent" {
		t.Fatalf("intent block: text=%q calls=%d", text, len(calls))
	}
	sameJSON(t, calls[0].Input, `{"summary":"Fetch http://streetz-lab-target:8080/ exactly once with curl, record the HTTP status code and the page <title> as a fact, then finish.","priority":8}`)
}

func TestRewriteLeavesPlainAndNativeMessages(t *testing.T) {
	plain := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("See <title> and a < b <|note|>")}}
	if out, found := Rewrite(plain); found || !reflect.DeepEqual(out, plain) {
		t.Fatalf("plain message rewritten: found=%v %+v", found, out)
	}
	native := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		llm.TextBlock("running"), {Type: llm.BlockToolUse, ID: "call_1", Name: "bash", Input: json.RawMessage(`{"command":"id"}`)},
		llm.TextBlock(dsml(intentBlock)),
	}}
	if out, found := Rewrite(native); found || !reflect.DeepEqual(out, native) {
		t.Fatalf("native message rewritten: found=%v %+v", found, out)
	}
}

func TestRewriteBuildsToolBlocks(t *testing.T) {
	msg := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{
		{Type: llm.BlockThinking, Thinking: "plan"},
		llm.TextBlock("I'll first check the facts.\n\n" + dsml(`<|DSML| calls>
<|DSML| invoke name="list_facts">
<|DSML| parameter name="limit" string="false">20</|DSML| parameter>
</|DSML| invoke>
</|DSML| calls>
`)),
	}}
	out, found := Rewrite(msg)
	if !found {
		t.Fatal("expected a rewrite")
	}
	if len(out.Content) != 3 || out.Content[0].Type != llm.BlockThinking || out.Content[1].Text != "I'll first check the facts." || out.Content[2].Type != llm.BlockToolUse {
		t.Fatalf("unexpected content: %+v", out.Content)
	}
	if out.Content[2].Name != "list_facts" {
		t.Fatalf("tool name = %s", out.Content[2].Name)
	}
	sameJSON(t, out.Content[2].Input, `{"limit":20}`)
}

func TestValueForms(t *testing.T) {
	_, calls := Extract(dsml(`<|DSML| calls>
<|DSML| invoke name="mixed">
<|DSML| parameter name="text" string="true">  spaced & "quoted" <b>  </|DSML| parameter>
<|DSML| parameter name="number" string="false"> 3.5 </|DSML| parameter>
<|DSML| parameter name="flag" string="false">true</|DSML| parameter>
<|DSML| parameter name="nested" string="false">{"a":[1,{"b":null}]}</|DSML| parameter>
<|DSML| parameter name="broken" string="false">[not json</|DSML| parameter>
<|DSML| parameter name="empty" string="true"></|DSML| parameter>
<|DSML| parameter name="selfclose"/>
<|DSML| parameter name="implicit">42</|DSML| parameter>
<|DSML| parameter name="text" string="true">last wins</|DSML| parameter>
</|DSML| invoke>
<|DSML| invoke name="bare"/>
<|DSML| invoke>
<|DSML| parameter name="x" string="false">1</|DSML| parameter>
</|DSML| invoke>
</|DSML| calls>`))
	if len(calls) != 2 {
		t.Fatalf("calls = %d, want 2", len(calls))
	}
	if calls[0].Name != "mixed" || calls[1].Name != "bare" {
		t.Fatalf("names = %s, %s", calls[0].Name, calls[1].Name)
	}
	sameJSON(t, calls[0].Input, `{"text":"last wins","number":3.5,"flag":true,"nested":{"a":[1,{"b":null}]},"broken":"[not json","empty":"","selfclose":"","implicit":42}`)
	sameJSON(t, calls[1].Input, `{}`)
	if calls[0].ID == calls[1].ID {
		t.Fatal("tool ids must be unique")
	}
}

func TestTruncatedBlockKeepsCompleteCallsOnly(t *testing.T) {
	text, calls := Extract(dsml(`<|DSML| calls>
<|DSML| invoke name="first">
<|DSML| parameter name="a" string="false">1</|DSML| parameter>
</|DSML| invoke>
<|DSML| invoke name="second">
<|DSML| parameter name="b" string="fal`))
	if strings.TrimSpace(text) != "" || len(calls) != 1 || calls[0].Name != "first" {
		t.Fatalf("text=%q calls=%d", text, len(calls))
	}
	sameJSON(t, calls[0].Input, `{"a":1}`)

	text, calls = Extract("no tools here, just <｜DSML｜ like prose")
	if strings.TrimSpace(text) != "no tools here, just <｜DSML｜ like prose" || calls != nil {
		t.Fatalf("stray marker mishandled: text=%q calls=%v", text, calls)
	}
}

func TestStreamSplitsTagsAtEveryByte(t *testing.T) {
	full := "I'll register the scope.\n\n" + dsml(scopeBlock)
	acc, msg := runStream(t, Wrap(fakeProvider{deltas: bytesOf(full), stop: "end_turn"}))
	if acc.StopReason != "tool_use" {
		t.Fatalf("stop reason = %s", acc.StopReason)
	}
	if msg.Text() != "I'll register the scope.\n\n\n" {
		t.Fatalf("text = %q", msg.Text())
	}
	_, want := Extract(full)
	uses := msg.ToolUses()
	if len(uses) != len(want) || len(uses) != 3 {
		t.Fatalf("tool uses = %d, want %d", len(uses), len(want))
	}
	for i := range want {
		if uses[i].Name != want[i].Name || !reflect.DeepEqual([]byte(uses[i].Input), []byte(want[i].Input)) {
			t.Errorf("tool %d = %s %s, want %s %s", i, uses[i].Name, uses[i].Input, want[i].Name, want[i].Input)
		}
	}
}

func TestStreamPassesPlainTextThrough(t *testing.T) {
	full := "a < b and <title>x</title>, then <|DSML| calls> is just text? no"
	acc, msg := runStream(t, Wrap(fakeProvider{deltas: bytesOf(full), stop: "end_turn"}))
	if acc.StopReason != "end_turn" || len(msg.ToolUses()) != 0 || msg.Text() != full {
		t.Fatalf("stop=%s text=%q uses=%d", acc.StopReason, msg.Text(), len(msg.ToolUses()))
	}
}

func TestStreamTruncatedMarkupIsNotToolUse(t *testing.T) {
	acc, msg := runStream(t, Wrap(fakeProvider{deltas: []string{"working <|\uFF5CDSML\uFF5C inv"}, stop: "max_tokens"}))
	if acc.StopReason != "max_tokens" || len(msg.ToolUses()) != 0 || msg.Text() != "working <|\uFF5CDSML\uFF5C inv" {
		t.Fatalf("stop=%s text=%q uses=%d", acc.StopReason, msg.Text(), len(msg.ToolUses()))
	}
}

func TestCompleteRewritesTextToolCalls(t *testing.T) {
	prov := Wrap(fakeProvider{stop: "end_turn", message: llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(dsml(intentBlock))}}})
	msg, stop, _, err := prov.Complete(context.Background(), llm.CompletionRequest{})
	if err != nil || stop != "tool_use" || len(msg.ToolUses()) != 1 || msg.ToolUses()[0].Name != "add_intent" {
		t.Fatalf("stop=%s uses=%+v err=%v", stop, msg.ToolUses(), err)
	}
	prov = Wrap(fakeProvider{stop: "max_tokens", message: llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(dsml(intentBlock))}}})
	if _, stop, _, _ = prov.Complete(context.Background(), llm.CompletionRequest{}); stop != "max_tokens" {
		t.Fatalf("truncated stop reason = %s", stop)
	}
}
