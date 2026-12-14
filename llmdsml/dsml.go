package llmdsml

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"iter"
	"regexp"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

const (
	callsOpen   = "<\uFF5CDSML\uFF5C calls>"
	callsClose  = "</\uFF5CDSML\uFF5C calls>"
	invokeOpen  = "<\uFF5CDSML\uFF5C invoke"
	invokeClose = "</\uFF5CDSML\uFF5C invoke>"
	paramOpen   = "<\uFF5CDSML\uFF5C parameter"
	paramClose  = "</\uFF5CDSML\uFF5C parameter>"
	marker      = "<\uFF5CDSML\uFF5C"
)

var (
	attrName  = regexp.MustCompile(`\bname\s*=\s*"([^"]*)"`)
	attrValue = regexp.MustCompile(`\bstring\s*=\s*"([^"]*)"`)
)

type wrapped struct{ llm.Provider }

func Wrap(prov llm.Provider) llm.Provider {
	return wrapped{Provider: prov}
}

func (w wrapped) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		t := &tap{}
		for ev, err := range w.Provider.Stream(ctx, req) {
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			if ev.Type == llm.SETextDelta {
				if !t.feed(ev.Text, yield) {
					return
				}
				continue
			}
			if ev.Type == llm.SEMessageDelta || ev.Type == llm.SEMessageStop {
				if !t.finish(yield) {
					return
				}
				if ev.Type == llm.SEMessageDelta && t.tools > 0 && ev.StopReason == "end_turn" {
					ev.StopReason = "tool_use"
				}
			}
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (w wrapped) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, stop, usage, err := w.Provider.Complete(ctx, req)
	if err != nil {
		return msg, stop, usage, err
	}
	msg, found := Rewrite(msg)
	if found && stop == "end_turn" && len(msg.ToolUses()) > 0 {
		stop = "tool_use"
	}
	return msg, stop, usage, nil
}

func Rewrite(msg llm.Message) (llm.Message, bool) {
	for _, block := range msg.Content {
		if block.Type == llm.BlockToolUse {
			return msg, false
		}
	}
	var out []llm.ContentBlock
	found := false
	for _, block := range msg.Content {
		if block.Type != llm.BlockText {
			out = append(out, block)
			continue
		}
		text, calls := Extract(block.Text)
		if len(calls) == 0 && text == block.Text {
			out = append(out, block)
			continue
		}
		found = true
		if text = strings.TrimSpace(text); text != "" {
			out = append(out, llm.TextBlock(text))
		}
		out = append(out, calls...)
	}
	if !found {
		return msg, false
	}
	msg.Content = out
	return msg, true
}

func Extract(text string) (string, []llm.ContentBlock) {
	if !strings.Contains(text, marker) {
		return text, nil
	}
	var out strings.Builder
	var calls []llm.ContentBlock
	t := &tap{pending: text}
	for {
		seg, batch, more := t.step()
		out.WriteString(seg)
		calls = append(calls, batch...)
		if !more {
			break
		}
	}
	if t.open {
		calls = append(calls, parseCalls(t.pending)...)
	} else {
		out.WriteString(t.pending)
	}
	return out.String(), calls
}

type tap struct {
	pending string
	open    bool
	tools   int
}

func (t *tap) step() (string, []llm.ContentBlock, bool) {
	if t.open {
		i := strings.Index(t.pending, callsClose)
		if i < 0 {
			return "", nil, false
		}
		calls := parseCalls(t.pending[:i])
		t.pending = t.pending[i+len(callsClose):]
		t.open = false
		return "", calls, true
	}
	if strings.HasPrefix(t.pending, callsOpen) {
		t.pending = t.pending[len(callsOpen):]
		t.open = true
		return "", nil, true
	}
	if strings.HasPrefix(t.pending, callsClose) {
		t.pending = t.pending[len(callsClose):]
		return "", nil, true
	}
	i := strings.IndexByte(t.pending, '<')
	if i < 0 {
		text := t.pending
		t.pending = ""
		return text, nil, false
	}
	if i > 0 {
		text := t.pending[:i]
		t.pending = t.pending[i:]
		return text, nil, true
	}
	if partial(t.pending) {
		return "", nil, false
	}
	if strings.HasPrefix(t.pending, marker) {
		if startsInvoke(t.pending) {
			t.open = true
			return "", nil, true
		}
		if j := strings.IndexByte(t.pending, '>'); j >= 0 {
			t.pending = t.pending[j+1:]
			return "", nil, true
		}
		return "", nil, false
	}
	t.pending = t.pending[1:]
	return "<", nil, true
}

func (t *tap) feed(delta string, yield func(llm.StreamEvent, error) bool) bool {
	t.pending += delta
	for {
		text, calls, more := t.step()
		if text != "" && !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil) {
			return false
		}
		if !t.emit(calls, yield) {
			return false
		}
		if !more {
			return true
		}
	}
}

func (t *tap) finish(yield func(llm.StreamEvent, error) bool) bool {
	if !t.open {
		text := t.pending
		t.pending = ""
		return text == "" || yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil)
	}
	calls := parseCalls(t.pending)
	t.pending, t.open = "", false
	return t.emit(calls, yield)
}

func (t *tap) emit(calls []llm.ContentBlock, yield func(llm.StreamEvent, error) bool) bool {
	for _, call := range calls {
		t.tools++
		if !yield(llm.StreamEvent{Type: llm.SEToolUseStart, ToolID: call.ID, ToolName: call.Name}, nil) {
			return false
		}
		if !yield(llm.StreamEvent{Type: llm.SEToolInputJSON, Text: string(call.Input)}, nil) {
			return false
		}
	}
	return true
}

func partial(s string) bool {
	return strings.HasPrefix(marker, s)
}

func startsInvoke(s string) bool {
	if !strings.HasPrefix(s, invokeOpen) {
		return false
	}
	rest := s[len(invokeOpen):]
	return rest == "" || rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\n' || rest[0] == '\r' || rest[0] == '>' || rest[0] == '/'
}

func parseCalls(block string) []llm.ContentBlock {
	var calls []llm.ContentBlock
	rest := block
	for {
		i := indexTag(rest, invokeOpen)
		if i < 0 {
			return calls
		}
		head, body, tail, ok := cutElement(rest[i+len(invokeOpen):], invokeClose)
		if !ok {
			return calls
		}
		rest = tail
		name := attr(head, attrName)
		if name == "" {
			continue
		}
		call := llm.ContentBlock{Type: llm.BlockToolUse, ID: newID(), Name: name, Input: json.RawMessage("{}")}
		if !strings.HasSuffix(head, "/") {
			call.Input = parseParams(body)
		}
		calls = append(calls, call)
	}
}

func parseParams(body string) json.RawMessage {
	obj := map[string]json.RawMessage{}
	rest := body
	for {
		i := indexTag(rest, paramOpen)
		if i < 0 {
			break
		}
		head, content, tail, ok := cutElement(rest[i+len(paramOpen):], paramClose)
		if !ok {
			break
		}
		rest = tail
		name := attr(head, attrName)
		if name == "" {
			continue
		}
		if strings.HasSuffix(head, "/") {
			obj[name] = json.RawMessage(`""`)
			continue
		}
		obj[name] = value(attr(head, attrValue), content)
	}
	if len(obj) == 0 {
		return json.RawMessage("{}")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return json.RawMessage("{}")
	}
	return out
}

func cutElement(rest, closeTag string) (head, body, tail string, ok bool) {
	i := strings.IndexByte(rest, '>')
	if i < 0 {
		return "", "", "", false
	}
	head = strings.TrimSpace(rest[:i])
	if strings.HasSuffix(head, "/") {
		return head, "", rest[i+1:], true
	}
	content := rest[i+1:]
	j := strings.Index(content, closeTag)
	if j < 0 {
		return "", "", "", false
	}
	return head, content[:j], content[j+len(closeTag):], true
}

func indexTag(s, open string) int {
	for i := 0; ; {
		j := strings.Index(s[i:], open)
		if j < 0 {
			return -1
		}
		i += j
		rest := s[i+len(open):]
		if rest == "" {
			return -1
		}
		switch rest[0] {
		case ' ', '\t', '\n', '\r', '>', '/':
			return i
		}
		i += len(open)
	}
}

func value(kind, raw string) json.RawMessage {
	if kind != "true" {
		if trimmed := strings.TrimSpace(raw); json.Valid([]byte(trimmed)) {
			return json.RawMessage(trimmed)
		}
	}
	out, _ := json.Marshal(raw)
	return out
}

func attr(head string, re *regexp.Regexp) string {
	if m := re.FindStringSubmatch(head); len(m) == 2 {
		return m[1]
	}
	return ""
}

func newID() string {
	buf := make([]byte, 8)
	_, _ = rand.Read(buf)
	return "call_dsml_" + hex.EncodeToString(buf)
}
