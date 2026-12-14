package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestParseTargetPrefersFirstURLWithoutPunctuation(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
		ok     bool
	}{
		{"Target: http://host.docker.internal:4200, an app. It is the same as http://127.0.0.1:4200", "http", "host.docker.internal", 4200, true},
		{"see https://Example.com/app/path).", "https", "example.com", 443, true},
		{"10.0.0.5:8080", "http", "10.0.0.5", 8080, true},
		{"portal example.com", "https", "example.com", 443, true},
		{"no address here", "", "", 0, false},
		{"go to http://[::1 now", "", "", 0, false},
		{"Target: localhost:3000\n\nLocal app", "http", "localhost", 3000, true},
		{"Target: example.com\n\nPublic site", "https", "example.com", 443, true},
		{"Target: 10.0.0.5\n\nHost by address", "http", "10.0.0.5", 80, true},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if scheme != c.scheme || host != c.host || port != c.port || ok != c.ok {
			t.Errorf("parseTarget(%q) = %q %q %d %v, want %q %q %d %v", c.text, scheme, host, port, ok, c.scheme, c.host, c.port, c.ok)
		}
	}
}

func TestTaskTargets(t *testing.T) {
	cases := []struct {
		description string
		goal        string
		targets     []string
	}{
		{"Target: http://lab.internal:4200, 10.0.0.5:8080.\n\nPortal", "Prove access", []string{"http://lab.internal:4200", "10.0.0.5:8080"}},
		{"Portal", "Target: example.com\n\nProve access", []string{"example.com"}},
		{"Target: http://lab.internal:4200, an app. It is the same as http://127.0.0.1:4200\n\nPortal", "Prove access", []string{"http://lab.internal:4200"}},
		{"Target: http://a:1 and 10.0.0.5", "Prove access", []string{"http://a:1", "10.0.0.5"}},
		{"Target: the portal at http://lab.internal:4200\n\nPortal", "Prove access", []string{"http://lab.internal:4200"}},
		{"Portal", "Prove access to portal.example.org", []string{"https://portal.example.org"}},
		{"Portal", "Prove access", []string{}},
	}
	for _, c := range cases {
		got := taskTargets(c.description, c.goal)
		if strings.Join(got, "|") != strings.Join(c.targets, "|") {
			t.Errorf("taskTargets(%q, %q) = %q, want %q", c.description, c.goal, got, c.targets)
		}
	}
	if listed, body := splitTargetLine("Target: http://a, http://b\n\nBody text"); listed != "http://a, http://b" || body != "Body text" {
		t.Fatalf("splitTargetLine with line = %q %q", listed, body)
	}
	if listed, body := splitTargetLine("Body only"); listed != "" || body != "Body only" {
		t.Fatalf("splitTargetLine without line = %q %q", listed, body)
	}
}

func TestCheckTarget(t *testing.T) {
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "lab")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><head><title> Lab\n  App </title></head><body>" + r.Header.Get("User-Agent") + "</body></html>"))
	}))
	defer page.Close()
	if result := CheckTarget(page.URL); !result.OK || result.Status != 200 || result.Title != "Lab App" || result.Server != "lab" {
		t.Fatalf("http page result = %+v", result)
	}

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) }))
	defer secure.Close()
	if result := CheckTarget(secure.URL); !result.OK || result.Status != 401 || !strings.Contains(result.TLSWarning, "x509:") {
		t.Fatalf("self-signed https result = %+v", result)
	}

	closed := httptest.NewServer(nil)
	closed.Close()
	if result := CheckTarget(closed.URL); result.OK || result.Error != "Connection refused" {
		t.Fatalf("closed port result = %+v", result)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	if result := CheckTarget(listener.Addr().String()); !result.OK || !result.TCPOpen {
		t.Fatalf("tcp-only port result = %+v", result)
	}

	for _, bad := range []string{"", "ftp://host", "host with space", "http://user:pass@host"} {
		if result := CheckTarget(bad); result.OK || result.Error == "" {
			t.Fatalf("input %q result = %+v", bad, result)
		}
	}
}

func TestGetTaskReturnsSameCountersAsList(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	task, err := m.CreateTask("counters", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	goalID, err := task.Store.AddGoal(map[string]any{"text": "g"}, "system")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "s"}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	taskNumber, _ := strconv.ParseInt(task.ID, 10, 64)
	if _, err := s.m.PG().AddFinding(taskNumber, intentID, "SQL Injection", "Login Admin", "high", "summary", "evidence", "worker", nil); err != nil {
		t.Fatal(err)
	}

	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	var single TaskDTO
	if rec := get("/api/tasks/" + task.ID); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &single) != nil {
		t.Fatalf("get task status = %d body=%s", rec.Code, rec.Body.String())
	}
	if single.GoalsTotal != 1 || single.GoalsMet != 1 || single.Findings.High != 1 || single.DistinctFindings == nil || single.DistinctFindings.High != 1 {
		t.Fatalf("single task counters = goals %d/%d findings %+v distinct %+v", single.GoalsTotal, single.GoalsMet, single.Findings, single.DistinctFindings)
	}
	var list struct {
		Tasks []TaskDTO `json:"tasks"`
	}
	if rec := get("/api/tasks"); rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &list) != nil {
		t.Fatalf("list tasks status = %d body=%s", rec.Code, rec.Body.String())
	}
	for _, item := range list.Tasks {
		if item.ID == task.ID && (item.GoalsMet != single.GoalsMet || item.Findings != single.Findings || item.DistinctFindings.Total != single.DistinctFindings.Total) {
			t.Fatalf("list counters %+v differ from single task counters %+v", item.Findings, single.Findings)
		}
	}
	if !strings.Contains(get("/api/tasks/"+task.ID).Body.String(), `"targets":[]`) {
		t.Fatalf("task without target must expose an empty targets list")
	}
}

func TestTaskDTOHidesTargetLine(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("Target: http://lab.internal:8080, http://10.0.0.5\n\nInternal portal", "Target: http://lab.internal:8080\n\nProve access", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	dto := taskDTO(task, "running")
	if dto.Description != "Internal portal" || dto.Goal != "Prove access" {
		t.Fatalf("display text = %q %q", dto.Description, dto.Goal)
	}
	if strings.Join(dto.Targets, "|") != "http://lab.internal:8080|http://10.0.0.5" {
		t.Fatalf("targets = %q", dto.Targets)
	}
	if task.Description == dto.Description || task.Goal == dto.Goal {
		t.Fatalf("stored task text must keep the target line")
	}
}
