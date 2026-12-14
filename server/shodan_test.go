package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"streetz/agent"
)

type shodanFake struct {
	server   *httptest.Server
	requests atomic.Int32
	agents   atomic.Value
}

func newShodanFake(t *testing.T, handler http.HandlerFunc) *shodanFake {
	fake := &shodanFake{}
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.requests.Add(1)
		fake.agents.Store(r.Header.Get("User-Agent"))
		w.Header().Set("Content-Type", "application/json")
		if got := r.URL.Query().Get("key"); got != "unit-test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("401 Unauthorized\n"))
			return
		}
		handler(w, r)
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func (f *shodanFake) client() *shodanClient {
	c := newShodanClient(f.server.URL, func() string { return "unit-test-key" })
	c.client = f.server.Client()
	c.pace = func(context.Context) error { return nil }
	return c
}

func writeFakeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	b, err := json.Marshal(value)
	if err != nil {
		t.Errorf("fixture: %v", err)
		return
	}
	_, _ = w.Write(b)
}

func shodanJSON(t *testing.T, tool actool.CoreTool, input string) map[string]any {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	if res.IsError {
		t.Fatalf("%s: unexpected error result: %s", tool.Name(), res.Flatten())
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("%s: output is not JSON: %v: %s", tool.Name(), err, res.Flatten())
	}
	if strings.Contains(res.Flatten(), "unit-test-key") {
		t.Fatalf("%s: output leaks the API key", tool.Name())
	}
	return out
}

func shodanError(t *testing.T, tool actool.CoreTool, input string) string {
	t.Helper()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("%s: %v", tool.Name(), err)
	}
	if !res.IsError {
		t.Fatalf("%s: expected an error result, got %s", tool.Name(), res.Flatten())
	}
	if strings.Contains(res.Flatten(), "unit-test-key") {
		t.Fatalf("%s: error leaks the API key", tool.Name())
	}
	return res.Flatten()
}

func shodanItems(t *testing.T, value any) []any {
	t.Helper()
	list, ok := value.([]any)
	if !ok {
		t.Fatalf("expected a list, got %T", value)
	}
	return list
}

func shodanMap(t *testing.T, value any) map[string]any {
	t.Helper()
	m, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("expected an object, got %T", value)
	}
	return m
}

func shodanEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestShodanHostTrimsServices(t *testing.T) {
	fake := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/8.8.8.8" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error": "Invalid IP"}`))
			return
		}
		if r.URL.Query().Get("minify") != "" {
			t.Errorf("minify must not be requested, the service list comes back empty")
		}
		port := any(nil)
		if raw := r.URL.Query().Get("port"); raw != "" {
			port = json.RawMessage(raw)
		}
		writeFakeJSON(t, w, map[string]any{
			"ip_str": "8.8.8.8", "ip": 134744072, "hostnames": []any{"dns.google"}, "org": "Google LLC", "isp": "Google LLC",
			"asn": "AS15169", "os": nil, "country_code": "US", "country_name": "United States", "city": "Mountain View",
			"ports": []any{53, 443}, "tags": []any{"dns"}, "vulns": []any{"CVE-2020-1"}, "last_update": "2026-12-02T20:44:58",
			"data": []any{map[string]any{
				"port": port, "transport": "tcp", "product": nil, "data": strings.Repeat("B", 260), "html": "<html>" + strings.Repeat("x", 260) + "</html>",
				"_shodan": map[string]any{"module": "dns-tcp"}, "opts": map[string]any{"raw": "zzzz"}, "tcp": map[string]any{"fp": "t1"},
				"location": map[string]any{"city": "Mountain View"}, "hash": -1, "ip": 134744072, "ip_str": "8.8.8.8",
				"vulns": []any{"CVE-2020-1", "CVE-2020-1", "CVE-2021-2"}, "cpe": []any{"cpe:/a:a", "cpe:/a:b", "cpe:/a:c", "cpe:/a:d"}, "tags": []any{"dns"},
				"http": map[string]any{"title": "Example", "server": "nginx", "status": 200, "html": "<html>big</html>", "headers": map[string]any{"A": "b"}},
				"ssl": map[string]any{"versions": []any{"TLSv1.2"}, "cipher": map[string]any{"bits": 128, "name": "AES"},
					"cert":  map[string]any{"issuer": map[string]any{"CN": "Lets Encrypt", "O": "ISRG"}, "subject": map[string]any{"CN": "dns.google"}, "expired": false},
					"chain": []any{"x", "y"}, "ja3s": map[string]any{"md5": "abc"}},
			}},
		})
	})
	c := fake.client()
	out := shodanJSON(t, c.toolHost(), `{"ip": "8.8.8.8"}`)
	if out["ip_str"] != "8.8.8.8" || out["org"] != "Google LLC" || out["cached"] != false {
		t.Fatalf("host summary wrong: %v", out)
	}
	services := shodanItems(t, out["services"])
	service := shodanMap(t, services[0])
	for _, dropped := range []string{"_shodan", "opts", "tcp", "location", "hash", "ip", "ip_str", "product"} {
		if _, ok := service[dropped]; ok {
			t.Errorf("service keeps %s", dropped)
		}
	}
	if banner, ok := service["banner"].(string); !ok || len(banner) != 203 || !strings.HasSuffix(banner, "...") {
		t.Errorf("banner not clipped to 200 characters: %d", len(banner))
	}
	if html, ok := service["html"].(string); !ok || len(html) != 203 {
		t.Errorf("html not clipped: %d", len(html))
	}
	if got := service["vulns"]; !shodanEqual(got, []any{"CVE-2020-1", "CVE-2021-2"}) {
		t.Errorf("vulns not deduplicated: %v", got)
	}
	if got := service["cpe"]; !shodanEqual(got, []any{"cpe:/a:a", "cpe:/a:b", "cpe:/a:c"}) {
		t.Errorf("cpe not capped at 3: %v", got)
	}
	if got := shodanMap(t, service["http"])["title"]; got != "Example" {
		t.Errorf("http title: %v", got)
	}
	if _, ok := shodanMap(t, service["http"])["html"]; ok {
		t.Error("http keeps html")
	}
	ssl := shodanMap(t, service["ssl"])
	if ssl["issuer"] != "Lets Encrypt" || ssl["subject"] != "dns.google" {
		t.Errorf("ssl names: %v", ssl)
	}
	if _, ok := ssl["ja3s"]; ok {
		t.Error("ssl keeps ja3s")
	}
	cached := shodanJSON(t, c.toolHost(), `{"ip": "8.8.8.8"}`)
	if cached["cached"] != true || fake.requests.Load() != 1 {
		t.Errorf("second lookup should be served from the cache: cached=%v requests=%d", cached["cached"], fake.requests.Load())
	}
	other := fake.client()
	filtered := shodanJSON(t, other.toolHost(), `{"ip": "8.8.8.8", "port": 443, "banners": false, "banner_chars": "50"}`)
	service = shodanMap(t, shodanItems(t, filtered["services"])[0])
	if service["port"] != float64(443) {
		t.Errorf("port filter not applied: %v", service["port"])
	}
	if _, ok := service["banner"]; ok {
		t.Error("banners=false still returns the banner")
	}
	if agent, _ := fake.agents.Load().(string); !strings.HasPrefix(agent, "streetz-") || strings.Contains(agent, "Mozilla") {
		t.Errorf("user agent %q must identify an API client, browser agents are challenged", agent)
	}
}

func shodanSearchFixture(t *testing.T, w http.ResponseWriter, r *http.Request, query string) {
	t.Helper()
	ports := []any{}
	for i := 0; i < 12; i++ {
		ports = append(ports, map[string]any{"value": string(rune('a' + i)), "count": i})
	}
	writeFakeJSON(t, w, map[string]any{
		"matches": []any{
			map[string]any{"ip_str": "93.1.1.1", "port": 443, "transport": "tcp", "product": "nginx", "version": "1.25", "org": "Acme", "isp": "Acme",
				"asn": "AS1", "hostnames": []any{"b.example.com", "a.example.com", "x.other.org", "b.example.com"}, "domains": []any{"example.com"},
				"location": map[string]any{"country_name": "Luxembourg", "country_code": "LU", "city": "Lux", "latitude": 1.0}, "data": "HTTP/1.1 200 OK",
				"vulns": []any{"CVE-2021-1"}, "http": map[string]any{"title": "Acme", "status": 200}, "_shodan": map[string]any{}, "tcp": map[string]any{}, "hash": 1},
			map[string]any{"ip_str": "93.1.1.2", "port": 80, "hostnames": []any{}, "domains": []any{"c.example.com"}, "location": map[string]any{"country_code": "DE"}},
		},
		"total":  151247,
		"facets": map[string]any{"port": ports, "org": []any{map[string]any{"value": "Acme", "count": 5}}},
		"echo":   query,
	})
}

func TestShodanSearchCountAndDomain(t *testing.T) {
	fake := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/shodan/host/search":
			switch {
			case q.Get("query") == "(((":
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error": "Invalid search query"}`))
			case q.Get("query") == "domain:example.com" && q.Get("limit") == "100":
				shodanSearchFixture(t, w, r, q.Get("query"))
			case q.Get("query") == `org:"Acme" port:443` && q.Get("limit") == "2" && q.Get("facets") == "port,org":
				shodanSearchFixture(t, w, r, q.Get("query"))
			default:
				t.Errorf("search params wrong: %s", q.Encode())
				shodanSearchFixture(t, w, r, q.Get("query"))
			}
		case "/shodan/host/count":
			if want := "port,country,org"; q.Get("query") != "domain:example.com" || q.Get("facets") != want {
				t.Errorf("count params wrong: %s", q.Encode())
			}
			writeFakeJSON(t, w, map[string]any{"matches": []any{}, "total": 151247,
				"facets": map[string]any{"country": []any{map[string]any{"value": "US", "count": 100}, map[string]any{"value": "DE", "count": 50}}}})
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error": "Invalid search query"}`))
		}
	})
	c := fake.client()
	search := shodanJSON(t, c.toolSearch(), `{"query": "org:\"Acme\" port:443", "limit": 2, "facets": "port,org", "banners": false}`)
	if search["total"] != float64(151247) || search["returned"] != float64(2) {
		t.Fatalf("search totals wrong: %v", search)
	}
	matches := shodanItems(t, search["matches"])
	first := shodanMap(t, matches[0])
	if got := first["hostnames"]; !shodanEqual(got, []any{"b.example.com", "a.example.com", "x.other.org"}) {
		t.Errorf("hostnames not deduplicated and capped: %v", got)
	}
	if first["country_code"] != "LU" || first["city"] != "Lux" || first["product"] != "nginx" {
		t.Errorf("location and product not flattened: %v", first)
	}
	for _, dropped := range []string{"_shodan", "tcp", "hash", "location", "banner", "echo"} {
		if _, ok := first[dropped]; ok {
			t.Errorf("match keeps %s", dropped)
		}
	}
	if got := len(shodanItems(t, shodanMap(t, search["facets"])["port"])); got != 10 {
		t.Errorf("facet entries: got %d, want 10", got)
	}
	count := shodanJSON(t, c.toolCount(), `{"query": "domain:example.com"}`)
	if count["total"] != float64(151247) || len(shodanMap(t, count["facets"])) != 1 {
		t.Fatalf("count output wrong: %v", count)
	}
	domain := shodanJSON(t, c.toolDomain(), `{"domain": "Example.com."}`)
	names := []string{}
	for _, item := range shodanItems(t, domain["subdomains"]) {
		names = append(names, shodanMap(t, item)["name"].(string))
	}
	if !shodanEqual(names, []string{"a.example.com", "b.example.com", "c.example.com", "example.com"}) {
		t.Errorf("subdomains wrong: %v", names)
	}
	if domain["unique_ips"] != float64(2) || domain["more_hosts"] != true || domain["hosts_inspected"] != float64(2) {
		t.Errorf("domain summary wrong: %v", domain)
	}
	if got := shodanError(t, c.toolDomain(), `{"domain": "example.com/path"}`); !strings.Contains(got, "domain is required") {
		t.Errorf("bad domain: %s", got)
	}
	if got := shodanError(t, c.toolSearch(), `{"query": "((("}`); !strings.Contains(got, "Invalid search query") {
		t.Errorf("search error: %s", got)
	}
	if got := shodanJSON(t, c.toolDomain(), `{"domain": "https://Example.com/"}`); got["domain"] != "example.com" {
		t.Errorf("a URL input must be reduced to its host: %v", got["domain"])
	}
	if got := shodanError(t, c.toolSearch(), `{}`); !strings.Contains(got, "query is required") {
		t.Errorf("missing query: %s", got)
	}
	if got := shodanError(t, c.toolHost(), `{"port": 443}`); !strings.Contains(got, "ip is required") {
		t.Errorf("missing ip: %s", got)
	}
}

func TestShodanDNS(t *testing.T) {
	fake := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.URL.Path {
		case "/dns/resolve":
			if q.Get("hostnames") != "example.com,www.example.com" {
				t.Errorf("resolve params: %s", q.Encode())
			}
			writeFakeJSON(t, w, map[string]any{"example.com": "1.2.3.4", "www.example.com": "1.2.3.4", "none.example.invalid": nil})
		case "/dns/reverse":
			if q.Get("ips") != "8.8.8.8" {
				t.Errorf("reverse params: %s", q.Encode())
			}
			writeFakeJSON(t, w, map[string]any{"8.8.8.8": []any{"dns.google"}, "9.9.9.9": []any{}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	c := fake.client()
	out := shodanJSON(t, c.toolDNS(), `{"hostnames": "example.com,www.example.com", "ips": ["8.8.8.8"]}`)
	if len(shodanMap(t, out["resolve"])) != 2 {
		t.Errorf("resolve output: %v", out)
	}
	if got := shodanMap(t, out["reverse"])["8.8.8.8"]; !shodanEqual(got, []any{"dns.google"}) {
		t.Errorf("reverse output: %v", got)
	}
	if _, ok := shodanMap(t, out["reverse"])["9.9.9.9"]; ok {
		t.Error("empty reverse answers must be dropped")
	}
	ipsOnly := shodanJSON(t, c.toolDNS(), `{"ips": "8.8.8.8"}`)
	if _, ok := ipsOnly["resolve"]; ok {
		t.Error("ips-only call must not contain resolve")
	}
	if got := shodanError(t, c.toolDNS(), `{}`); !strings.Contains(got, "give hostnames or ips") {
		t.Errorf("empty dns call: %s", got)
	}
}

type shodanFailingTransport struct{}

func (shodanFailingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return nil, errors.New("dial tcp: refused for " + r.URL.String())
}

func TestShodanErrorsNeverLeakTheKey(t *testing.T) {
	challenge := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("<!DOCTYPE html><html><head><title>Just a moment...</title></head></html>"))
	})
	if got := shodanError(t, challenge.client().toolSearch(), `{"query": "nginx"}`); !strings.Contains(got, "challenge page") {
		t.Errorf("challenge page: %s", got)
	}
	limited := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if got := shodanError(t, limited.client().toolHost(), `{"ip": "1.1.1.1"}`); !strings.Contains(got, "rate limited") {
		t.Errorf("rate limit: %s", got)
	}
	rejectedClient := newShodanClient(challenge.server.URL, func() string { return "wrong-key" })
	rejectedClient.pace = func(context.Context) error { return nil }
	if got := shodanError(t, rejectedClient.toolHost(), `{"ip": "1.1.1.1"}`); !strings.Contains(got, "rejected") || strings.Contains(got, "wrong-key") {
		t.Errorf("rejected key: %s", got)
	}
	blank := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {})
	blankClient := blank.client()
	blankClient.key = func() string { return "" }
	if got := shodanError(t, blankClient.toolHost(), `{"ip": "1.1.1.1"}`); !strings.Contains(got, "no API key") {
		t.Errorf("missing key: %s", got)
	}
	if blank.requests.Load() != 0 {
		t.Error("a call without a key must not reach the network")
	}
	unreachable := newShodanClient("https://api.shodan.io", func() string { return "unit-test-key" })
	unreachable.client = &http.Client{Transport: shodanFailingTransport{}, Timeout: 5 * time.Second}
	unreachable.pace = func(context.Context) error { return nil }
	if got := shodanError(t, unreachable.toolCount(), `{"query": "nginx"}`); !strings.Contains(got, "request failed") || strings.Contains(got, "unit-test-key") {
		t.Errorf("transport error must be redacted: %s", got)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := newShodanClient("https://api.shodan.io", func() string { return "unit-test-key" }).toolHost().Call(cancelled, json.RawMessage(`{"ip": "1.1.1.1"}`), nil)
	if err != nil || !res.IsError {
		t.Errorf("cancelled call: err=%v isError=%v", err, res.IsError)
	}
}

func TestShodanPace(t *testing.T) {
	c := newShodanClient("https://api.shodan.io", func() string { return "unit-test-key" })
	if err := c.pace(context.Background()); err != nil {
		t.Fatalf("first call must not wait: %v", err)
	}
	started := time.Now()
	if err := c.pace(context.Background()); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(started); waited < shodanMinGap-time.Second/5 {
		t.Errorf("second call waited %v", waited)
	}
}

func TestShodanToolsSeededAndKeyRoundTrip(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	td := t.TempDir()
	s := New(ctx, m, td, td, td)
	t.Cleanup(func() { agent.ToolResolve = nil })
	t.Setenv(envShodanKey, "")
	_ = m.pg.SetSetting(settingShodanKey, "")
	t.Cleanup(func() { _ = m.pg.SetSetting(settingShodanKey, "") })

	for _, name := range []string{"shodan_host", "shodan_search", "shodan_count", "shodan_domain", "shodan_dns"} {
		row, err := m.pg.GetTool(name)
		if err != nil || row == nil {
			t.Fatalf("%s not seeded: %v", name, err)
		}
		if !row.Enabled {
			t.Errorf("%s not enabled", name)
		}
		for _, want := range shodanAgents {
			if !contains(row.Agents, want) {
				t.Errorf("%s is not bound to %s: %v", name, want, row.Agents)
			}
		}
	}

	fake := newShodanFake(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api-info":
			writeFakeJSON(t, w, map[string]any{"plan": "basic", "query_credits": 10000, "scan_credits": 5120, "monitored_ips": 0, "unlocked": true})
		case "/shodan/host/1.1.1.1":
			writeFakeJSON(t, w, map[string]any{"ip_str": "1.1.1.1", "ports": []any{53}, "data": []any{map[string]any{"port": 53, "data": "dns"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	client := fake.client()
	client.key = s.shodanAPIKey
	s.shodanMu.Lock()
	s.shodanCli = client
	s.shodanMu.Unlock()

	rec := httptest.NewRecorder()
	s.testShodan(rec, httptest.NewRequest(http.MethodPost, "/api/settings/shodan/test", strings.NewReader(`{}`)))
	if !strings.Contains(rec.Body.String(), `"ok":false`) || !strings.Contains(rec.Body.String(), "no API key") {
		t.Errorf("test without a key: %s", rec.Body.String())
	}

	rec = httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"shodan_api_key": "  unit-test-key  "}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("put settings: %d %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "unit-test-key") || !strings.Contains(rec.Body.String(), `"shodan_key_set":true`) {
		t.Errorf("settings response leaks or misreports the key: %s", rec.Body.String())
	}
	if v, _, _ := m.pg.GetSetting(settingShodanKey); v != "unit-test-key" {
		t.Errorf("stored key %q", v)
	}
	rec = httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"shodan_api_key": "***"}`)))
	if v, _, _ := m.pg.GetSetting(settingShodanKey); v != "unit-test-key" {
		t.Errorf("masked save overwrote the key: %q", v)
	}

	rec = httptest.NewRecorder()
	s.testShodan(rec, httptest.NewRequest(http.MethodPost, "/api/settings/shodan/test", strings.NewReader(`{}`)))
	if body := rec.Body.String(); !strings.Contains(body, `"ok":true`) || !strings.Contains(body, `"plan":"basic"`) || !strings.Contains(body, `"query_credits":10000`) {
		t.Errorf("test with the stored key: %s", body)
	}
	if got := shodanJSON(t, s.shodanTools()[0], `{"ip": "1.1.1.1"}`); got["ip_str"] != "1.1.1.1" {
		t.Errorf("host tool through the server: %v", got)
	}
	if fake.requests.Load() < 2 {
		t.Errorf("the server tools must use the configured client: %d requests", fake.requests.Load())
	}
}

func TestShodanLive(t *testing.T) {
	key := os.Getenv("STREETZ_SHODAN_LIVE_KEY")
	if key == "" {
		t.Skip("set STREETZ_SHODAN_LIVE_KEY to run the live Shodan test")
	}
	client := newShodanClient(shodanBaseURL, func() string { return key })
	host := shodanJSON(t, client.toolHost(), `{"ip": "8.8.8.8", "banners": false}`)
	if host["ip_str"] != "8.8.8.8" || len(shodanItems(t, host["services"])) == 0 || host["cached"] != false {
		t.Errorf("live host lookup: %v", host)
	}
	if again := shodanJSON(t, client.toolHost(), `{"ip": "8.8.8.8"}`); again["cached"] != true {
		t.Errorf("live host lookup should be cached on the second call: %v", again["cached"])
	}
	search := shodanJSON(t, client.toolSearch(), `{"query": "hostname:dns.google", "limit": 2, "banners": false}`)
	if search["total"].(float64) <= 0 || search["returned"].(float64) == 0 {
		t.Errorf("live search: %v", search)
	}
	if got := shodanError(t, client.toolSearch(), `{"query": "((("}`); !strings.Contains(got, "Invalid search query") {
		t.Errorf("live invalid query: %s", got)
	}
	count := shodanJSON(t, client.toolCount(), `{"query": "domain:example.com"}`)
	if count["total"].(float64) <= 0 || len(shodanMap(t, count["facets"])) != 3 {
		t.Errorf("live count: %v", count)
	}
	domain := shodanJSON(t, client.toolDomain(), `{"domain": "example.com"}`)
	names := shodanItems(t, domain["subdomains"])
	if len(names) == 0 {
		t.Fatalf("live domain lookup returned no subdomains: %v", domain)
	}
	for _, item := range names {
		if name := shodanMap(t, item)["name"].(string); !strings.HasSuffix(name, ".example.com") && name != "example.com" {
			t.Errorf("subdomain outside the domain: %s", name)
		}
	}
	dns := shodanJSON(t, client.toolDNS(), `{"hostnames": "dns.google,example.com", "ips": "8.8.8.8"}`)
	if shodanMap(t, dns["resolve"])["dns.google"] == nil || len(shodanItems(t, shodanMap(t, dns["reverse"])["8.8.8.8"])) == 0 {
		t.Errorf("live dns: %v", dns)
	}
	t.Logf("live: %d subdomains, total %v, dns %v", len(names), domain["total"], dns)
}
