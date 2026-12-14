package server

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func fakeIPServer(ip string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ip":"` + ip + `"}`))
	}))
}

func TestProbeOneUserAgent(t *testing.T) {
	for _, ua := range []string{"", "Captured-UA/1.0"} {
		t.Run(ua, func(t *testing.T) {
			t.Setenv("STREETZ_HTTP_USER_AGENT", ua)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.UserAgent(); ua == "" && !strings.HasPrefix(got, "Mozilla/5.0 ") {
					t.Errorf("random UA missing: %q", got)
				} else if ua != "" && got != ua {
					t.Errorf("User-Agent = %q, want %q", got, ua)
				}
				fmt.Fprint(w, `{"ip":"203.0.113.7"}`)
			}))
			defer server.Close()
			ip, err := probeOne(context.Background(), server.Client(), server.URL)
			if err != nil || ip != "203.0.113.7" {
				t.Fatalf("ip = %q, err = %v", ip, err)
			}
		})
	}
}

func TestProbeEgress(t *testing.T) {
	okSrv := fakeIPServer("203.0.113.7")
	defer okSrv.Close()
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><body>access denied</body></html>"))
	}))
	defer htmlSrv.Close()
	deniedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer deniedSrv.Close()
	fallbackSrv := fakeIPServer("203.0.113.42")
	defer fallbackSrv.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Host {
		case strings.TrimPrefix(okSrv.URL, "http://"):
			_, _ = w.Write([]byte(`{"ip":"203.0.113.7"}`))
		case strings.TrimPrefix(htmlSrv.URL, "http://"):
			_, _ = w.Write([]byte("<html><body>access denied</body></html>"))
		case strings.TrimPrefix(deniedSrv.URL, "http://"):
			http.Error(w, "nope", http.StatusForbidden)
		case strings.TrimPrefix(fallbackSrv.URL, "http://"):
			_, _ = w.Write([]byte(`{"ip":"203.0.113.42"}`))
		default:
			http.Error(w, "unknown target", http.StatusBadGateway)
		}
	}))
	defer proxy.Close()

	cases := []struct {
		name    string
		proxy   string
		probes  []string
		timeout time.Duration
		check   func(t *testing.T, res egressProbeResult)
	}{
		{
			name: "Get IP via proxy", proxy: proxy.URL, probes: []string{okSrv.URL}, timeout: 5 * time.Second,
			check: func(t *testing.T, res egressProbeResult) {
				if !res.OK || res.ExitIP != "203.0.113.7" || res.Via != "http" {
					t.Fatalf("got %+v, expected success with via=http and IP=203.0.113.7", res)
				}
			},
		},
		{
			name: "Invalid scheme rejected locally", proxy: "ftp://127.0.0.1:21", probes: nil, timeout: time.Second,
			check: func(t *testing.T, res egressProbeResult) {
				if res.OK || res.Error == "" {
					t.Fatalf("Invalid scheme should fail with reason, got %+v", res)
				}
				if res.LatencyMS > 500 {
					t.Fatalf("Format validation should run locally, elapsed %dms is too high", res.LatencyMS)
				}
				if res.Probes == nil {
					t.Fatal("probes should not be nil (serializes to null)")
				}
			},
		},
		{
			name: "Dead proxy returns reason", proxy: "socks5://127.0.0.1:1",
			probes: []string{"http://example.invalid"}, timeout: 2 * time.Second,
			check: func(t *testing.T, res egressProbeResult) {
				if res.OK {
					t.Fatal("Dead proxy should not succeed")
				}
				if len(res.Probes) == 0 || res.Probes[0].Error == "" {
					t.Fatalf("Should attempt at least once and return reason, got %+v", res.Probes)
				}
			},
		},
		{
			name: "HTML is not treated as an IP", proxy: proxy.URL, probes: []string{htmlSrv.URL}, timeout: 5 * time.Second,
			check: func(t *testing.T, res egressProbeResult) {
				if res.OK {
					t.Fatalf("Anti-bot/error page should not be treated as an IP, actual exit_ip=%q", res.ExitIP)
				}
			},
		},
		{
			name: "Automatically falls back to next address when first fails", proxy: proxy.URL,
			probes: []string{deniedSrv.URL, fallbackSrv.URL}, timeout: 5 * time.Second,
			check: func(t *testing.T, res egressProbeResult) {
				if !res.OK || res.ExitIP != "203.0.113.42" {
					t.Fatalf("Should fall back to second address and succeed, got %+v", res)
				}
				if len(res.Probes) != 2 {
					t.Fatalf("Should record 2 attempts, got %d", len(res.Probes))
				}
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			c.check(t, probeEgress(context.Background(), c.proxy, "", c.probes, c.timeout))
		})
	}
}

func TestProbeEgressThroughProxy(t *testing.T) {
	var proxied int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxied, 1)
		_, _ = w.Write([]byte(`{"ip":"198.51.100.9"}`))
	}))
	defer proxy.Close()

	res := probeEgress(context.Background(), proxy.URL, "", []string{"http://example.invalid/ip"}, 5*time.Second)
	if !res.OK {
		t.Fatalf("Probe via proxy should succeed: %s / %+v", res.Error, res.Probes)
	}
	if atomic.LoadInt32(&proxied) == 0 {
		t.Fatal("Proxy received no requests -- Transport did not go through proxy")
	}
	if res.ExitIP != "198.51.100.9" {
		t.Fatalf("Egress IP = %q, expected 198.51.100.9 from proxy", res.ExitIP)
	}
	if res.Via != "http" || res.ViaLabel != "HTTP proxy" {
		t.Fatalf("Incorrect via/via_label: %q / %q", res.Via, res.ViaLabel)
	}
}

func TestProbeEgressTrustsCustomCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"192.0.2.5"}`))
	}))
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	if res := probeEgress(context.Background(), "", "", []string{srv.URL}, 5*time.Second); res.OK {
		t.Fatal("Should not succeed when self-signed CA is untrusted")
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		client, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			_ = upstream.Close()
			return
		}
		_, _ = fmt.Fprint(rw, "HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = rw.Flush()
		go func() {
			_, _ = io.Copy(upstream, client)
			_ = upstream.Close()
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
	}))
	defer proxy.Close()
	res := probeEgress(context.Background(), proxy.URL, caPath, []string{srv.URL}, 5*time.Second)
	if !res.OK || res.ExitIP != "192.0.2.5" {
		t.Fatalf("Should get IP after trusting CA, got %+v / %+v", res.Error, res.Probes)
	}
}

func TestJudgeEgress(t *testing.T) {
	ok := egressProbeResult{OK: true, ExitIP: "1.2.3.4"}
	bad := egressProbeResult{OK: false, Error: "x"}

	cases := []struct {
		name string
		rep  egressReport
		want bool
	}{
		{"No proxy configured: only (1) Direct", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Skipped: true},
		}}, true},
		{"Proxy configured and reachable", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Result: ok},
		}}, true},
		{"Direct reachable but proxy unreachable", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: ok}, {Key: "global", Result: bad},
		}}, false},
		{"Proxy reachable, direct unreachable", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: bad}, {Key: "global", Result: ok},
		}}, true},
		{"Both rows failed", egressReport{Checks: []egressCheck{
			{Key: "direct", Result: bad}, {Key: "global", Result: bad},
		}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := judgeEgress(c.rep); got != c.want {
				t.Fatalf("got %v want %v", got, c.want)
			}
		})
	}
}

func TestEgressWarnings(t *testing.T) {
	okChecks := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: true, ExitIP: "8.8.8.8"}},
	}
	sameIP := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
	}
	proxyDown := []egressCheck{
		{Key: "direct", Result: egressProbeResult{OK: true, ExitIP: "9.9.9.9"}},
		{Key: "global", Result: egressProbeResult{OK: false, Error: "connection refused"}},
	}

	cases := []struct {
		name    string
		rep     egressReport
		pending bool
		saved   string
		want    string
		wantNot string
	}{
		{"W2 capture off + socks5", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: okChecks},
			false, "socks5://1.2.3.4:1080", "python urllib", ""},
		{"W2 no false positive: saved proxy uses http", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: okChecks},
			true, "http://1.2.3.4:8080", "", "python urllib"},
		{"W2 no false negative: saved proxy is socks5", egressReport{Capture: false, Configured: "http://1.2.3.4:8080", Checks: okChecks},
			true, "socks5://1.2.3.4:1080", "python urllib", ""},
		{"W2 not triggered when (2) is unreachable", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080", Checks: proxyDown},
			false, "socks5://1.2.3.4:1080", "", "python urllib"},
		{"W3 both rows have same IP", egressReport{Configured: "http://1.2.3.4:8080", Checks: sameIP},
			false, "", "egress IPs are the same", ""},
		{"W3 no false positive: different IPs", egressReport{Configured: "http://1.2.3.4:8080", Checks: okChecks},
			false, "", "", "egress IPs are the same"},
		{"W4 capture on + no proxy", egressReport{Capture: true, Configured: ""},
			false, "", "direct", ""},
		{"W4 no false positive: saved config still has proxy", egressReport{Capture: true, Configured: ""},
			true, "http://1.2.3.4:8080", "", "no global proxy is configured"},
		{"W1 unsaved form value", egressReport{Capture: false, Configured: "socks5://1.2.3.4:1080"},
			true, "", "not yet saved", ""},
		{"W5 loopback 127.0.0.1", egressReport{Configured: "http://127.0.0.1:7897"},
			false, "", "loopback address", ""},
		{"W5 loopback localhost", egressReport{Configured: "socks5://localhost:1080"},
			false, "", "loopback address", ""},
		{"W5 no false positive: LAN address", egressReport{Configured: "http://192.168.1.5:8080"},
			false, "", "", "loopback address"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := egressWarnings(c.rep, c.pending, c.saved)
			if c.want != "" && !hasSubstr(w, c.want) {
				t.Fatalf("Should contain %q, actual %v", c.want, w)
			}
			if c.wantNot != "" && hasSubstr(w, c.wantNot) {
				t.Fatalf("Should not contain %q, actual %v", c.wantNot, w)
			}
		})
	}
}

func TestSchemeLabel(t *testing.T) {
	cases := map[string]string{
		"http":    "HTTP proxy",
		"HTTPS":   "HTTPS proxy",
		"socks5":  "SOCKS5 proxy",
		"socks5h": "SOCKS5 proxy",
		"socks4":  "SOCKS4 Proxy",
	}
	for in, want := range cases {
		if got := schemeLabel(in); got != want {
			t.Errorf("schemeLabel(%q)=%q, expected %q", in, got, want)
		}
	}
}

func TestEgressTarget(t *testing.T) {
	const (
		cfg  = "http://10.0.0.9:8080"
		mitm = "http://127.0.0.1:8788"
		ca   = "/app/data/traffic/_ca/mitmproxy-ca-cert.pem"
	)

	cases := []struct {
		name      string
		cfg       string
		capture   bool
		pending   bool
		agentPrxy string
		wantAddr  string
		wantCA    string
		wantViaM  bool
	}{
		{"Capture off: direct to form value", cfg, false, false, mitm, cfg, "", false},
		{"Capture off + unsaved: still direct to form value", cfg, false, true, mitm, cfg, "", false},
		{"Capture on + saved: route via MITM with CA", cfg, true, false, mitm, mitm, ca, true},
		{"Capture on + unsaved: skip MITM", cfg, true, true, mitm, cfg, "", false},
		{"Empty proxy: no request sent", "", true, false, mitm, "", "", false},
		{"Capture on but unable to get MITM address", cfg, true, false, "", cfg, "", false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr, gotCA, viaM := egressTarget(c.cfg, c.capture, c.pending, c.agentPrxy, ca)
			if addr != c.wantAddr || gotCA != c.wantCA || viaM != c.wantViaM {
				t.Fatalf("got (addr=%q ca=%q viaMITM=%v), expected (%q %q %v)",
					addr, gotCA, viaM, c.wantAddr, c.wantCA, c.wantViaM)
			}
		})
	}
}

func TestBuildProbeTransport(t *testing.T) {
	t.Run("Direct connection does not read HTTP_PROXY", func(t *testing.T) {
		t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
		t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
		tr, err := buildProbeTransport(nil, "")
		if err != nil {
			t.Fatalf("Empty CA should not return an error: %v", err)
		}
		if tr.Proxy != nil {
			t.Fatal("Direct Transport should not set Proxy, otherwise it reads HTTP_PROXY")
		}
	})

	t.Run("CA file does not exist", func(t *testing.T) {
		if _, err := buildProbeTransport(nil, "/nonexistent/ca.pem"); err == nil {
			t.Fatal("Should return an error instead of silently degrading to a Transport that throws x509 errors")
		}
	})

	t.Run("CA content is not PEM", func(t *testing.T) {
		bad := filepath.Join(t.TempDir(), "bad.pem")
		if err := os.WriteFile(bad, []byte("not a pem"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := buildProbeTransport(nil, bad); err == nil {
			t.Fatal("Should return an error")
		}
	})
}

func hasSubstr(list []string, sub string) bool {
	for _, s := range list {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func TestValidateProbeURL(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")

	ok := []string{
		"http://192.168.132.130:19000/",
		"https://api.ipify.org?format=json",
		"http://10.0.0.5:8080/",
		"https://172.16.10.20/",
		"http://example.com/",
	}
	for _, raw := range ok {
		if _, err := validateProbeURL(raw); err != nil {
			t.Fatalf("%s should be allowed, but returned %v", raw, err)
		}
	}

	bad := map[string]string{
		"ftp://example.com/":             "only supports http / https",
		"file:///etc/passwd":             "only supports http / https",
		"/relative/path":                 "only supports http / https",
		"http:///nohost":                 "missing a hostname",
		"http://127.0.0.1:8080/":         "Access to localhost",
		"http://localhost:8080/":         "Access to localhost",
		"http://169.254.169.254/latest/": "Access to localhost",
		"http://[::1]:8080/":             "Access to localhost",
	}
	for raw, want := range bad {
		_, err := validateProbeURL(raw)
		if err == nil {
			t.Fatalf("%s should be denied", raw)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("Error for %s should contain %q, actual %v", raw, want, err)
		}
	}
}

func TestProbeCheckRedirect(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "")

	via := []*http.Request{httptest.NewRequest(http.MethodGet, "https://api.ipify.org", nil)}
	if err := probeCheckRedirect(httptest.NewRequest(http.MethodGet, "https://api.ipify.org/ip", nil), via); err != nil {
		t.Fatalf("Same-host redirect should be allowed, actual %v", err)
	}
	if err := probeCheckRedirect(httptest.NewRequest(http.MethodGet, "https://ifconfig.me/ip", nil), via); err == nil {
		t.Fatal("Redirect across public hosts must be denied")
	}
	if err := probeCheckRedirect(httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8787/api/settings", nil), via); err == nil {
		t.Fatal("Redirect to localhost must be denied")
	}
	if err := probeCheckRedirect(httptest.NewRequest(http.MethodGet, "https://api.ipify.org", nil),
		[]*http.Request{via[0], via[0], via[0]}); err == nil {
		t.Fatal("More than 3 hops must be denied")
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ip":"203.0.113.9"}`))
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.RedirectHandler(target.URL, http.StatusFound))
	defer redirector.Close()
	_, err := (&http.Client{CheckRedirect: probeCheckRedirect}).Get(redirector.URL)
	if err == nil || !strings.Contains(err.Error(), "Refused cross-host redirect") {
		t.Fatalf("httptest cross-host 302 should fail, got %v", err)
	}
}

func TestProbeEgressBlocksLoopback(t *testing.T) {
	t.Setenv(repeaterAllowLocalEnv, "1")
	srv := fakeIPServer("203.0.113.7")
	defer srv.Close()

	res := probeEgress(context.Background(), "", "", []string{srv.URL}, 2*time.Second)
	if res.OK {
		t.Fatalf("Connecting to 127.0.0.1 should fail, actual %+v", res)
	}
	if len(res.Probes) != 1 || !strings.Contains(res.Probes[0].Error, "Access to localhost") {
		t.Fatalf("Error should state localhost address is denied, actual %+v", res.Probes)
	}
	if strings.Contains(res.Probes[0].Error, repeaterAllowLocalEnv) {
		t.Fatalf("probe error should not suggest repeater local escape hatch, actual %+v", res.Probes[0])
	}
}

func TestMaskSecrets(t *testing.T) {
	cases := map[string]string{
		"http://user:pass@192.168.1.5:8080": "http://***@192.168.1.5:8080",
		"http://192.168.1.5:8080":           "http://192.168.1.5:8080",
		`socks5://u:p@h:1080: dial tcp`:     "socks5://***@h:1080: dial tcp",
	}
	for in, want := range cases {
		if got := maskSecrets(in); got != want {
			t.Fatalf("maskSecrets(%q) = %q, expected %q", in, got, want)
		}
	}
}
