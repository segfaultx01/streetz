package server

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"streetz/internal/httpidentity"
)

const (
	targetCheckTimeout = 10 * time.Second
	targetCheckDial    = 5 * time.Second
	targetCheckPeek    = 64 << 10
	targetCheckMaxLen  = 2048
	targetCheckHops    = 5
)

var targetTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var targetSpace = regexp.MustCompile(`\s+`)

type TargetCheckResult struct {
	Address    string `json:"address"`
	OK         bool   `json:"ok"`
	Status     int    `json:"status,omitempty"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
	FinalURL   string `json:"final_url,omitempty"`
	Server     string `json:"server,omitempty"`
	PoweredBy  string `json:"powered_by,omitempty"`
	Title      string `json:"title,omitempty"`
	TLSWarning string `json:"tls_warning,omitempty"`
	TCPOpen    bool   `json:"tcp_open,omitempty"`
	Error      string `json:"error,omitempty"`
}

type probeOutcome struct {
	answered     bool
	certRejected bool
	certText     string
	status       int
	latency      time.Duration
	finalURL     string
	server       string
	poweredBy    string
	title        string
	tlsWarning   string
	errText      string
}

func (s *Server) checkTarget(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address string `json:"address"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	writeJSON(w, 200, CheckTarget(strings.TrimSpace(req.Address)))
}

func CheckTarget(raw string) TargetCheckResult {
	result := TargetCheckResult{Address: raw}
	if raw == "" {
		result.Error = "Enter an address to check"
		return result
	}
	if len(raw) > targetCheckMaxLen {
		result.Error = "Address is too long"
		return result
	}
	candidates, err := targetCheckURLs(raw)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	failure := ""
	for _, candidate := range candidates {
		outcome := probeHTTP(candidate, false)
		if outcome.certRejected {
			certText := outcome.certText
			outcome = probeHTTP(candidate, true)
			if outcome.answered {
				outcome.tlsWarning = "Certificate is not trusted: " + certText
			}
		}
		if outcome.answered {
			result.OK = true
			result.Status = outcome.status
			result.LatencyMS = outcome.latency.Milliseconds()
			result.FinalURL = outcome.finalURL
			result.Server = outcome.server
			result.PoweredBy = outcome.poweredBy
			result.Title = outcome.title
			result.TLSWarning = outcome.tlsWarning
			return result
		}
		failure = outcome.errText
	}
	if targetTCPOpen(candidates[0]) {
		result.OK = true
		result.TCPOpen = true
		result.Error = "The port accepts connections but does not answer HTTP"
		return result
	}
	result.Error = failure
	return result
}

func targetCheckURLs(raw string) ([]*url.URL, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ",;")
	if strings.ContainsAny(raw, " \t\r\n") {
		return nil, errors.New("Enter one address without spaces")
	}
	explicit := strings.Contains(raw, "://")
	if !explicit {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("Use an http:// or https:// address, a host name or an IP with a port")
	}
	if u.User != nil {
		return nil, errors.New("Do not put credentials in the address")
	}
	list := []*url.URL{u}
	if !explicit {
		secure := *u
		secure.Scheme = "https"
		list = append(list, &secure)
	}
	return list, nil
}

func targetCheckClient(insecure bool) *http.Client {
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: targetCheckDial}).DialContext,
		TLSHandshakeTimeout:   targetCheckDial,
		ResponseHeaderTimeout: targetCheckTimeout,
		DisableKeepAlives:     true,
		ForceAttemptHTTP2:     true,
	}
	if insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= targetCheckHops {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func probeHTTP(u *url.URL, insecure bool) probeOutcome {
	ctx, cancel := context.WithTimeout(context.Background(), targetCheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return probeOutcome{errText: err.Error()}
	}
	httpidentity.Apply(req)
	started := time.Now()
	resp, err := targetCheckClient(insecure).Do(req)
	if err != nil {
		return probeOutcome{
			errText:      targetCheckErrorText(err),
			certRejected: targetCertError(err),
			certText:     targetCertSummary(err),
		}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, targetCheckPeek))
	outcome := probeOutcome{
		answered:  true,
		status:    resp.StatusCode,
		latency:   time.Since(started),
		finalURL:  resp.Request.URL.String(),
		server:    resp.Header.Get("Server"),
		poweredBy: resp.Header.Get("X-Powered-By"),
	}
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
		if match := targetTitle.FindSubmatch(body); match != nil {
			title := targetSpace.ReplaceAllString(strings.TrimSpace(string(match[1])), " ")
			if runes := []rune(title); len(runes) > 120 {
				title = string(runes[:120])
			}
			outcome.title = title
		}
	}
	return outcome
}

func targetCertError(err error) bool {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "x509:")
}

func targetCertSummary(err error) string {
	text := err.Error()
	if index := strings.Index(text, "x509:"); index >= 0 {
		return text[index:]
	}
	return text
}

func targetCheckErrorText(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "Name does not resolve from the Streetz server"
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "connection refused"):
		return "Connection refused"
	case strings.Contains(text, "timeout") || errors.Is(err, context.DeadlineExceeded):
		return "No answer within " + targetCheckTimeout.String()
	case strings.Contains(text, "x509:"):
		return "Certificate error: " + targetCertSummary(err)
	case strings.Contains(text, "malformed"):
		return "The port is open but does not speak HTTP"
	}
	return err.Error()
}

func targetTCPOpen(u *url.URL) bool {
	port := u.Port()
	if port == "" {
		port = "80"
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(u.Hostname(), port), targetCheckDial)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
