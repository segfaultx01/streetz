package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/traffic"
)

const settingEgressProbeURL = "egress_probe_url"

var defaultEgressProbes = []string{
	"https://api.ipify.org?format=json",
	"https://ifconfig.me/ip",
}

func (m *Manager) EgressProbeURL() string {
	if m == nil || m.pg == nil {
		return ""
	}
	raw, _, _ := m.pg.GetSetting(settingEgressProbeURL)
	return strings.TrimSpace(raw)
}

func (m *Manager) egressProbes() []string {
	if raw := m.EgressProbeURL(); raw != "" {
		return []string{raw}
	}
	return defaultEgressProbes
}

func validateProbeURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("probe_url is not a valid URL")
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return "", errors.New("probe_url only supports http / https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("probe_url is missing a hostname")
	}
	if err := probeCheckURL(u); err != nil {
		return "", err
	}
	return raw, nil
}

func probeCheckRedirect(next *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("Too many redirects")
	}
	if len(via) > 0 && next.URL.Host != via[0].URL.Host {
		return fmt.Errorf("Refused cross-host redirect (%s -> %s)", via[0].URL.Host, next.URL.Host)
	}
	return probeCheckURL(next.URL)
}

func probeCheckURL(u *url.URL) error {
	host := strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = host[:zone]
	}
	ip := net.ParseIP(host)
	if ip == nil && repeaterLooksNumericHost(host) {
		var ok bool
		ip, ok = repeaterParseLegacyIPv4(host)
		if !ok {
			return fmt.Errorf("Refused unparseable numeric host address %q", host)
		}
	}
	if strings.EqualFold(host, "localhost") || (ip != nil && probeIsBlockedDialIP(ip)) {
		return errors.New("Access to localhost/link-local address denied")
	}
	return nil
}

func probeIsBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func probeBlockSensitiveDial(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("Unable to parse target address %q", host)
	}
	if probeIsBlockedDialIP(ip) {
		return fmt.Errorf("Access to localhost/link-local address %s denied", ip)
	}
	return nil
}

var userinfoRe = regexp.MustCompile(`://[^/@\s]+@`)

func maskSecrets(s string) string { return userinfoRe.ReplaceAllString(s, "://***@") }

type egressAttempt struct {
	URL       string `json:"url"`
	OK        bool   `json:"ok"`
	IP        string `json:"ip,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

type egressProbeResult struct {
	OK        bool            `json:"ok"`
	ExitIP    string          `json:"exit_ip,omitempty"`
	Via       string          `json:"via,omitempty"`
	ViaLabel  string          `json:"via_label,omitempty"`
	LatencyMS int64           `json:"latency_ms"`
	Error     string          `json:"error,omitempty"`
	Probes    []egressAttempt `json:"probes"`
}

type egressCheck struct {
	Key        string            `json:"key"`
	Label      string            `json:"label"`
	Path       string            `json:"path"`
	Skipped    bool              `json:"skipped,omitempty"`
	SkipReason string            `json:"skip_reason,omitempty"`
	SkipCode   string            `json:"skip_code,omitempty"`
	Result     egressProbeResult `json:"result"`
}

type egressReport struct {
	OK             bool             `json:"ok"`
	Capture        bool             `json:"capture"`
	Configured     string           `json:"configured"`
	AgentProxy     string           `json:"agent_proxy"`
	Checks         []egressCheck    `json:"checks"`
	Warnings       []string         `json:"warnings,omitempty"`
	WarningDetails []productMessage `json:"warning_details,omitempty"`
}

func probeEgress(ctx context.Context, proxyRaw, caPEMPath string, probes []string, timeout time.Duration) egressProbeResult {
	start := time.Now()

	var proxyURL *url.URL
	if strings.TrimSpace(proxyRaw) != "" {
		u, err := traffic.ValidateProxyURL(proxyRaw)
		if err != nil {
			return egressProbeResult{
				OK:        false,
				Error:     maskSecrets(err.Error()),
				LatencyMS: time.Since(start).Milliseconds(),
				Probes:    []egressAttempt{},
			}
		}
		proxyURL = u
	}

	tr, caErr := buildProbeTransport(proxyURL, caPEMPath)

	client := &http.Client{
		Transport:     tr,
		Timeout:       timeout + 2*time.Second,
		CheckRedirect: probeCheckRedirect,
	}

	attempts := make([]egressAttempt, 0, len(probes))
	for _, target := range probes {
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		t0 := time.Now()
		ip, err := probeOne(reqCtx, client, target)
		cancel()

		a := egressAttempt{URL: maskSecrets(target), LatencyMS: time.Since(t0).Milliseconds()}
		if err != nil {
			a.Error = maskSecrets(err.Error())
			if caErr != nil && strings.Contains(a.Error, "certificate") {
				a.Error = "Traffic capture CA unavailable (" + caErr.Error() + "): certificate errors may be caused by this." + a.Error
			}
		} else {
			a.OK, a.IP = true, ip
		}
		attempts = append(attempts, a)

		if a.OK {
			via, viaLabel := "direct", "Direct"
			if proxyURL != nil {
				via, viaLabel = proxyURL.Scheme, schemeLabel(proxyURL.Scheme)
			}
			return egressProbeResult{
				OK:        true,
				ExitIP:    ip,
				Via:       via,
				ViaLabel:  viaLabel,
				LatencyMS: time.Since(start).Milliseconds(),
				Probes:    attempts,
			}
		}
	}

	return egressProbeResult{
		OK:        false,
		Error:     "All probe addresses failed",
		LatencyMS: time.Since(start).Milliseconds(),
		Probes:    attempts,
	}
}

func schemeLabel(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "HTTP proxy"
	case "https":
		return "HTTPS proxy"
	case "socks5", "socks5h":
		return "SOCKS5 proxy"
	default:
		return strings.ToUpper(scheme) + " Proxy"
	}
}

func buildProbeTransport(proxyURL *url.URL, caPEMPath string) (*http.Transport, error) {
	tr := &http.Transport{
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 8 * time.Second,
	}
	if proxyURL != nil {
		tr.Proxy = http.ProxyURL(proxyURL)
	} else {
		tr.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: probeBlockSensitiveDial}).DialContext
	}
	if path := strings.TrimSpace(caPEMPath); path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return tr, fmt.Errorf("Unable to read %s", path)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return tr, fmt.Errorf("%s is not a valid PEM", path)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return tr, nil
}

func probeOne(ctx context.Context, client *http.Client, target string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	httpidentity.Apply(req)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var v struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &v) == nil && v.IP != "" {
		if net.ParseIP(strings.TrimSpace(v.IP)) == nil {
			return "", errors.New("The ip field in the response is not a valid IP")
		}
		return strings.TrimSpace(v.IP), nil
	}

	if s := strings.TrimSpace(string(body)); net.ParseIP(s) != nil {
		return s, nil
	}
	return "", fmt.Errorf("Unable to parse IP from response (received %d bytes; may be an anti-bot or proxy error page)", len(body))
}

func egressTarget(cfg string, capture, pending bool, agentProxy, agentCA string) (addr, ca string, viaMITM bool) {
	if cfg == "" {
		return "", "", false
	}
	if capture && !pending && agentProxy != "" {
		return agentProxy, agentCA, true
	}
	return cfg, "", false
}

func (s *Server) testEgressProxy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GlobalProxy string  `json:"global_proxy"`
		ProbeURL    *string `json:"probe_url"`
		Resume      bool    `json:"resume"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, err.Error())
		return
	}

	probes := s.m.egressProbes()
	if req.ProbeURL != nil {
		probes = defaultEgressProbes
		if u := strings.TrimSpace(*req.ProbeURL); u != "" {
			checked, err := validateProbeURL(u)
			if err != nil {
				writeErr(w, 400, err.Error())
				return
			}
			probes = []string{checked}
		}
	}

	capture := s.m.TrafficEnabled()
	agentProxy := s.m.ProxyAddr()
	agentCA := s.m.ProxyCACert()
	savedProxy := s.m.GlobalProxy()

	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var proxyGuards map[string]proxyReconnectGuard
	if req.Resume {
		proxyGuards = s.snapshotProxyReconnectGuardsWithExhausted(false, true)
	}

	configuredProxy := strings.TrimSpace(req.GlobalProxy)
	if strings.Contains(configuredProxy, "***") || strings.Contains(configuredProxy, "******") {
		configuredProxy = s.m.GlobalProxy()
	}
	pending := normalizeProxy(configuredProxy) != normalizeProxy(savedProxy)
	rep := egressReport{
		Capture:    capture,
		Configured: maskSecrets(configuredProxy),
		AgentProxy: maskSecrets(agentProxy),
	}

	rep.Checks = append(rep.Checks, egressCheck{
		Key:    "direct",
		Label:  "(1) Direct IP (bypassing proxy)",
		Result: s.runProxyProbe(ctx, "", "", probes, 10*time.Second),
	})

	if configuredProxy != "" {
		probeAddr, probeCA, viaMITM := egressTarget(configuredProxy, capture, pending, agentProxy, agentCA)
		timeout := 10 * time.Second
		if viaMITM {
			timeout = 15 * time.Second
		}
		rep.Checks = append(rep.Checks, egressCheck{
			Key:    "global",
			Label:  "(2) Egress IP via global proxy",
			Path:   maskSecrets(probeAddr),
			Result: s.runProxyProbe(ctx, probeAddr, probeCA, probes, timeout),
		})
	} else {
		skipReason := "The field is empty; no proxy is configured"
		skipCode := "no_proxy"
		if savedProxy != "" {
			skipReason = "The field is empty; the saved proxy is still active"
			skipCode = "saved_proxy_active"
		}
		rep.Checks = append(rep.Checks, egressCheck{
			Key:        "global",
			Label:      "(2) Egress IP via global proxy",
			Skipped:    true,
			SkipReason: skipReason,
			SkipCode:   skipCode,
			Result:     egressProbeResult{Probes: []egressAttempt{}},
		})
	}

	rep.OK = judgeEgress(rep)
	rep.Warnings = egressWarnings(rep, pending, savedProxy)
	rep.WarningDetails = egressWarningDetails(rep, pending, savedProxy)
	if req.Resume && rep.OK && !pending {
		s.proxyReconnectSuccessWithGuards(proxyGuards, nil)
	}
	writeJSON(w, 200, rep)
}

func normalizeProxy(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func judgeEgress(rep egressReport) bool {
	for _, c := range rep.Checks {
		if c.Key == "global" && !c.Skipped {
			return c.Result.OK
		}
	}
	for _, c := range rep.Checks {
		if c.Key == "direct" {
			return c.Result.OK
		}
	}
	return false
}

func egressWarnings(rep egressReport, pending bool, savedProxy string) []string {
	var out []string
	for _, notice := range egressWarningDetails(rep, pending, savedProxy) {
		out = append(out, notice.Message)
	}
	return out
}

func egressWarningDetails(rep egressReport, pending bool, savedProxy string) []productMessage {
	var out []productMessage
	add := func(code string, params map[string]any, message string) {
		out = append(out, productMessage{Code: code, Params: params, Message: message})
	}
	safeSavedProxy := maskSecrets(savedProxy)

	if pending {
		switch {
		case rep.Configured == "":
			add("pending_direct", map[string]any{"proxy": safeSavedProxy}, "This address is not yet saved; Agent currently still uses "+safeSavedProxy+". Will switch to direct connection after saving.")
		case savedProxy == "":
			add("pending_proxy", nil, "This address is not yet saved; Agent currently still connects directly."+
				"The result above reflects the value in the input box and takes effect after saving.")
		default:
			add("pending_change", map[string]any{"proxy": safeSavedProxy}, "This address is not yet saved; Agent currently still uses "+safeSavedProxy+
				". The result above reflects the value in the input box and takes effect after saving.")
		}
	}

	var directIP, proxyIP string
	proxyOK := false
	for _, c := range rep.Checks {
		switch c.Key {
		case "direct":
			directIP = c.Result.ExitIP
		case "global":
			if !c.Skipped {
				proxyIP = c.Result.ExitIP
				proxyOK = c.Result.OK
			}
		}
	}

	if !rep.Capture && proxyOK && strings.HasPrefix(strings.ToLower(savedProxy), "socks5") {
		add("socks_without_capture", nil, "Current mode is \"capture off + socks5\": this test uses a Go client (which always honors the proxy),"+
			"but agent tools may not -- curl works, while python urllib errors out directly."+
			"So success here does not mean all tools will use it; enable traffic capture for reliable routing (MITM dials directly).")
	}

	if directIP != "" && proxyIP != "" && directIP == proxyIP {
		add("same_ip", map[string]any{"ip": directIP}, fmt.Sprintf("Direct and proxy egress IPs are the same (%s): proxy may not be active or is only doing transparent forwarding,"+
			"or the jump host and this machine are behind the same NAT (sharing the same egress IP)."+
			"To distinguish: enter an internal echo service in \"Custom IP Probe Service\" and check if the source IP it sees changes to the jump host.", directIP))
	}

	if rep.Capture && savedProxy == "" {
		add("capture_direct", nil, "Traffic capture is enabled, but no global proxy is configured. Capture records traffic; outbound connections are still direct.")
	}

	if isLoopbackProxy(rep.Configured) {
		add("loopback_proxy", nil, "Proxy address is a loopback address (127.0.0.1 / localhost)."+
			"If ARTEX runs inside a container, 127.0.0.1 refers to the container itself and cannot reach a proxy on the host;"+
			"use a reachable host IP instead (e.g. http://192.168.x.x:port).")
	}

	return out
}

func isLoopbackProxy(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(u.Hostname())
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
