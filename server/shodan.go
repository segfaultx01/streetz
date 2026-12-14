package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

const (
	settingShodanKey = "shodan_api_key"
	envShodanKey     = "STREETZ_SHODAN_API_KEY"
	shodanBaseURL    = "https://api.shodan.io"
	shodanUserAgent  = "streetz-shodan-client/1.1"
	shodanFlag       = "shodan_tools_v1"
	shodanTimeout    = 30 * time.Second
	shodanMinGap     = time.Second
	shodanCacheTTL   = 15 * time.Minute
	shodanDNSTTL     = time.Hour
	shodanCacheLimit = 256
	shodanMaxLimit   = 100
	shodanMaxBanner  = 1000
)

var shodanAgents = []string{"planner", "worker", "mainagent", "pentest", "auto"}

var shodanHostFields = []string{"ip_str", "ipv6", "hostnames", "domains", "org", "isp", "asn", "os", "country_name", "country_code",
	"region_code", "city", "latitude", "longitude", "last_update", "ports", "area_code"}
var shodanMatchFields = []string{"ip_str", "ipv6", "port", "transport", "product", "version", "os", "org", "isp", "asn", "timestamp"}
var shodanServiceFields = []string{"port", "transport", "protocol", "product", "version", "os", "org", "isp", "asn", "link", "uptime", "timestamp"}
var shodanHTTPFields = []string{"title", "server", "status", "host", "location", "auth", "content_type", "redirects"}
var shodanSSLFields = []string{"versions", "cipher", "trusted"}
var shodanLocationFields = []string{"country_name", "country_code", "region_code", "city"}

type shodanClient struct {
	base   string
	key    func() string
	client *http.Client
	pace   func(context.Context) error
	mu     sync.Mutex
	last   time.Time
	cache  map[string]shodanCacheEntry
}

type shodanCacheEntry struct {
	at    time.Time
	value map[string]any
}

func newShodanClient(base string, key func() string) *shodanClient {
	c := &shodanClient{base: base, key: key, cache: map[string]shodanCacheEntry{}, client: &http.Client{
		Timeout:   shodanTimeout,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second, TLSHandshakeTimeout: 10 * time.Second},
	}}
	c.pace = c.throttle
	return c
}

func (s *Server) shodan() *shodanClient {
	s.shodanMu.Lock()
	defer s.shodanMu.Unlock()
	if s.shodanCli == nil {
		s.shodanCli = newShodanClient(shodanBaseURL, s.shodanAPIKey)
	}
	return s.shodanCli
}

func (s *Server) shodanAPIKey() string {
	if v, _, _ := s.m.pg.GetSetting(settingShodanKey); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(os.Getenv(envShodanKey))
}

func (c *shodanClient) get(ctx context.Context, path string, params url.Values, ttl time.Duration) (map[string]any, bool, error) {
	cacheKey := path + "?" + params.Encode()
	if entry, ok := c.cached(cacheKey, ttl); ok {
		return entry.value, true, nil
	}
	key := strings.TrimSpace(c.key())
	if key == "" {
		return nil, false, errors.New("shodan: no API key, set shodan_api_key in Settings or STREETZ_SHODAN_API_KEY")
	}
	if err := c.pace(ctx); err != nil {
		return nil, false, err
	}
	params.Set("key", key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path+"?"+params.Encode(), nil)
	if err != nil {
		return nil, false, errors.New("shodan: invalid request")
	}
	req.Header.Set("User-Agent", shodanUserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("shodan: request failed: %s", c.redact(err.Error(), key))
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, false, shodanStatusError(resp.StatusCode, body)
	}
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		if len(strings.TrimSpace(string(body))) > 0 {
			return nil, false, errors.New("shodan: unexpected response format")
		}
		payload = map[string]any{}
	}
	c.remember(cacheKey, payload)
	return payload, false, nil
}

func shodanStatusError(status int, body []byte) error {
	switch status {
	case http.StatusUnauthorized:
		return errors.New("shodan: the API key was rejected, check shodan_api_key in Settings or STREETZ_SHODAN_API_KEY")
	case http.StatusForbidden:
		return errors.New("shodan: 403 challenge page, retry in a minute")
	case http.StatusTooManyRequests:
		return errors.New("shodan: rate limited (429), wait a minute and retry")
	}
	text := strings.TrimSpace(string(body))
	var payload map[string]any
	if json.Unmarshal(body, &payload) == nil {
		if msg, ok := payload["error"].(string); ok {
			text = msg
		}
	}
	if index := strings.Index(text, "<"); index > 0 {
		text = text[:index]
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 200 {
		text = text[:200]
	}
	if text == "" {
		return fmt.Errorf("shodan: %s", http.StatusText(status))
	}
	return fmt.Errorf("shodan: %s: %s", http.StatusText(status), text)
}

func (c *shodanClient) redact(text, key string) string {
	return strings.ReplaceAll(text, key, "***")
}

func (c *shodanClient) throttle(ctx context.Context) error {
	c.mu.Lock()
	wait := shodanMinGap - time.Since(c.last)
	c.last = time.Now()
	c.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *shodanClient) cached(key string, ttl time.Duration) (shodanCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.cache[key]
	if !ok || time.Since(entry.at) > ttl {
		return shodanCacheEntry{}, false
	}
	return entry, true
}

func (c *shodanClient) remember(key string, value map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= shodanCacheLimit {
		oldestKey, oldest := "", time.Now()
		for k, entry := range c.cache {
			if entry.at.Before(oldest) {
				oldest, oldestKey = entry.at, k
			}
		}
		delete(c.cache, oldestKey)
	}
	c.cache[key] = shodanCacheEntry{at: time.Now(), value: value}
}

func (c *shodanClient) forget() {
	c.mu.Lock()
	c.cache = map[string]shodanCacheEntry{}
	c.mu.Unlock()
}

func shodanPick(in map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, key := range keys {
		if value, ok := in[key]; ok && value != nil {
			out[key] = value
		}
	}
	return out
}

func shodanClip(text string, limit int) string {
	if limit <= 0 || len(text) <= limit {
		return text
	}
	return text[:limit] + "..."
}

func shodanList(value any, limit int) []string {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil
	}
	seen, out := map[string]bool{}, []string{}
	for _, item := range items {
		text, ok := item.(string)
		if !ok || text == "" || seen[text] {
			continue
		}
		seen[text] = true
		out = append(out, text)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func shodanCertName(value any) string {
	fields, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	if cn, ok := fields["CN"].(string); ok {
		return cn
	}
	if org, ok := fields["O"].(string); ok {
		return org
	}
	return ""
}

func shodanSSL(ssl map[string]any) map[string]any {
	out := shodanPick(ssl, shodanSSLFields...)
	if cert, ok := ssl["cert"].(map[string]any); ok {
		if name := shodanCertName(cert["issuer"]); name != "" {
			out["issuer"] = name
		}
		if name := shodanCertName(cert["subject"]); name != "" {
			out["subject"] = name
		}
		if expired, ok := cert["expired"].(bool); ok {
			out["expired"] = expired
		}
	}
	return out
}

func shodanExtras(raw, out map[string]any) {
	for key, limit := range map[string]int{"cpe": 3, "vulns": 30, "tags": 10} {
		if list := shodanList(raw[key], limit); len(list) > 0 {
			out[key] = list
		}
	}
	if info, ok := raw["http"].(map[string]any); ok {
		if picked := shodanPick(info, shodanHTTPFields...); len(picked) > 0 {
			out["http"] = picked
		}
	}
	if ssl, ok := raw["ssl"].(map[string]any); ok {
		if picked := shodanSSL(ssl); len(picked) > 0 {
			out["ssl"] = picked
		}
	}
}

func shodanService(raw map[string]any, banners bool, chars int) map[string]any {
	out := shodanPick(raw, shodanServiceFields...)
	if banners {
		if banner, ok := raw["data"].(string); ok && banner != "" {
			out["banner"] = shodanClip(strings.TrimSpace(banner), chars)
		}
		if html, ok := raw["html"].(string); ok && html != "" {
			out["html"] = shodanClip(strings.TrimSpace(html), chars)
		}
	}
	shodanExtras(raw, out)
	return out
}

func shodanMatch(raw map[string]any, banners bool, chars int) map[string]any {
	out := shodanPick(raw, shodanMatchFields...)
	if list := shodanList(raw["hostnames"], 5); len(list) > 0 {
		out["hostnames"] = list
	}
	if list := shodanList(raw["domains"], 5); len(list) > 0 {
		out["domains"] = list
	}
	if location, ok := raw["location"].(map[string]any); ok {
		for key, value := range shodanPick(location, shodanLocationFields...) {
			out[key] = value
		}
	}
	if banners {
		if banner, ok := raw["data"].(string); ok && banner != "" {
			out["banner"] = shodanClip(strings.TrimSpace(banner), chars)
		}
	}
	shodanExtras(raw, out)
	return out
}

func shodanArray(payload map[string]any, key string) []map[string]any {
	items, _ := payload[key].([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func shodanFacets(payload map[string]any) map[string][]map[string]any {
	raw, _ := payload["facets"].(map[string]any)
	out := map[string][]map[string]any{}
	for name, value := range raw {
		items, _ := value.([]any)
		list := []map[string]any{}
		for _, item := range items {
			if m, ok := item.(map[string]any); ok && len(list) < 10 {
				list = append(list, map[string]any{"value": m["value"], "count": m["count"]})
			}
		}
		if len(list) > 0 {
			out[name] = list
		}
	}
	return out
}

func shodanInput(in json.RawMessage) map[string]any {
	m := map[string]any{}
	if len(in) > 0 {
		_ = json.Unmarshal(in, &m)
	}
	return m
}

func shodanString(in map[string]any, key string) string {
	text, _ := in[key].(string)
	return strings.TrimSpace(text)
}

func shodanInt(in map[string]any, key string, fallback, min, max int) int {
	var n int
	switch v := in[key].(type) {
	case float64:
		n = int(v)
	case string:
		n, _ = strconv.Atoi(strings.TrimSpace(v))
	default:
		return fallback
	}
	if n < min || n > max {
		return fallback
	}
	return n
}

func shodanBool(in map[string]any, key string, fallback bool) bool {
	switch v := in[key].(type) {
	case bool:
		return v
	case string:
		return v == "true" || v == "1" || v == "yes"
	}
	return fallback
}

func shodanStrings(in map[string]any, key string, limit int) []string {
	var out []string
	switch v := in[key].(type) {
	case []any:
		out = shodanList(v, limit)
	case string:
		items := make([]any, 0, 8)
		for _, item := range strings.Split(v, ",") {
			items = append(items, item)
		}
		out = shodanList(items, limit)
	}
	return out
}

func shodanBannerOpts(in map[string]any) (bool, int) {
	return shodanBool(in, "banners", true), shodanInt(in, "banner_chars", 200, 20, shodanMaxBanner)
}

func (s *Server) shodanTools() []actool.CoreTool {
	return s.shodan().tools()
}

func (s *Server) seedShodanTools() {
	agents, _ := json.Marshal(shodanAgents)
	keys := []string{}
	for _, t := range s.shodanTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, agents)
		keys = append(keys, t.Name())
	}
	if v, _, _ := s.m.pg.GetSetting(shodanFlag); v == "true" {
		return
	}
	for _, agent := range shodanAgents {
		if err := s.m.pg.AddAgentToToolBinding(agent, keys); err != nil {
			log.Printf("[shodan] Failed to bind tools to %s: %v", agent, err)
			return
		}
	}
	_ = s.m.pg.SetSetting(shodanFlag, "true")
}

func (c *shodanClient) tools() []actool.CoreTool {
	return []actool.CoreTool{c.toolHost(), c.toolSearch(), c.toolCount(), c.toolDomain(), c.toolDNS()}
}

func (c *shodanClient) toolHost() actool.CoreTool {
	return roTool("shodan_host",
		"Look up an IP address or hostname in Shodan: open ports, each service with product, version, banner, CPE and known CVEs (vulns), plus hostnames, "+
			"organisation, ISP, ASN and location. Use it to profile a host before touching it and to collect versions for CVE matching. Results are cached for 15 minutes.",
		objSchema(map[string]any{
			"ip":           strParam("IPv4 or IPv6 address, or a hostname"),
			"port":         map[string]any{"type": "integer", "description": "Only the services listening on this port"},
			"banners":      map[string]any{"type": "boolean", "description": "Include service banners (default true)"},
			"banner_chars": map[string]any{"type": "integer", "description": "Longest banner to return (default 200, max 1000)"},
		}, "ip"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			req := shodanInput(in)
			host := shodanString(req, "ip")
			if host == "" {
				return actool.Errorf("shodan_host: ip is required"), nil
			}
			params := url.Values{}
			if port := shodanInt(req, "port", 0, 1, 65535); port > 0 {
				params.Set("port", strconv.Itoa(port))
			}
			banners, chars := shodanBannerOpts(req)
			payload, cached, err := c.get(ctx, "/shodan/host/"+url.PathEscape(host), params, shodanCacheTTL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := shodanPick(payload, shodanHostFields...)
			services := []map[string]any{}
			for _, raw := range shodanArray(payload, "data") {
				services = append(services, shodanService(raw, banners, chars))
			}
			out["services"] = services
			out["cached"] = cached
			return jsonResult(out)
		})
}

func (c *shodanClient) toolSearch() actool.CoreTool {
	return roTool("shodan_search",
		"Search Shodan with the full query syntax: filters such as hostname:, ip:, cidr:, port:, country:, city:, org:, isp:, asn:, os:, product:, version:, "+
			"cpe:, vuln:, http.title:, http.status:, ssl.cert.subject.CN:, after:, plus keywords and quoted phrases. Returns hosts with the service that matched, "+
			"up to 100 per call. Follow up with shodan_host for the full port list of a host and shodan_count to size a query.",
		objSchema(map[string]any{
			"query":        strParam("Shodan query, for example \"hostname:example.com port:443\" or \"vuln:CVE-2021-44228 country:LU\""),
			"limit":        map[string]any{"type": "integer", "description": "Maximum hosts to return (default 25, max 100)"},
			"facets":       strParam("Comma separated facets to summarise, for example \"port,country,org,os\""),
			"banners":      map[string]any{"type": "boolean", "description": "Include service banners (default true)"},
			"banner_chars": map[string]any{"type": "integer", "description": "Longest banner to return (default 200, max 1000)"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			req := shodanInput(in)
			query := shodanString(req, "query")
			if query == "" {
				return actool.Errorf("shodan_search: query is required"), nil
			}
			limit := shodanInt(req, "limit", 25, 1, shodanMaxLimit)
			params := url.Values{"query": {query}, "limit": {strconv.Itoa(limit)}}
			if facets := shodanString(req, "facets"); facets != "" {
				params.Set("facets", facets)
			}
			banners, chars := shodanBannerOpts(req)
			payload, cached, err := c.get(ctx, "/shodan/host/search", params, shodanCacheTTL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			matches := []map[string]any{}
			for _, raw := range shodanArray(payload, "matches") {
				matches = append(matches, shodanMatch(raw, banners, chars))
			}
			out := map[string]any{"query": query, "total": payload["total"], "returned": len(matches), "matches": matches, "cached": cached}
			if facets := shodanFacets(payload); len(facets) > 0 {
				out["facets"] = facets
			}
			return jsonResult(out)
		})
}

func (c *shodanClient) toolCount() actool.CoreTool {
	return roTool("shodan_count",
		"Count the hosts matching a Shodan query and break the count down by facets (default port, country, org) without returning hosts. "+
			"Use it to size a query and pick the filters before shodan_search.",
		objSchema(map[string]any{
			"query":  strParam("Shodan query, for example \"org:\\\"Acme Ltd\\\"\" or \"domain:example.com\""),
			"facets": strParam("Comma separated facets (default \"port,country,org\")"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			req := shodanInput(in)
			query := shodanString(req, "query")
			if query == "" {
				return actool.Errorf("shodan_count: query is required"), nil
			}
			params := url.Values{"query": {query}, "facets": {shodanString(req, "facets")}}
			if params.Get("facets") == "" {
				params.Set("facets", "port,country,org")
			}
			payload, cached, err := c.get(ctx, "/shodan/host/count", params, shodanCacheTTL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"query": query, "total": payload["total"], "facets": shodanFacets(payload), "cached": cached})
		})
}

func (c *shodanClient) toolDomain() actool.CoreTool {
	return roTool("shodan_domain",
		"Enumerate subdomains of a domain from the Shodan index (hostnames ending with the domain) and map them to IP addresses. "+
			"Inspects at most 100 hosts per call; run shodan_count with \"domain:<name>\" first to see the size. Results are cached for 15 minutes.",
		objSchema(map[string]any{
			"domain": strParam("Domain such as example.com"),
			"limit":  map[string]any{"type": "integer", "description": "Maximum hosts to inspect (default 100, max 100)"},
		}, "domain"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			req := shodanInput(in)
			domain := strings.TrimSuffix(strings.ToLower(shodanString(req, "domain")), ".")
			if parsed, err := url.Parse(domain); err == nil && parsed.Host != "" {
				domain = parsed.Host
			}
			domain = strings.TrimPrefix(domain, "*.")
			if domain == "" || strings.ContainsAny(domain, "/") {
				return actool.Errorf("shodan_domain: a domain is required, for example example.com"), nil
			}
			limit := shodanInt(req, "limit", shodanMaxLimit, 1, shodanMaxLimit)
			params := url.Values{"query": {"domain:" + domain}, "limit": {strconv.Itoa(limit)}}
			payload, cached, err := c.get(ctx, "/shodan/host/search", params, shodanCacheTTL)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			matches := shodanArray(payload, "matches")
			names, ips := map[string]string{}, map[string]bool{}
			for _, raw := range matches {
				ip, _ := raw["ip_str"].(string)
				for _, key := range []string{"hostnames", "domains"} {
					list, _ := raw[key].([]any)
					for _, item := range list {
						name, _ := item.(string)
						name = strings.TrimSuffix(strings.ToLower(name), ".")
						if (name == domain || strings.HasSuffix(name, "."+domain)) && (names[name] == "" || ip != "") {
							names[name] = ip
						}
					}
				}
			}
			sorted := make([]string, 0, len(names))
			for name := range names {
				sorted = append(sorted, name)
			}
			sort.Strings(sorted)
			subdomains := []map[string]any{}
			for _, name := range sorted {
				entry := map[string]any{"name": name}
				if ip := names[name]; ip != "" {
					entry["ip"] = ip
					ips[ip] = true
				}
				subdomains = append(subdomains, entry)
			}
			total, _ := payload["total"].(float64)
			return jsonResult(map[string]any{"domain": domain, "total": payload["total"], "subdomains": subdomains, "unique_ips": len(ips),
				"hosts_inspected": len(matches), "more_hosts": total > float64(len(matches)), "cached": cached})
		})
}

func (c *shodanClient) toolDNS() actool.CoreTool {
	return roTool("shodan_dns",
		"Resolve hostnames to IP addresses and reverse resolve IP addresses to hostnames with Shodan's DNS endpoints. "+
			"Use it to turn a subdomain list into IP targets before shodan_host.",
		objSchema(map[string]any{
			"hostnames": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Names to resolve (up to 100)"},
			"ips":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Addresses to reverse resolve (up to 100)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			req := shodanInput(in)
			hostnames, ips := shodanStrings(req, "hostnames", shodanMaxLimit), shodanStrings(req, "ips", shodanMaxLimit)
			if len(hostnames) == 0 && len(ips) == 0 {
				return actool.Errorf("shodan_dns: give hostnames or ips"), nil
			}
			out := map[string]any{}
			if len(hostnames) > 0 {
				payload, _, err := c.get(ctx, "/dns/resolve", url.Values{"hostnames": {strings.Join(hostnames, ",")}}, shodanDNSTTL)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				resolved := map[string]string{}
				for name, value := range payload {
					if ip, ok := value.(string); ok && ip != "" {
						resolved[strings.ToLower(name)] = ip
					}
				}
				out["resolve"] = resolved
			}
			if len(ips) > 0 {
				payload, _, err := c.get(ctx, "/dns/reverse", url.Values{"ips": {strings.Join(ips, ",")}}, shodanDNSTTL)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				reversed := map[string][]string{}
				for ip, value := range payload {
					if list := shodanList(value, 10); len(list) > 0 {
						reversed[ip] = list
					}
				}
				out["reverse"] = reversed
			}
			return jsonResult(out)
		})
}

func (s *Server) testShodan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Key string `json:"shodan_api_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	key := strings.TrimSpace(req.Key)
	if key == "" {
		key = s.shodanAPIKey()
	}
	if key == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "no API key"})
		return
	}
	client := s.shodan()
	if key != s.shodanAPIKey() {
		client = newShodanClient(shodanBaseURL, func() string { return key })
	}
	ctx, cancel := context.WithTimeout(r.Context(), shodanTimeout)
	defer cancel()
	payload, _, err := client.get(ctx, "/api-info", url.Values{}, shodanCacheTTL)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "plan": payload["plan"], "query_credits": payload["query_credits"],
		"scan_credits": payload["scan_credits"], "monitored_ips": payload["monitored_ips"], "unlocked": payload["unlocked"]})
}
