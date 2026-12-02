package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/transcript"
)

func (s *Server) seedCredentialProcessor() {
	const flag = "credential_processor_seed_v1"
	if s.m.pg.GetBool(flag, false) {
		return
	}
	a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey)
	if err != nil {
		return
	}
	if a == nil {
		a, err = s.m.pg.CreateAgent(db.CredentialAgentKey, "Credential triage", "Agent-toggled credential triage: splits username, password, Token, and Cookie from reported content only, without active login. Supports independent model binding; at most one model call per item.")
		if err != nil {
			return
		}
		if err = s.m.pg.SeedPromptIfEmpty(a.ID, agent.CredentialProcessorPrompt); err != nil {
			return
		}
		_ = s.m.pg.SetAgentMaxTurns(db.CredentialAgentKey, 1)
	}
	_ = s.m.pg.SetBool(flag, true)
}
func (s *Server) runCredentialProcessor() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		case <-s.credentialWake:
		}
		if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) || !s.m.pg.GetBool(db.SettingCredentialAgent, false) {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey)
		if err != nil || a == nil || !a.Enabled {
			continue
		}
		item, err := s.m.pg.ClaimCredentialJob(s.ctx, s.m.pg.GetBool(db.SettingCredentialTraffic, false), 0)
		if err != nil {
			if s.ctx.Err() == nil {
				log.Printf("[credentials] queue: %v", err)
			}
			continue
		}
		if item == nil {
			continue
		}
		s.processCredentialJob(s.ctx, item)
	}
}
func (s *Server) processCredentialJob(parent context.Context, item *db.Intelligence) {
	if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) || !s.m.pg.GetBool(db.SettingCredentialAgent, false) {
		_ = s.m.pg.FinishCredentialJob(parent, item, *item.Credentials)
		return
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	go func() {
		tick := time.NewTicker(500 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) || !s.m.pg.GetBool(db.SettingCredentialAgent, false) {
					cancel()
					return
				}
			}
		}
	}()
	result := *item.Credentials
	conversationID := result.ConversationID
	if conversationID == 0 {
		if c, err := s.m.pg.CreateConversation(db.CredentialAgentKey, "Credential triage - "+firstLine(item.Title, 42), nil); err == nil {
			conversationID = c.ID
			result.ConversationID = c.ID
			_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Worker: db.CredentialAgentKey, Kind: "user", Summary: "Credential report received, starting triage", Detail: item.Content})
		}
	}
	needsExtract := result.ForceExtract || result.SourceHash != db.CredentialSourceHash(item.Content) || result.Method == "" || (result.Error != "" && len(result.Accounts) == 0)
	result.State = "ready"
	result.ForceExtract = false
	result.Error = ""
	result.TrafficNote = ""
	sourceHash := db.CredentialSourceHash(item.Content)
	if needsExtract {
		result.Accounts = nil
		if result.SourceHash != sourceHash {
			result.Traffic = nil
		}
		result.InputTokens = 0
		result.OutputTokens = 0
		result.Model = ""
		result.Note = ""
		accounts, parsed := agent.ParseCredentialJSON(item.Content)
		if parsed {
			result.Method = "rules"
			result.Accounts = accounts
		} else {
			result.Method = "agent"
			prov, cfg, ok := s.agentBindingProvider(db.CredentialAgentKey)
			if !ok {
				prov, cfg, ok = s.globalProvider()
			}
			if !ok {
				result.State = "error"
				result.Error = "No available model configured; select a model for credential triage in Agent settings or activate a global model and retry"
			} else {
				prompt := agent.CredentialProcessorPrompt
				if a, err := s.m.pg.GetAgentByKey(db.CredentialAgentKey); err == nil && a != nil {
					if p, err := s.m.pg.CurrentPrompt(a.ID); err == nil && strings.TrimSpace(p) != "" {
						prompt = p
					}
				}
				callCtx := llmrec.WithTaskID(ctx, strconv.FormatInt(item.TaskID, 10))
				callCtx = llmrec.WithWorker(callCtx, db.CredentialAgentKey)
				callCtx = transcript.WithSessionID(callCtx, "credential-"+strconv.FormatInt(item.ID, 10)+"-"+sourceHash[:12])
				accounts, usage, err := agent.ExtractCredentials(callCtx, prov, prompt, item.Content, cfg.MaxTokens)
				result.Model = cfg.Model
				result.InputTokens = usage.InputTokens
				result.OutputTokens = usage.OutputTokens
				if err != nil {
					result.State = "error"
					result.Error = err.Error()
				} else {
					result.Accounts = accounts
				}
			}
		}
		result.SourceHash = sourceHash
	}
	if result.State == "ready" && len(result.Accounts) == 100 {
		result.Note = "At most 100 credential sets can be triaged per item; full details remain in the raw report"
	}
	if result.State == "ready" && len(result.Accounts) == 0 {
		result.Note = "No standalone credentials identified; raw content preserved"
	}
	if result.State == "ready" && s.m.pg.GetBool(db.SettingCredentialTraffic, false) && ctx.Err() == nil {
		matched, state, note := s.matchCredentialTraffic(ctx, item, result.Accounts)
		seen := map[string]bool{}
		merged := []db.CredentialTraffic{}
		for _, ref := range append(append([]db.CredentialTraffic{}, result.Traffic...), matched...) {
			if !seen[ref.ID] && len(merged) < 12 {
				seen[ref.ID] = true
				merged = append(merged, ref)
			}
		}
		result.Traffic = merged
		result.TrafficState = state
		result.TrafficNote = note
		if len(merged) > 0 {
			result.TrafficState = "ready"
			if len(matched) == 0 {
				result.TrafficNote = "Existing traffic references and matched snippets preserved; raw traffic may be deleted or temporarily unavailable"
			}
		}
	} else if !s.m.pg.GetBool(db.SettingCredentialTraffic, false) {
		result.TrafficState = "off"
	}
	if ctx.Err() != nil && result.State == "ready" {
		result.State = "error"
		result.Error = "Triage interrupted; raw content preserved, you can retry manually"
	}
	finish, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if err := s.m.pg.FinishCredentialJob(finish, item, result); err != nil {
		log.Printf("[credentials] save record #%d: %v", item.ID, err)
	}
	if conversationID > 0 {
		detail, _ := json.Marshal(result)
		kind, summary := "result", "Credential triage completed"
		isError := result.State == "error"
		if isError {
			kind, summary = "text", "Credential triage failed: "+result.Error
		}
		_, _ = s.m.pg.AppendConvActivity(conversationID, db.Activity{Worker: db.CredentialAgentKey, Kind: kind, IsError: isError, Summary: summary, Detail: string(detail), InputTokens: intPtr(result.InputTokens), OutputTokens: intPtr(result.OutputTokens)})
		_ = s.m.pg.TouchConversation(conversationID)
	}
}

func intPtr(v int) *int { return &v }

var credentialURLs = regexp.MustCompile(`https?://[^\s<>"',;)]+`)
var credentialTrafficIDs = regexp.MustCompile(`\b[0-9]{8,}-[0-9]{3,}\b`)

func (s *Server) credentialHosts(item *db.Intelligence) map[string]bool {
	hosts := map[string]bool{}
	add := func(raw string, children bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			hosts[host] = hosts[host] || children
		}
	}
	if assets, err := s.m.Assets().GetByIDs(item.AssetIDs); err == nil {
		for _, a := range assets {
			switch a.Type {
			case "root_domain":
				add(a.Domain, true)
			case "service", "endpoint":
				add(a.URL, false)
				add(a.Domain, false)
				add(a.IP, false)
			case "subdomain":
				add(a.Domain, false)
			case "ip":
				add(a.IP, false)
			}
		}
	}
	for _, raw := range credentialURLs.FindAllString(item.Content+"\n"+item.Evidence, 16) {
		add(raw, false)
	}
	return hosts
}
func matchesCredentialHost(raw string, hosts map[string]bool) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	for known, children := range hosts {
		if host == known || children && strings.HasSuffix(host, "."+known) {
			return true
		}
	}
	return false
}
func credentialMatches(raw string, a db.CredentialAccount) bool {
	source := agent.CredentialSourceText(raw)
	for _, secret := range []string{a.Token, a.Cookie} {
		if len(secret) >= 8 && strings.Contains(source, secret) {
			return true
		}
	}
	if len(a.Password) < 6 || !strings.Contains(source, a.Password) {
		return false
	}
	if a.Username != "" {
		return strings.Contains(source, a.Username)
	}
	return len(a.Password) >= 8
}
func credentialExcerpt(raw string, accounts []db.CredentialAccount) string {
	index := 0
	found := false
	for _, a := range accounts {
		for _, secret := range []string{a.Token, a.Cookie, a.Password} {
			if secret != "" {
				if at := strings.Index(raw, secret); at >= 0 {
					index = at
					found = true
					break
				}
			}
		}
		if found {
			break
		}
	}
	runes := []rune(raw[:index])
	start := len(runes) - 100
	if start < 0 {
		start = 0
	}
	all := []rune(raw)
	end := start + 600
	if end > len(all) {
		end = len(all)
	}
	return string(all[start:end])
}
func (s *Server) matchCredentialTraffic(ctx context.Context, item *db.Intelligence, accounts []db.CredentialAccount) ([]db.CredentialTraffic, string, string) {
	bound := []db.CredentialTraffic{}
	if s.m.traffic == nil {
		return bound, "unavailable", "Traffic capture is not enabled or no traffic storage is available"
	}
	hosts := s.credentialHosts(item)
	if len(hosts) == 0 {
		return bound, "unavailable", "No associated asset or URL to cross-check; traffic ownership was not guessed"
	}
	seen := map[string]bool{}
	inspected, queries := 0, 0
	inspect := func(id string) {
		if seen[id] || inspected >= 32 || len(bound) >= 12 || ctx.Err() != nil {
			return
		}
		seen[id] = true
		inspected++
		_ = s.m.traffic.ReadEvidence(ctx, []string{id}, func(e traffic.EvidenceExchange) error {
			if !matchesCredentialHost(e.URL, hosts) {
				return nil
			}
			req, err := io.ReadAll(io.LimitReader(e.Request, 128<<10))
			if err != nil {
				return err
			}
			resp, err := io.ReadAll(io.LimitReader(e.Response, 128<<10))
			if err != nil {
				return err
			}
			head := func(s string) string {
				if len(s) > 8192 {
					return s[:8192]
				}
				return s
			}
			for _, side := range []struct{ name, raw string }{{"request", head(e.ReqHead) + "\n" + string(req)}, {"response", head(e.RespHead) + "\n" + string(resp)}} {
				matches := []int{}
				for i, a := range accounts {
					if credentialMatches(side.raw, a) {
						matches = append(matches, i)
					}
				}
				if len(matches) > 0 {
					bound = append(bound, db.CredentialTraffic{ID: e.ID, URL: e.URL, Method: e.Method, Status: e.Status, Side: side.name, Excerpt: credentialExcerpt(side.raw, accounts), Accounts: matches})
					break
				}
			}
			return nil
		})
	}
	for _, id := range credentialTrafficIDs.FindAllString(item.Evidence, 8) {
		inspect(id)
	}
	names := make([]string, 0, len(hosts))
	for host := range hosts {
		names = append(names, host)
	}
	sort.Strings(names)
	if len(names) > 8 {
		names = names[:8]
	}
	for _, a := range accounts {
		for _, secret := range []string{a.Token, a.Cookie, a.Password} {
			if len(secret) < 6 {
				continue
			}
			for _, host := range names {
				if queries >= 24 || len(bound) >= 12 || ctx.Err() != nil {
					break
				}
				queries++
				rows, _, err := s.m.traffic.Page(traffic.PageQuery{Host: host, Body: secret, RespMin: -1, RespMax: -1}, 0, 4)
				if err != nil {
					continue
				}
				for _, row := range rows {
					inspect(row.ID)
				}
			}
		}
	}
	if ctx.Err() != nil {
		return bound, "error", "Traffic cross-check interrupted; you can retry manually"
	}
	if len(bound) == 0 {
		return bound, "none", "No captured traffic matching the credential was found; credential verification status remains unchanged"
	}
	return bound, "ready", "Cross-checked asset domain and raw credential; saved traffic reference and snippet, which remain viewable even after raw traffic is deleted"
}

func (s *Server) retryCredentials(w http.ResponseWriter, r *http.Request) {
	if !s.m.pg.GetBool(db.SettingTaskIntelligence, db.DefaultTaskIntelligence) || !s.m.pg.GetBool(db.SettingCredentialAgent, false) {
		writeErr(w, 409, "Please enable the Agent switch first")
		return
	}
	taskID, ok := pathInt(r, "id")
	if !ok {
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
		return
	}
	item, err := s.m.pg.GetIntelligence(r.Context(), id)
	if err != nil || item.TaskID != taskID || item.Kind != "credential" {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	if item.Credentials != nil && item.Credentials.State == "processing" {
		writeErr(w, 409, "This credential is currently being triaged, please try again later")
		return
	}
	if err = s.m.pg.RetryCredentialJob(r.Context(), taskID, id); err != nil {
		intelligenceError(w, err)
		return
	}
	writeJSON(w, 202, map[string]bool{"queued": true})
}

func (s *Server) credentialTrafficDetail(w http.ResponseWriter, r *http.Request) {
	f, ok := s.intelligenceFilter(w, r)
	if !ok {
		return
	}
	id, ok := pathInt(r, "intelID")
	if !ok {
		return
	}
	item, err := s.m.pg.GetIntelligence(r.Context(), id)
	if err != nil {
		intelligenceError(w, err)
		return
	}
	allowed := false
	if f.TaskID > 0 {
		err = s.m.pg.QueryRowContext(r.Context(), `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2)`, f.TaskID, item.TaskID).Scan(&allowed)
	} else {
		for _, a := range item.AssetIDs {
			if a == f.AssetID {
				allowed = true
			}
		}
	}
	if err != nil || !allowed || item.Credentials == nil {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	var ref *db.CredentialTraffic
	for i := range item.Credentials.Traffic {
		if item.Credentials.Traffic[i].ID == r.PathValue("trafficID") {
			ref = &item.Credentials.Traffic[i]
			break
		}
	}
	if ref == nil {
		intelligenceError(w, db.ErrIntelligenceNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if s.m.traffic == nil {
		writeJSON(w, 200, map[string]any{"reference": ref, "unavailable": true})
		return
	}
	req, resp, err := s.m.traffic.Get(ref.ID)
	if err != nil {
		writeJSON(w, 200, map[string]any{"reference": ref, "unavailable": true})
		return
	}
	writeJSON(w, 200, map[string]any{"reference": ref, "req": req, "resp": resp, "unavailable": false})
}
