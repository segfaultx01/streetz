package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	actool "github.com/Autumn-27/norma/tool"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
)

type findingCaseFilters struct {
	Severity   string `json:"severity"`
	Status     string `json:"status"`
	VulnClass  string `json:"vulnclass"`
	TaskID     string `json:"task_id"`
	Query      string `json:"q"`
	From       string `json:"from"`
	To         string `json:"to"`
	AssetScope string `json:"asset_scope"`
}

type findingCaseRequest struct {
	TaskID         json.RawMessage     `json:"task_id"`
	FindingID      json.RawMessage     `json:"finding_id"`
	IDs            []json.RawMessage   `json:"finding_ids"`
	CaseID         json.RawMessage     `json:"case_id"`
	Filters        *findingCaseFilters `json:"filters"`
	Version        int64               `json:"version"`
	Title          string              `json:"title"`
	Reason         string              `json:"reason"`
	Report         string              `json:"report"`
	Severity       string              `json:"severity"`
	SeverityReason string              `json:"severity_reason"`
	Page           int                 `json:"page"`
}

func (a findingCaseRequest) ids() []int64 {
	out := []int64{}
	for _, raw := range a.IDs {
		out = append(out, parseProfileID(raw))
	}
	return out
}
func caseHTTPError(w http.ResponseWriter, err error) {
	code := 400
	if errors.Is(err, db.ErrFindingCaseConflict) || errors.Is(err, db.ErrFindingCaseReviewBusy) {
		code = 409
	}
	writeErr(w, code, err.Error())
}
func decodeCaseRequest(w http.ResponseWriter, r *http.Request, a any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(a); err != nil {
		writeErr(w, 400, "Invalid request body")
		return false
	}
	return true
}
func (s *Server) caseFindingDTO(f *db.DBFinding) FindingDTO {
	return findingFromDB(f, s.resolveAssetIDs(f.AssetIDs))
}
func (s *Server) listFindingCases(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := findingPaginationParam(q.Get("page"), 1, 0)
	size := findingPaginationParam(q.Get("limit"), 20, 100)
	rows, total, err := s.m.pg.ListFindingCases(findingFilterFromQuery(q), page, size)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	caseIDs := []int64{}
	for _, row := range rows {
		if row.Case != nil {
			caseIDs = append(caseIDs, row.Case.ID)
		}
	}
	contexts, err := s.m.pg.FindingCaseListContexts(caseIDs)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	assetIDs := []int64{}
	for _, c := range contexts {
		assetIDs = append(assetIDs, c.AssetIDs...)
	}
	assets := s.resolveAssetIDs(assetIDs)
	items := []map[string]any{}
	for _, row := range rows {
		v := map[string]any{"case": row.Case, "matched_ids": row.MatchedIDs}
		if row.Case != nil {
			c := contexts[row.Case.ID]
			v["task_name"], v["task_description"], v["last_found_at"], v["asset_count"] = c.TaskName, c.TaskDescription, c.LastFoundAt, c.AssetCount
			v["assets"] = append([]FindingAssetDTO{}, findingFromDB(&db.DBFinding{AssetIDs: c.AssetIDs}, assets).Assets...)
		}
		if row.FindingID > 0 {
			f, err := s.m.pg.FindingCaseSummary(row.FindingID, q.Get("original_rows") == "1")
			if err != nil {
				caseHTTPError(w, err)
				return
			}
			if f == nil {
				continue
			}
			f.Report = ""
			v["finding"] = s.caseFindingDTO(f)
		}
		items = append(items, v)
	}
	stats, err := s.m.pg.DistinctFindingStats(q.Get("task_id"))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	matchingReports, err := s.m.pg.MatchingFindingReportCount(findingFilterFromQuery(q))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "matching_reports": matchingReports, "page": page, "page_size": size, "stats": stats})
}
func (s *Server) findingCaseAccess(w http.ResponseWriter, r *http.Request, mutation bool) (*db.FindingCase, bool) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	c, err := s.m.pg.GetFindingCase(id)
	if err != nil {
		caseHTTPError(w, err)
		return nil, false
	}
	if c == nil {
		writeErr(w, 404, "Finding group does not exist")
		return nil, false
	}
	if ctx := r.URL.Query().Get("context_task"); ctx != "" {
		t := s.m.ResolveTask(ctx)
		_, inherited, allowed := findingProvenanceInTask(t, c.TaskID)
		if !allowed {
			writeErr(w, 404, "Finding group not found in task")
			return nil, false
		}
		if mutation && inherited {
			writeErr(w, 403, "Inherited finding groups are read-only")
			return nil, false
		}
	}
	return c, true
}
func (s *Server) getFindingCase(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findingCaseAccess(w, r, false)
	if !ok {
		return
	}
	events, err := s.m.pg.FindingCaseEvents(c.ID)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"case": c, "events": events})
}
func (s *Server) getFindingCaseMembers(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findingCaseAccess(w, r, false)
	if !ok {
		return
	}
	page := findingPaginationParam(r.URL.Query().Get("page"), 1, 0)
	size := findingPaginationParam(r.URL.Query().Get("limit"), 20, 100)
	fs, total, err := s.m.pg.FindingCaseMembers(c.ID, page, size)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	assets := s.resolveFindingAssets(fs)
	items := []FindingDTO{}
	for _, f := range fs {
		dto := findingFromDB(f, assets)
		if ctx := r.URL.Query().Get("context_task"); ctx != "" {
			dto.SourceTaskID, dto.Inherited, _ = findingProvenanceInTask(s.m.ResolveTask(ctx), f.TaskID)
		}
		items = append(items, dto)
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}
func (s *Server) removeFindingCaseMember(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findingCaseAccess(w, r, true)
	if !ok {
		return
	}
	fid := int64(atoiDefault(r.PathValue("fid"), 0))
	var body struct {
		Reason string `json:"reason"`
	}
	if !decodeCaseRequest(w, r, &body) {
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		body.Reason = "Manually removed from merge group"
	}
	if err := s.m.pg.RemoveFindingCaseMember(r.Context(), c.ID, fid, body.Reason); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}
func (s *Server) caseSuggestions(w http.ResponseWriter, r *http.Request) {
	items, err := s.m.pg.FindingCaseSuggestions(int64(atoiDefault(r.URL.Query().Get("task_id"), 0)))
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, items)
}
func (s *Server) resolveCaseSuggestion(w http.ResponseWriter, r *http.Request) {
	var a struct {
		Accept     bool     `json:"accept"`
		ExcludeIDs []string `json:"exclude_ids"`
	}
	if !decodeCaseRequest(w, r, &a) {
		return
	}
	exclude := make([]int64, 0, len(a.ExcludeIDs))
	for _, raw := range a.ExcludeIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 {
			caseHTTPError(w, errors.New("Invalid excluded record ID"))
			return
		}
		exclude = append(exclude, id)
	}
	id, err := s.m.pg.ResolveFindingCaseSuggestion(r.Context(), int64(atoiDefault(r.PathValue("id"), 0)), a.Accept, exclude)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"case_id": i64s(id)})
}
func (s *Server) mergeFindingCase(w http.ResponseWriter, r *http.Request) {
	var a findingCaseRequest
	if !decodeCaseRequest(w, r, &a) {
		return
	}
	id, err := s.m.pg.MergeFindingCase(r.Context(), parseProfileID(a.TaskID), a.ids(), a.Title, a.Reason, "human")
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"case_id": i64s(id)})
}
func (s *Server) updateCaseReport(w http.ResponseWriter, r *http.Request) {
	c, ok := s.findingCaseAccess(w, r, true)
	if !ok {
		return
	}
	var a findingCaseRequest
	if !decodeCaseRequest(w, r, &a) {
		return
	}
	if err := validateUnifiedFindingReport(a.Report); err != nil {
		caseHTTPError(w, err)
		return
	}
	if err := s.m.pg.UpdateFindingCaseReport(r.Context(), c.ID, a.Version, a.Title, a.Report, a.Severity, a.SeverityReason); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) findingCaseTools() []actool.CoreTool {
	props := map[string]any{"finding_id": idParam("Standalone findings record ID, not exploration node ID"), "finding_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "List of standalone finding record IDs"}, "task_id": idParam("Same source task ID"), "case_id": idParam("Merge group ID"), "version": idParam("The version actually read from get_finding_case"), "page": idParam("Page number, 1-based, 20 items per page"), "title": strParam("Name of the same underlying flaw"), "reason": strParam("Concrete evidence and merge rationale; same vulnerability type alone is insufficient"), "report": strParam("Complete unified Markdown report covering evidence from all members"), "severity": strParam("critical|high|medium|low"), "severity_reason": strParam("Severity rationale based on verified impact, not simply taking the highest severity")}
	specs := []struct {
		name, desc string
		required   []string
	}{
		{"search_finding_duplicates", "Read-only search of candidate summaries and assets within the same task, ranked by score and returning score, tier, and hit_reasons: strong=same vulnerability type and overlapping asset, weak=not both same vulnerability type and overlapping asset. Verify with hit_reasons; for reference only. Different severities may still be duplicates. Supports pagination; fetch details on demand.", []string{"finding_id"}},
		{"get_finding_record", "Read full original evidence and report of a standalone finding, returning the exploration node ID for tracing execution records.", []string{"finding_id"}},
		{"merge_finding_records", "Merge directly when AI determines from evidence that findings share the same underlying flaw; all original records are preserved. Cannot cross tasks, alter original severities, or bypass merge blocks set after manual removal.", []string{"task_id", "finding_ids", "title", "reason"}},
		{"get_finding_case", "Read a merge group and paginated members. Record version first, then read members' original reports, evidence, and traffic; re-read if version changes.", []string{"case_id"}},
		{"update_finding_case_report", "Save the unified report and severity rationale; version must come from an actual read. Preserves each original report and does not create new findings.", []string{"case_id", "version", "title", "report", "severity", "severity_reason"}},
	}
	out := []actool.CoreTool{}
	for _, spec := range specs {
		spec := spec
		handler := func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a findingCaseRequest
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			v, err := s.performFindingCaseTool(ctx, spec.name, a)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			raw, _ := json.Marshal(v)
			return actool.Text(string(raw)), nil
		}
		schemaProps := map[string]any{}
		for _, key := range spec.required {
			schemaProps[key] = props[key]
		}
		if spec.name == "search_finding_duplicates" || spec.name == "get_finding_case" {
			schemaProps["page"] = props["page"]
		}
		schema := objSchema(schemaProps, spec.required...)
		if strings.HasPrefix(spec.name, "get_") || strings.HasPrefix(spec.name, "search_") {
			out = append(out, roTool(spec.name, spec.desc, schema, handler))
		} else {
			out = append(out, wrTool(spec.name, spec.desc, schema, handler))
		}
	}
	out = append(out, s.toolCompleteFindingCaseReview())
	return out
}
func (s *Server) performFindingCaseTool(ctx context.Context, name string, a findingCaseRequest) (any, error) {
	if err := s.checkCaseReviewScope(ctx, name, a); err != nil {
		return nil, err
	}
	fid := parseProfileID(a.FindingID)
	cid := parseProfileID(a.CaseID)
	page := a.Page
	if page < 1 {
		page = 1
	}
	switch name {
	case "search_finding_duplicates":
		scope, err := s.historicalFindingReviewSelection(ctx)
		if err != nil {
			return nil, err
		}
		var scopes [][]int64
		if scope != nil {
			scopes = append(scopes, scope)
		}
		items, total, strongTotal, err := s.m.pg.FindingCaseCandidates(fid, page, 20, scopes...)
		return map[string]any{"items": items, "total": total, "strong_total": strongTotal, "page": page, "page_size": 20,
			"note": "Sorted by score; weak means it does not have both the same vulnerability type and overlapping asset. Verify with hit_reasons; for reference only, do not merge based solely on this"}, err
	case "get_finding_record":
		f, err := s.m.pg.GetFinding(fid)
		if err != nil {
			return nil, err
		}
		if f == nil {
			return nil, errors.New("Finding does not exist")
		}
		dto := s.caseFindingDTO(f)
		cid, err := s.m.pg.FindingCaseID(f.ID)
		if err != nil {
			return nil, err
		}
		if cid > 0 {
			dto.CaseID = i64s(cid)
		}
		if conv := intercept.ConvIDFromContext(ctx); conv > 0 {
			if _, err := s.m.pg.Exec(`UPDATE finding_case_review_runs SET reviewed_ids=CASE WHEN reviewed_ids @> jsonb_build_array($2::bigint) THEN reviewed_ids ELSE reviewed_ids || jsonb_build_array($2::bigint) END WHERE conversation_id=$1 AND finding_ids @> jsonb_build_array($2::bigint)`, conv, f.ID); err != nil {
				return nil, err
			}
		}
		return map[string]any{"finding": dto, "finding_node_id": f.NodeID}, nil
	case "merge_finding_records":
		id, err := s.m.pg.MergeFindingCase(ctx, parseProfileID(a.TaskID), a.ids(), a.Title, a.Reason, "reporter")
		return map[string]string{"case_id": i64s(id)}, err
	case "get_finding_case":
		c, err := s.m.pg.GetFindingCase(cid)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return nil, errors.New("Finding group does not exist")
		}
		fs, total, err := s.m.pg.FindingCaseMembers(cid, page, 20)
		members := []FindingDTO{}
		for _, f := range fs {
			members = append(members, s.caseFindingDTO(f))
		}
		return map[string]any{"case": c, "members": members, "total": total, "page": page, "page_size": 20}, err
	case "update_finding_case_report":
		if err := validateUnifiedFindingReport(a.Report); err != nil {
			return nil, err
		}
		err := s.m.pg.UpdateFindingCaseReport(ctx, cid, a.Version, a.Title, a.Report, a.Severity, a.SeverityReason)
		return map[string]bool{"ok": err == nil}, err
	}
	return nil, errors.New("Unknown merge tool")
}
func idParam(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func (s *Server) seedFindingCaseTools() {
	_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error='Interrupted by service restart; please resubmit review' WHERE state IN ('queued','running')`)
	a, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || a == nil {
		return
	}
	const flag = "finding_case_tools_v4_auto_merge"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	names := []string{}
	previous, _, _ := s.m.pg.GetSetting("finding_case_tools_v1")
	previousReview, _, _ := s.m.pg.GetSetting("finding_case_tools_v2_review")
	for _, t := range s.findingCaseTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[finding-cases] refresh %s schema failed: %v", t.Name(), err)
		}
		if previousReview == "true" {
			continue
		}
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, json.RawMessage(`["reporter"]`)); err != nil {
			return
		}
		if previous != "true" || t.Name() == "complete_finding_case_review" {
			names = append(names, t.Name())
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET enabled=false, updated_at=now() WHERE key='suggest_finding_merge' AND system`); err != nil {
		log.Printf("[finding-cases] disable suggest_finding_merge failed: %v", err)
	}
	if _, err := s.m.pg.Exec(`UPDATE finding_case_suggestions SET state='obsolete' WHERE state='pending'`); err != nil {
		log.Printf("[finding-cases] obsolete pending suggestions failed: %v", err)
	}
	if previousReview != "true" {
		if err := s.m.pg.AddAgentToToolBinding("reporter", names); err != nil {
			return
		}
		if err := s.m.pg.SetSetting("finding_case_tools_v2_review", "true"); err != nil {
			return
		}
	}
	_ = s.m.pg.SetSetting("finding_case_tools_v3_review", "true")
	_ = s.m.pg.SetSetting(flag, "true")
}

const findingCaseReviewTaskMessage = "AI auto-merge review (read-only on original records): finding_ids=%s pending evaluation in this task. Read existing reports one by one and determine directly whether they share the same actual root cause. When evidence clearly points to the same flaw (same endpoint/route, handler or backend component, parameter, or missing check), call merge_finding_records directly to merge them instead of submitting suggestions for manual confirmation. When evidence indicates different code paths or lacks sufficient proof of the same root cause, keep independent (same type, asset, title, token, or login entry alone is insufficient for merging). Update the unified report for existing or newly created groups whenever possible; a missing or outdated unified report does not block complete_finding_case_review and can be completed in a later run or manually. Do not generate or overwrite original reports, change severity/status, or attach additional evidence; do not merge records outside this scope; do not probe targets; respect revoked/rejected merge blocks. Before finishing, call complete_finding_case_review to submit per-item verdicts (merged or independent only) and pass validation."

const maxAutoReviewPerTask = 200

func (s *Server) reviewFindingCases(w http.ResponseWriter, r *http.Request) {
	var a findingCaseRequest
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := json.NewDecoder(r.Body).Decode(&a); err != nil && !errors.Is(err, io.EOF) {
			writeErr(w, 400, "Invalid request body")
			return
		}
	}
	ids := a.ids()
	explicitCase := len(a.CaseID) > 0
	explicitIDs := len(a.IDs) > 0
	if explicitCase {
		cid := parseProfileID(a.CaseID)
		if cid <= 0 {
			writeErr(w, 400, "Finding group is unavailable")
			return
		}
		c, err := s.m.pg.GetFindingCase(cid)
		if err != nil || c == nil || !c.Active {
			writeErr(w, 400, "Finding group is unavailable")
			return
		}
		if ctx := r.URL.Query().Get("context_task"); ctx != "" && (c.TaskID == nil || ctx != i64s(*c.TaskID)) {
			writeErr(w, 403, "Inherited finding groups are read-only")
			return
		}
		fs, _, err := s.m.pg.FindingCaseMembers(cid, 1, 100000)
		if err != nil {
			caseHTTPError(w, err)
			return
		}
		ids = nil
		for _, f := range fs {
			ids = append(ids, f.ID)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "Finding group has no original reports to review")
			return
		}
	} else if explicitIDs {
		if len(ids) == 0 || len(ids) > maxAutoReviewPerTask {
			writeErr(w, 400, "Please select between 1 and 200 original reports")
			return
		}
	}

	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || reporter == nil || !reporter.Enabled || s.chatAgentRef() == nil {
		writeErr(w, 409, "Reporter Agent is not enabled or model is unavailable")
		return
	}

	autoMode := !explicitCase && !explicitIDs
	batches := map[int64][]int64{}
	taskContexts := map[int64]triggeredRun{}
	var reservations []db.FindingCaseReviewReservation
	skippedBusy := 0

	if autoMode {
		var filter db.FindingFilter
		if a.Filters != nil {
			filter = db.FindingFilter{
				Severity:   normFilter(a.Filters.Severity),
				Status:     normFilter(a.Filters.Status),
				VulnClass:  normFilter(a.Filters.VulnClass),
				TaskID:     normFilter(a.Filters.TaskID),
				Query:      a.Filters.Query,
				From:       strings.TrimSpace(a.Filters.From),
				To:         strings.TrimSpace(a.Filters.To),
				AssetScope: strings.TrimSpace(a.Filters.AssetScope),
			}
		} else {
			filter = findingFilterFromQuery(r.URL.Query())
		}
		if tid := parseProfileID(a.TaskID); tid > 0 && filter.TaskID == "" {
			filter.TaskID = i64s(tid)
		}
		byTask, err := s.m.pg.ListFindingIDsByTask(filter, maxAutoReviewPerTask)
		if err != nil {
			caseHTTPError(w, err)
			return
		}
		for taskID, fids := range byTask {
			if len(fids) < 2 {
				continue
			}
			t, ok := s.m.Task(i64s(taskID))
			if !ok {
				continue
			}
			batches[taskID] = fids
			taskContexts[taskID] = triggeredRun{taskDesc: t.Description, taskGoal: t.Goal}
		}
		if len(batches) == 0 {
			writeJSON(w, 200, map[string]any{"runs": []map[string]any{}, "skipped_busy": 0})
			return
		}
		reservations, skippedBusy, err = s.m.pg.CreateAutoFindingCaseReviews(r.Context(), batches)
		if err != nil {
			caseHTTPError(w, err)
			return
		}
	} else {
		for _, fid := range ids {
			f, err := s.m.pg.FindingCaseSummary(fid)
			if err != nil || f == nil || f.TaskID == nil {
				writeErr(w, 400, "Source task of the selected findings is unavailable")
				return
			}
			batches[*f.TaskID] = append(batches[*f.TaskID], fid)
		}
		for taskID := range batches {
			t, ok := s.m.Task(i64s(taskID))
			if !ok {
				writeErr(w, 409, "Task is unavailable")
				return
			}
			taskContexts[taskID] = triggeredRun{taskDesc: t.Description, taskGoal: t.Goal}
		}
		reservations, err = s.m.pg.CreateFindingCaseReviews(r.Context(), batches)
		if err != nil {
			caseHTTPError(w, err)
			return
		}
	}

	runs := []map[string]any{}
	for _, reservation := range reservations {
		taskID, fids := reservation.TaskID, reservation.FindingIDs
		taskContext := taskContexts[taskID]
		raw, _ := json.Marshal(fids)
		msg := fmt.Sprintf(findingCaseReviewTaskMessage, raw)
		title := "Finding review - task#" + i64s(taskID)
		if autoMode {
			title = "AI finding merge - task#" + i64s(taskID)
		}
		item := triggeredRun{agentKey: "reporter", title: title, message: msg, taskID: taskID, taskDesc: taskContext.taskDesc, taskGoal: taskContext.taskGoal, conversationID: reservation.ConversationID}
		cfg := s.readTriggerBehavior("reporter")
		s.queueMu.Lock()
		s.triggerCfg["reporter"] = cfg
		s.triggerQ["reporter"] = append(s.triggerQ["reporter"], item)
		s.pumpLocked("reporter")
		s.queueMu.Unlock()
		runs = append(runs, map[string]any{"conversation_id": reservation.ConversationID, "task_id": i64s(taskID)})
	}
	writeJSON(w, 202, map[string]any{"runs": runs, "skipped_busy": skippedBusy})
}
func (s *Server) caseReviewRuns(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.Query(`SELECT conversation_id,task_id,state,error FROM finding_case_review_runs ORDER BY conversation_id DESC LIMIT 50`)
	if err != nil {
		caseHTTPError(w, err)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var conv int64
		var task sql.NullInt64
		var state, msg string
		if err := rows.Scan(&conv, &task, &state, &msg); err != nil {
			caseHTTPError(w, err)
			return
		}
		items = append(items, map[string]any{"conversation_id": conv, "task_id": i64s(task.Int64), "state": state, "error": msg})
	}
	if err := rows.Err(); err != nil {
		caseHTTPError(w, err)
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) checkCaseReviewScope(ctx context.Context, name string, a findingCaseRequest) error {
	conv := intercept.ConvIDFromContext(ctx)
	if conv == 0 {
		return nil
	}
	var raw, conclusion json.RawMessage
	err := s.m.pg.QueryRow(`SELECT finding_ids,conclusion FROM finding_case_review_runs WHERE conversation_id=$1`, conv).Scan(&raw, &conclusion)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	var ids []int64
	if err := json.Unmarshal(raw, &ids); err != nil {
		return err
	}
	if string(conclusion) != "{}" && (name == "merge_finding_records" || name == "update_finding_case_report") {
		return errors.New("Review verdicts have already been submitted and cannot be modified after acceptance")
	}
	allowed := map[int64]bool{}
	for _, id := range ids {
		allowed[id] = true
	}
	switch name {
	case "search_finding_duplicates":
		if !allowed[parseProfileID(a.FindingID)] {
			return errors.New("Historical review can only search candidates for the selected records")
		}
	case "update_finding_report", "bind_finding_traffic", "report_finding":
		return errors.New("Historical review cannot modify original reports, findings, or evidence; only merge relations and unified reports may be written")
	case "merge_finding_records":
		checkIDs := a.ids()
		for _, id := range checkIDs {
			if !allowed[id] {
				return errors.New("This review can only merge records within scope")
			}
		}
	case "update_finding_case_report":
		fs, _, err := s.m.pg.FindingCaseMembers(parseProfileID(a.CaseID), 1, 100000)
		if err != nil {
			return err
		}
		found := false
		for _, f := range fs {
			if allowed[f.ID] {
				found = true
			}
		}
		if !found {
			return errors.New("This finding group is not within the current review scope")
		}
	}
	return nil
}
