package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) generateFindingReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if f == nil {
		writeErr(w, http.StatusNotFound, "finding not found")
		return
	}
	if f.NodeID == nil || *f.NodeID <= 0 {
		writeErr(w, http.StatusConflict, "Finding has no available exploration node; cannot generate reproduction steps")
		return
	}
	reporter, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if reporter == nil || !reporter.Enabled {
		writeErr(w, http.StatusConflict, "Reporter Agent is not enabled; please enable reporter in Agent Management")
		return
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: reporter.Key}) == nil {
		writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
		return
	}
	if s.ctx.Err() != nil {
		writeErr(w, http.StatusServiceUnavailable, "Service is stopping")
		return
	}

	var taskID int64
	var taskDesc, taskGoal string
	if f.TaskID != nil {
		taskID = *f.TaskID
		if task := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); task != nil {
			taskDesc, taskGoal = task.Description, task.Goal
		}
	}
	message := manualFindingReportMessage(f, taskID)
	conversation, err := s.m.pg.CreateConversation("reporter", fmt.Sprintf("Finding report - finding#%d", f.ID), nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to create report conversation: "+err.Error())
		return
	}
	if err := s.m.pg.SetFindingReportConversationID(f.ID, conversation.ID); err != nil {
		writeErr(w, http.StatusInternalServerError, "Failed to link report conversation: "+err.Error())
		return
	}
	s.StartTriggeredRunWithConversation(
		"reporter",
		fmt.Sprintf("Manual steps and report generation - finding#%d", f.ID),
		message,
		taskID,
		false,
		taskDesc,
		taskGoal, conversation.ID,
	)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"queued":          true,
		"agent_key":       "reporter",
		"finding_id":      f.ID,
		"finding_node_id": *f.NodeID,
		"conversation_id": conversation.ID,
	})
}

func manualFindingReportMessage(f *db.DBFinding, taskID int64) string {
	var b strings.Builder
	b.WriteString("[Manual Steps & Report Regeneration] This is an already recorded finding. Generate structured reproduction steps and a complete detailed report for it; do not create a new finding record, and do not modify or delete original evidence.\n")
	fmt.Fprintf(&b, "Standalone finding record ID (finding_id)=%d; exploration node ID (finding_node_id)=%d.\n", f.ID, *f.NodeID)
	if taskID > 0 {
		fmt.Fprintf(&b, "Source task ID=%d.\n", taskID)
	}
	b.WriteString("First call get_finding_traffic(finding_id) to read the current evidence manifest and version, then read the node details and task execution records; only use actually saved requests, responses, and execution evidence without fabricating steps or packets.\n")
	b.WriteString("The report must include \"Overview\", \"Impact and Risk\", \"Affected Scope\", \"Reproduction Steps\", \"Root Cause Analysis\", and \"Remediation\", with reproduction steps fully expanded as \"Step 1, Step 2, ...\". Packets may only reference real traffic bound to this finding.\n")
	b.WriteString("Finally call update_finding_report: pass the exploration node ID as finding_id and the evidence version just read as evidence_version; save the report body as Markdown.")
	return b.String()
}
