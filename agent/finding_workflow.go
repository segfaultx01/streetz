package agent

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

const findingIDGuidance = "\n\n**Finding ID convention**: finding_id is the standalone finding record ID; finding_node_id is the exploration node ID. The id field of list_findings / list_task_findings / node_detail / get_task_node_detail remains the exploration node ID; read the standalone ID from finding_id in the same response. get_finding_traffic / bind_finding_traffic use the standalone finding_id. The legacy update_finding_report finding_id parameter still takes finding_node_id. Do not pass the number on the first line of report_finding to evidence tools, and do not guess other numbers after an ID error."

var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		return out, ""
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\nBy default, the reporter Agent verifies and binds traffic before writing the report. The reporter should keep verification commands, key outputs, existing real traffic IDs, and their purposes in evidence for the reporter Agent to cross-check against execution logs; no extra packet lookup is needed just for binding. Explicit immediate binding is still supported: traffic_refs or evidence_hint_id can submit verified references, where the latter reads structured references from the specified hint in this task; if any reference is invalid, the entire report fails. TCP/no-traffic findings do not need these optional parameters. Returns finding_id and finding_node_id representing the standalone record and exploration node respectively."
		case "add_hint", "add_task_hint":
			note = "\nWhen handing off a confirmed vulnerability, preserve the verified traffic's ID, purpose, description, and order in the corresponding hint's traffic_refs (top-level for a single hint, per-element in hints for batch), and state the specific vulnerability it proves in text. Callers must not hand off text alone while dropping existing traffic references. Unverified candidates must not be passed as evidence."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**Traffic evidence handoff (optional)**: Auto-binding is performed by default by the reporter Agent after the finding is stored and before writing the report. Reporters should preserve verification commands, key outputs, existing real traffic IDs, and their purposes in evidence, with intent_id in the task for reporter Agent traceability; no extra packet lookup is needed just for binding. When Auto / Planner reports on behalf of an executor, do not drop existing references. add_hint / add_task_hint can hand off via traffic_refs; explicit immediate binding remains compatible via report_finding's traffic_refs / evidence_hint_id. Register normally for TCP or no-packet cases; never guess IDs or re-probe just to capture packets."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\nWhen platform conversation has no task context, do not call report_finding directly; hand off to an existing corresponding task via add_task_hint so the task Agent can register it, and verify the result with list_task_findings."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\nBefore declaring a goal met, finish reporting/handing off all existing evidence from this run. Do not end the task or cancel Workers merely because a text finding is registered while evidence handoff is still incomplete; do not wait or force packet capture when there is no traffic."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**Auto-bind traffic before report (enabled)**: You are responsible for verifying and binding traffic for the triggered finding before writing the report. First obtain the exact finding_id and finding_node_id from the report_finding return JSON or get_task_node_detail / list_task_findings. Read the finding details, execution logs of the corresponding intent, and existing evidence list, prioritizing real IDs handed off by the reporter. If verification was over HTTP and traffic tools are available, filter candidates with traffic_search, then verify each with traffic_get to confirm the request/response actually supports the finding; domain and time only filter candidates and do not prove ownership. Bind confirmed evidence in reproduction order using bind_finding_traffic(finding_id, traffic_refs), choosing baseline / proof / verification / supporting and explaining the purpose. Operate only on this finding; do not create duplicate findings or re-probe the target. After binding succeeds, call get_finding_traffic again to get the latest version, read the required body, and pass the actually read version as evidence_version to update_finding_report (whose finding_id parameter still uses finding_node_id). Do not append duplicate bindings. For TCP, uncaptured traffic, unavailable tools, or no exact match, skip auto-binding, write the report normally from text/command evidence, and explain the reason; never guess to pad traffic. Do not claim success if binding fails; keep existing evidence and explain the unbinding reason in the report."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += "\n\n**Traffic ID convention**: The traffic ID displayed/copied on the Traffic page is the id returned by traffic_search, and is the raw string used by traffic_get(id) and traffic_refs[].traffic_id. It is not a list row number and does not change with pagination, sorting, or filtering. When the user hands off a full ID, read and verify it directly with traffic_get; never rewrite, truncate, or guess IDs; preserve the corresponding full ID when citing traffic evidence in reports so it can be searched on the Traffic page." + findingIDGuidance
	}
	return out, guidance
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "Optional: verified traffic references corresponding to the specific vulnerability in this hint, preserving order; after handoff, report_finding can pass evidence_hint_id to carry these references.", "items": obj(map[string]any{"traffic_id": str("real traffic ID"), "role": str("baseline / proof / verification / supporting"), "note": str("what conclusion this traffic supports")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID)
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d must be a hint node in this task (inherited hints cannot be used directly for binding)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
