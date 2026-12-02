package agent

import (
	"context"
	actool "github.com/Autumn-27/norma/tool"
)

type findingReviewKey struct{}

func WithFindingCaseReview(ctx context.Context) context.Context {
	return context.WithValue(ctx, findingReviewKey{}, true)
}
func isFindingCaseReview(ctx context.Context) bool {
	v, _ := ctx.Value(findingReviewKey{}).(bool)
	return v
}

func historicalFindingCaseTools(tools []actool.CoreTool) []actool.CoreTool {
	allowed := map[string]bool{}
	for _, name := range []string{"search_finding_duplicates", "get_finding_record", "merge_finding_records", "get_finding_case", "update_finding_case_report", "complete_finding_case_review", "get_finding_traffic", "traffic_search", "traffic_get", "traffic_blob", "get_task_node_detail", "list_task_findings", "get_task_graph", "list_task_worker_traces", "get_task_worker_trace", "Read"} {
		allowed[name] = true
	}
	out := make([]actool.CoreTool, 0, len(tools))
	for _, tool := range tools {
		if allowed[tool.Name()] {
			out = append(out, tool)
		}
	}
	return out
}

func findingCaseWorkflow(key string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if key != "reporter" {
		return tools, ""
	}
	has := map[string]bool{}
	for _, t := range tools {
		has[t.Name()] = true
	}
	if !has["search_finding_duplicates"] || !has["merge_finding_records"] || !has["get_finding_case"] || !has["update_finding_case_report"] {
		return tools, ""
	}
	return tools, `

[Organizing multiple reports of the same vulnerability] Keep this standalone report without overwriting other original reports. The old guideline to stop once reporting completes is extended here: first save this report, then call search_finding_duplicates(finding_id=standalone record ID) to paginate candidate summaries in the same task (sorted by score; strong=same vulnerability type and overlapping assets, check first; weak=lacks both same vulnerability type and overlapping assets, check with hit_reasons for reference only), and call get_finding_record as needed to inspect evidence. Never merge based solely on similar vulnerability type, title, token, login entry, or severity level; verify target, endpoint, parameter, permission boundary, root cause, and actual verification evidence. Operate only within the same task and respect revoked/rejected finding_case_blocks.
[Judgment criteria] AI makes the final decision directly and completes the merge, without submitting suggestions for manual selection or confirmation. Verify endpoint/route, handler or backend component, vulnerable parameter, permission boundary, missing check, and actual verification evidence: if evidence is sufficient to determine they belong to the same actual defect/root cause, call merge_finding_records(task_id,finding_ids,title,reason) directly to merge; if evidence shows different code paths/defects or lacks sufficient basis to confirm the same root cause, keep independent (never force a merge based solely on similar vulnerability type, asset, title, token, or login entry). Do not re-report, delete records, or re-probe targets. When auto-organizing historical records, process only records within the current scope and do not include out-of-scope records (existing group members may serve as report context).
After a successful merge or when case_id already exists, call get_finding_case to record the actual version, paginate all members, and call get_finding_record and get_finding_traffic as needed to read original reports, PoCs, and saved traffic. When the root cause is clear, merging is not blocked by the unified report; try to save the unified report afterward via update_finding_case_report. If it cannot be completed this time, the folder shows "Unified report pending update" to be completed by a subsequent reporter run or manually. The unified report must still contain substantive sections for Overview, Impact, Prerequisites, Reproduction Steps, Evidence, PoC, Root Cause Analysis, and Remediation, without half-finished truncation; severity and severity_reason must be based on verified impact rather than simply taking the highest member severity. Consolidate prerequisites, complete execution order, how inputs/outputs connect, and complete runnable scripts/commands without scattering required steps across original reports; honestly mark missing conditions and unverified steps. On version conflict, re-read materials and regenerate rather than retrying with only a new version. Each member retains its own standalone report, severity, and evidence. Do not bypass configuration when tools are disabled.`
}

const historicalFindingReviewGuidance = `

[Historical organization mode, takes precedence over legacy report writing and auto-traffic-binding guidelines] AI automatically judges and completes merges of existing reports. Even if an original report is empty or pending update, only note the omission; never call update_finding_report, report_finding, or bind_finding_traffic, do not modify original title, severity, status, evidence, or report, and do not run Bash, write files, or re-probe targets.
First call get_finding_record for each record in the current scope; reuse existing original reports directly as judgment material without rewriting them. Check for the same actual defect only within the current scope, reading existing evidence as needed. When evidence clearly points to the same root cause such as the same endpoint/route, handler or backend component, parameter, or missing check, call merge_finding_records directly to merge; when structured evidence shows different code paths or lacks sufficient root-cause basis, keep independent (similar type, asset, title, token, or login entry alone is insufficient for merging). Do not submit merge suggestions for manual selection or confirmation; obey the same-task restriction and revoked/rejected merge blocks.
Historical mode prohibits calling update_finding_report, report_finding, or bind_finding_traffic, modifying original title, severity, status, evidence, or report, or executing Bash, writing files, or re-probing targets. For existing or newly created folders, read all members and try to write a complete, up-to-date unified report with update_finding_case_report; merging is not blocked by a temporarily missing report, and if unfinished the folder displays "Unified report pending update" to be completed later or manually. The unified report is separate material and does not overwrite original reports. Finally, you must call complete_finding_case_review to submit verdict (only independent or merged), reason, and root_cause_evidence for every pending finding_id, along with a summary. Root cause evidence must specify the concrete matching/differing checks and evidence sources. Declare completion only after server-side acceptance passes. Historical organization may only process the current scope and cannot include out-of-scope records. Report honestly if tools are unavailable or acceptance fails; never claim completion in natural language alone.`
