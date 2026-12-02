package agent

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

const findingTrafficGuidance = "\n\n**Finding traffic evidence (optional)**: When calling report_finding to report a vulnerability, if you have inspected and confirmed HTTP requests/responses supporting the finding conclusion, bind the real IDs in reproduction order using traffic_refs; domain and time are only for candidate filtering and do not imply association. For non-HTTP vulnerabilities such as TCP, uncaptured traffic, or when there is no exact match, omit or pass [], keep command output, logs, or other verifiable evidence in evidence, and explain why traffic was not bound. Do not guess IDs, and do not re-probe just to capture packets."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
