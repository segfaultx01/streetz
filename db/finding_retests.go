package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const FindingRetestAgentKey = "retester"

const (
	RetestModeRetest     = "retest"
	RetestModeReproduce  = "reproduce"
	maxRetestSummary     = 16000
	maxRetestEvidence    = 128000
	maxRetestImpact      = 8000
	maxRetestBaseline    = 4000
	maxRetestCaveats     = 8000
	maxRetestCommand     = 2000
	maxRetestOutput      = 128000
	MaxRetestScriptBytes = 262144
)

var ErrRetestNotRunning = errors.New("This retest has ended or not started yet; start a new retest from the finding details")

type FindingRetest struct {
	ID             int64           `json:"id"`
	FindingID      int64           `json:"finding_id"`
	ConversationID *int64          `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Mode           string          `json:"mode"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Impact         string          `json:"impact"`
	Baseline       string          `json:"baseline"`
	Caveats        string          `json:"caveats"`
	ScriptPath     string          `json:"script_path"`
	Command        string          `json:"command"`
	Output         string          `json:"output"`
	Script         string          `json:"script"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

const retestCols = `id, finding_id, conversation_id, status, verdict, mode, notes, summary, evidence, impact, baseline, caveats, script_path, command, output, script, error, created_at, started_at, finished_at`

type RetestResult struct {
	Verdict, Summary, Evidence string
	Impact, Baseline, Caveats  string
	ScriptPath, Command        string
	Output, Script             string
}

type ActiveFindingRetest struct {
	ID             int64  `json:"id"`
	FindingID      int64  `json:"finding_id,string"`
	ConversationID int64  `json:"conversation_id"`
	Status         string `json:"status"`
}

func (d *DB) ListActiveFindingRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, conversation_id, status FROM finding_retests
	WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []ActiveFindingRetest{}
	for rows.Next() {
		var item ActiveFindingRetest
		if err := rows.Scan(&item.ID, &item.FindingID, &item.ConversationID, &item.Status); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func scanRetest(row interface{ Scan(...any) error }) (*FindingRetest, error) {
	r := &FindingRetest{}
	err := row.Scan(&r.ID, &r.FindingID, &r.ConversationID, &r.Status, &r.Verdict, &r.Mode, &r.Notes,
		&r.Summary, &r.Evidence, &r.Impact, &r.Baseline, &r.Caveats, &r.ScriptPath, &r.Command, &r.Output,
		&r.Script, &r.Error, &r.CreatedAt, &r.StartedAt, &r.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func (d *DB) CreateFindingRetest(ctx context.Context, findingID int64, notes, mode string) (*FindingRetest, *Conversation, bool, error) {
	if mode != RetestModeReproduce {
		mode = RetestModeRetest
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, false, err
	}
	defer tx.Rollback()
	var title string
	var snapshot []byte
	err = tx.QueryRowContext(ctx, `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), 'Uncategorized'),
	jsonb_build_object('finding', to_jsonb(f),
	 'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
	 'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb))
	FROM findings f WHERE f.id=$1 FOR UPDATE OF f`, findingID).Scan(&title, &snapshot)
	if err != nil {
		return nil, nil, false, err
	}
	r, err := scanRetest(tx.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`, findingID))
	if err != nil {
		return nil, nil, false, err
	}
	if r != nil {
		return r, nil, false, nil
	}
	if runes := []rune(title); len(runes) > 100 {
		title = string(runes[:100])
	}
	prefix := "Retest"
	if mode == RetestModeReproduce {
		prefix = "Reproduce"
	}
	c, err := scanConv(tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title) VALUES ($1,$2) RETURNING `+convCols,
		FindingRetestAgentKey, fmt.Sprintf("%s #%d · %s", prefix, findingID, title)))
	if err != nil {
		return nil, nil, false, err
	}
	r, err = scanRetest(tx.QueryRowContext(ctx, `INSERT INTO finding_retests(finding_id,conversation_id,notes,snapshot,mode) VALUES ($1,$2,$3,$4,$5) RETURNING `+retestCols,
		findingID, c.ID, strings.TrimSpace(notes), snapshot, mode))
	if err != nil {
		return nil, nil, false, err
	}
	msg := r.InitialMessage()
	_, err = tx.ExecContext(ctx, `INSERT INTO conversation_activities(conversation_id,worker,kind,summary,detail) VALUES ($1,$2,'user',$3,$4)`,
		c.ID, FindingRetestAgentKey, fmt.Sprintf("Please %s finding #%d", strings.ToLower(prefix), findingID), msg)
	if err != nil {
		return nil, nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, nil, false, err
	}
	return r, &c, true, nil
}

func (r *FindingRetest) InitialMessage() string {
	verb := "retest"
	if r.Mode == RetestModeReproduce {
		verb = "reproduce"
	}
	msg := fmt.Sprintf("Please %s finding #%d. First call get_finding_retest_context to read the original evidence and constraints associated with this session. Then build a standalone reproduction script that proves real impact (specific PII fields and records, extracted data, a command output from a shell, a written state), run it once, and finally call record_finding_retest_result with the verdict, the observed impact, the clean baseline, the script path, the command and the output.", verb, r.FindingID)
	if r.Notes != "" {
		msg += "\n\nAdditional notes for this retest:\n" + r.Notes
	}
	return msg
}

func (d *DB) listRetests(query string, args ...any) ([]*FindingRetest, error) {
	rows, err := d.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*FindingRetest{}
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) ListFindingRetests(findingID int64) ([]*FindingRetest, error) {
	return d.listRetests(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`, findingID)
}

func (d *DB) ListFindingCaseRetests(caseID int64) ([]*FindingRetest, error) {
	return d.listRetests(`SELECT `+retestCols+` FROM finding_retests WHERE finding_id IN (SELECT finding_id FROM finding_case_members WHERE case_id=$1) ORDER BY id DESC`, caseID)
}

func (d *DB) FindingCaseRetestTarget(ctx context.Context, caseID int64) (*FindingCase, int64, error) {
	c, err := d.GetFindingCase(caseID)
	if err != nil || c == nil {
		return c, 0, err
	}
	var findingID int64
	err = d.QueryRowContext(ctx, `SELECT f.id FROM findings f JOIN finding_case_members m ON m.finding_id=f.id
	WHERE m.case_id=$1 ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, f.id LIMIT 1`, caseID).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return c, 0, nil
	}
	return c, findingID, err
}

func (d *DB) FindingRetestForConversation(ctx context.Context, conversationID int64) (*FindingRetest, error) {
	r, err := scanRetest(d.QueryRowContext(ctx, `SELECT `+retestCols+` FROM finding_retests WHERE conversation_id=$1`, conversationID))
	if err != nil || r == nil {
		return r, err
	}
	err = d.QueryRowContext(ctx, `SELECT snapshot FROM finding_retests WHERE id=$1`, r.ID).Scan(&r.Snapshot)
	return r, err
}

func (d *DB) FailPendingRetestForConversation(conversationID int64, reason string) error {
	_, err := d.Exec(`UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
		WHERE conversation_id=$1 AND status IN ('pending','running')`, conversationID, reason)
	return err
}

func (d *DB) StartFindingRetest(ctx context.Context, id int64) (bool, error) {
	res, err := d.ExecContext(ctx, `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (d *DB) RecordFindingRetestResult(ctx context.Context, conversationID int64, res RetestResult) error {
	res.Summary, res.Evidence = strings.TrimSpace(res.Summary), strings.TrimSpace(res.Evidence)
	res.Impact, res.Baseline, res.Caveats = strings.TrimSpace(res.Impact), strings.TrimSpace(res.Baseline), strings.TrimSpace(res.Caveats)
	res.ScriptPath, res.Command, res.Output = strings.TrimSpace(res.ScriptPath), strings.TrimSpace(res.Command), strings.TrimSpace(res.Output)
	if res.Verdict != "reproduced" && res.Verdict != "fixed" && res.Verdict != "inconclusive" {
		return errors.New("verdict must be reproduced / fixed / inconclusive")
	}
	if res.Summary == "" || res.Evidence == "" {
		return errors.New("summary and evidence cannot be empty; if inconclusive, explain the checks performed and blocking reasons")
	}
	if res.Verdict == "reproduced" && (res.ScriptPath == "" || res.Command == "") {
		return errors.New("a reproduced verdict requires the reproduction script: write it, run it, and pass script_path and command; otherwise record the verdict inconclusive and explain what is missing")
	}
	if res.Verdict == "reproduced" && (res.Impact == "" || res.Baseline == "") {
		return errors.New("a reproduced verdict requires the observed impact and the clean baseline: extract what was obtained (PII fields, rows, file content, command output) and state what the control request showed; without observed impact record the verdict inconclusive and explain what is missing")
	}
	if res.Verdict == "fixed" && res.Baseline == "" {
		return errors.New("a fixed verdict requires the baseline: state the comparable environment, the control that still works and the trigger that no longer works")
	}
	if len(res.Summary) > maxRetestSummary || len(res.Evidence) > maxRetestEvidence {
		return errors.New("Retest conclusion is too long (summary <= 16KB, evidence <= 128KB)")
	}
	if len(res.Impact) > maxRetestImpact || len(res.Baseline) > maxRetestBaseline || len(res.Caveats) > maxRetestCaveats {
		return errors.New("Retest impact details are too long (impact <= 8KB, baseline <= 4KB, caveats <= 8KB)")
	}
	if len(res.Command) > maxRetestCommand || len(res.Output) > maxRetestOutput || len(res.Script) > MaxRetestScriptBytes {
		return errors.New("Retest script details are too long (command <= 2KB, output <= 128KB, script <= 256KB)")
	}
	var verdict string
	err := d.QueryRowContext(ctx, `UPDATE finding_retests SET verdict=$2,summary=$3,evidence=$4,impact=$5,baseline=$6,caveats=$7,script_path=$8,command=$9,output=$10,script=$11
WHERE conversation_id=$1 AND status='running' AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4 AND impact=$5 AND baseline=$6 AND caveats=$7 AND script_path=$8 AND command=$9 AND output=$10 AND script=$11))
RETURNING verdict`, conversationID, res.Verdict, res.Summary, res.Evidence, res.Impact, res.Baseline, res.Caveats, res.ScriptPath, res.Command, res.Output, res.Script).Scan(&verdict)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRetestNotRunning
	}
	return err
}

func (d *DB) FinishFindingRetest(id int64, status, reason string) error {
	if status != "completed" && status != "failed" && status != "stopped" {
		return errors.New("invalid terminal retest status")
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var findingID int64
	err = tx.QueryRow(`SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`, id).Scan(&findingID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var finalStatus, verdict, mode string
	err = tx.QueryRow(`UPDATE finding_retests SET
	status=CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
	error=CASE WHEN $2='completed' AND verdict='' THEN 'Agent did not save retest conclusion; review the session and retest again' ELSE $3 END,
	finished_at=now() WHERE id=$1 AND status IN ('pending','running') RETURNING status,verdict,mode`, id, status, reason).Scan(&finalStatus, &verdict, &mode)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if finalStatus == "completed" && verdict == "fixed" && mode != RetestModeReproduce {
		if _, _, _, _, err := SetFindingStatusTx(context.Background(), tx, findingID, FindingFixed); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (d *DB) RecoverFindingRetests() error {
	_, err := d.Exec(`UPDATE finding_retests SET status='stopped', error='Service restarted; retest was interrupted, please start a new one', finished_at=now() WHERE status IN ('pending','running')`)
	return err
}
