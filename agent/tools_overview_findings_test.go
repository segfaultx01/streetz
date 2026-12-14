package agent

import (
	"context"
	"fmt"
	"testing"
	"time"

	"streetz/db"
)

func TestGraphOverviewFindingListCarriesSeverityAndAssets(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	assets := d.Assets()
	domain := fmt.Sprintf("overview-findings-%d.invalid", time.Now().UnixNano())
	assetID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: domain})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{assetID}) })

	task, err := d.CreateTaskWithOptions("finding overview", "record findings", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	ts := d.Exploration(task.ExplorationID)
	intentID, err := ts.AddIntent(map[string]any{"summary": "probe the order endpoint"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	severities := []string{"critical", "high", "medium", "low"}
	nodeIDs := make([]int64, 0, 22)
	for i := 0; i < 22; i++ {
		intent := int64(0)
		if i%2 == 0 {
			intent = intentID
		}
		recorded, err := ts.RecordFinding(context.Background(), db.RecordFindingInput{
			TaskID: task.ID, IntentID: intent, VulnClass: "SQL Injection", Severity: severities[i%4],
			Summary: fmt.Sprintf("finding %d on the order endpoint", i), Evidence: "proof", Worker: "work#1", AssetIDs: []int64{assetID},
		})
		if err != nil {
			t.Fatal(err)
		}
		nodeIDs = append(nodeIDs, recorded.NodeID)
	}

	tools := NewToolSet(ts, "planner")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, d.Companies())
	overview := tools.graphOverviewData()

	if overview["findings_total"] != 22 {
		t.Fatalf("findings_total=%v", overview["findings_total"])
	}
	counts, ok := overview["findings_by_severity"].(map[string]int)
	if !ok || counts["critical"] != 6 || counts["high"] != 6 || counts["medium"] != 5 || counts["low"] != 5 {
		t.Fatalf("severity counts wrong: %v", overview["findings_by_severity"])
	}
	list, ok := overview["finding_list"].([]map[string]any)
	if !ok || len(list) != 20 {
		t.Fatalf("finding_list length: %d", len(list))
	}
	if overview["findings_more"] != 2 {
		t.Fatalf("findings_more=%v", overview["findings_more"])
	}
	if list[0]["id"] != nodeIDs[21] || list[19]["id"] != nodeIDs[2] {
		t.Fatalf("finding_list is not newest first: %v then %v", list[0]["id"], list[19]["id"])
	}
	first := list[0]
	if first["severity"] != "high" || first["vulnclass"] != "SQL Injection" || first["summary"] != "finding 21 on the order endpoint" {
		t.Fatalf("first entry lacks context: %v", first)
	}
	if got := first["assets"].([]int64); len(got) != 1 || got[0] != assetID {
		t.Fatalf("first entry assets: %v", got)
	}
	if _, ok := first["from_intent"]; ok {
		t.Fatalf("finding without intent must not carry from_intent: %v", first)
	}
	if list[1]["from_intent"] != intentID || list[1]["severity"] != "critical" {
		t.Fatalf("second entry lost its intent or severity: %v", list[1])
	}
	if list[0]["name"] != nil {
		t.Fatalf("empty name must be omitted: %v", first)
	}
}
