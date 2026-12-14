package db

import "testing"

func TestActivityLatestReturnsNewestInOrder(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "latest activity")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	for _, summary := range []string{"one", "two", "three", "four", "five", "six"} {
		if _, err := es.AppendActivity(Activity{Worker: "worker-1", Kind: "text", Summary: summary}); err != nil {
			t.Fatal(err)
		}
	}
	items, err := es.ActivityLatest(4)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 4 {
		t.Fatalf("items = %d, want 4", len(items))
	}
	for index, want := range []string{"three", "four", "five", "six"} {
		if items[index].Summary != want {
			t.Fatalf("items[%d] = %q, want %q", index, items[index].Summary, want)
		}
	}
	if all, err := es.ActivityLatest(0); err != nil || len(all) != 6 {
		t.Fatalf("default limit: items = %d err = %v", len(all), err)
	}
}
