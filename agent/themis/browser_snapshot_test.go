package themis

import "testing"

func TestEngineBrowserSnapshotReusesScanner(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	snapshot := engine.BrowserScanSnapshot()
	if snapshot.Config == nil || snapshot.Scanner == nil || snapshot.PolicyHash == "" {
		t.Fatalf("incomplete snapshot: %+v", snapshot)
	}
}
