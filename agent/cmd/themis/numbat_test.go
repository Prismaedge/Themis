package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestNumbatSensorDeliversOnlyNormalizedEvents(t *testing.T) {
	var received []themis.Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event themis.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		received = append(received, event)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	spool := filepath.Join(t.TempDir(), "records.ndjson")
	line := `{"record_type":"event","schema_version":"0.5.0","event_id":"evt-1","session_id":"s","source_agent":"copilot","timestamp":"2026-12-05T00:00:00Z"}` + "\n"
	if err := os.WriteFile(spool, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := &agentFlags{managementURL: server.URL}
	t.Setenv("THEMIS_NUMBAT_SPOOL", spool)
	reader := &numbatSpoolReader{}
	if err := reader.runBatch(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if len(received) != 1 || received[0].Decision.Sensor == nil {
		t.Fatalf("received=%d", len(received))
	}
	if received[0].Decision.Attribution.Provider != "Microsoft Copilot" {
		t.Fatalf("provider=%q", received[0].Decision.Attribution.Provider)
	}
	if err := reader.runBatch(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if len(received) != 1 {
		t.Fatal("unchanged spool was delivered twice")
	}
}

func TestNumbatSensorDoesNotClaimBrowserCoverage(t *testing.T) {
	t.Setenv("THEMIS_NUMBAT_SPOOL", "")
	health := numbatSensorHealth()
	if enabled, ok := health["enabled"].(bool); !ok || enabled {
		t.Fatalf("health=%+v", health)
	}
}
