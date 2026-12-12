package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func TestCentralGatewayEndpointStillExportsBrowserEvidence(t *testing.T) {
	t.Setenv("THEMIS_DISABLE_QUEUE", "1")
	t.Setenv("THEMIS_MANAGEMENT_TOKEN", "test-token")
	received := make(chan themis.Event, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("management authorization missing")
		}
		var event themis.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Errorf("decode event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		received <- event
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()

	engine, err := newEngine(&agentFlags{mode: "audit", managementURL: server.URL, gatewayProxy: "http://10.128.1.93:8888"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	message := browserTestMessage()
	content := []byte("Test")
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now()})
	if response.Status != browserproto.StatusObserved {
		t.Fatalf("response=%+v", response)
	}
	select {
	case event := <-received:
		if event.Decision.BrowserEvidence == nil || event.Decision.BrowserEvidence.AttemptID != message.AttemptID {
			t.Fatalf("browser evidence=%+v", event.Decision.BrowserEvidence)
		}
	default:
		t.Fatal("central-gateway configuration suppressed the browser Management export")
	}
}
