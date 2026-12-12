package main

import (
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestFirewallLogsManagementDeliveryStatus(t *testing.T) {
	management := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	}))
	defer management.Close()
	service := &firewallService{management: &themis.HTTPEvidenceSink{SinkName: "themis_management", URL: management.URL}}
	var output strings.Builder
	writer, prefix, flags := log.Writer(), log.Prefix(), log.Flags()
	log.SetOutput(&output)
	log.SetPrefix("")
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(writer); log.SetPrefix(prefix); log.SetFlags(flags) })
	service.process(themis.Event{
		EventID: "evt-delivery-status", EndpointID: "WIN-TEST", OccurredAt: time.Now().UTC(),
		Decision: themis.Decision{Verdict: themis.VerdictAllow, Attribution: themis.Attribution{Provider: "Synthetic AI"}},
	})
	if service.failures.Load() != 1 {
		t.Fatalf("failures=%d", service.failures.Load())
	}
	if !strings.Contains(output.String(), "HTTP 413") {
		t.Fatalf("delivery status missing from log: %q", output.String())
	}
}
