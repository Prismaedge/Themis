// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestGatewayConnectionUsesRealClientAndOmitsContent(t *testing.T) {
	var connections []ConnectionRecord
	var delivered []Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		delivered = append(delivered, event)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	engine, err := NewEngine(Options{Mode: "audit", EndpointID: "themis-gateway", IncludeRedactedContent: true, Sinks: []EvidenceSink{&HTTPEvidenceSink{SinkName: "test", URL: server.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observer := &MediationObserver{Engine: engine, GatewayMode: true, OnConnection: func(record ConnectionRecord) { connections = append(connections, record) }}
	secret := "github_pat_this_must_not_appear_in_connection_logs"
	observer.ObserveDLPVerdict(t.Context(), &capture.DLPVerdictRecord{
		Subsurface: "forward", Transport: "http", SessionID: "10.128.1.194", RequestID: "req-central-1",
		Request:           capture.CaptureRequest{Method: "POST", URL: "https://gemini.google.com/_/BardChatUi/data/batchexecute?private=query"},
		EffectiveFindings: []capture.Finding{{Kind: capture.KindContentEntropy, PatternName: "body_entropy", Action: "warn"}},
		ScannerInput:      secret,
	})
	if len(delivered) != 1 {
		t.Fatalf("delivered events = %d", len(delivered))
	}
	if delivered[0].EndpointID != "10.128.1.194" {
		t.Fatalf("endpoint = %q", delivered[0].EndpointID)
	}
	if len(connections) != 1 {
		t.Fatalf("connection logs = %d", len(connections))
	}
	record := connections[0]
	if record.Provider != "Gemini" || record.Hostname != "gemini.google.com" || record.EndpointID != "10.128.1.194" {
		t.Fatalf("incorrect connection metadata: %+v", record)
	}
	encoded, _ := json.Marshal(record)
	for _, expected := range []string{`"finding_count":1`, `"finding_rules":["body_entropy"]`} {
		if !strings.Contains(string(encoded), expected) {
			t.Errorf("missing safe finding diagnostic %s: %s", expected, encoded)
		}
	}
	for _, forbidden := range []string{secret, "private=query", "batchexecute", "authorization", "cookie"} {
		if strings.Contains(strings.ToLower(string(encoded)), strings.ToLower(forbidden)) {
			t.Fatalf("connection log contains %q: %s", forbidden, encoded)
		}
	}
}

func TestGatewayIngressGuardIgnoresForwardedIdentity(t *testing.T) {
	request := httptest.NewRequest(http.MethodConnect, "https://gemini.google.com", nil)
	request.RemoteAddr = "8.8.8.8:443"
	request.Header.Set("X-Forwarded-For", "10.128.1.194")
	if GatewayIngressGuard(request) {
		t.Fatal("public ingress was allowed by spoofed forwarding header")
	}
	request.RemoteAddr = "10.128.1.194:50001"
	if !GatewayIngressGuard(request) {
		t.Fatal("private endpoint was denied")
	}
}

func TestGatewayAuditWriterDropsSecretsAndURLs(t *testing.T) {
	var output strings.Builder
	writer := &GatewayAuditWriter{Writer: &output}
	secret := "github_pat_not_for_logs_123456"
	_, err := writer.Write([]byte(`{"event":"allowed","client_ip":"10.128.1.194","url":"https://gemini.google.com/path?secret=` + secret + `","authorization":"` + secret + `","body":"` + secret + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(output.String(), secret) || strings.Contains(output.String(), "/path") {
		t.Fatalf("unsafe audit output: %s", output.String())
	}
	if !strings.Contains(output.String(), `"hostname":"gemini.google.com"`) {
		t.Fatalf("missing provider host: %s", output.String())
	}
}

func TestGatewayAuditWriterClassifiesRoutineNoiseWithoutRawReasons(t *testing.T) {
	var output strings.Builder
	writer := &GatewayAuditWriter{Writer: &output}
	secret := "github_pat_reason_must_not_escape"
	_, _ = writer.Write([]byte(`{"event":"anomaly","level":"warn","scanner":"tls_intercept","reason":"TLS MITM interception active"}`))
	if output.Len() != 0 {
		t.Fatalf("routine interception emitted an anomaly: %s", output.String())
	}
	_, _ = writer.Write([]byte(`{"event":"anomaly","level":"warn","scanner":"subdomain_entropy","reason":"opaque value ` + secret + `","target":"logincdn.msauth.net:443"}`))
	_, _ = writer.Write([]byte(`{"event":"blocked","level":"warn","scanner":"tls_handshake_error","reason":"tls: ` + secret + `"}`))
	_, _ = writer.Write([]byte(`{"event":"error","level":"error","error":"client TLS handshake: unexpected EOF"}`))
	_, _ = writer.Write([]byte(`{"event":"error","level":"error","error":"read tcp: connection reset by peer"}`))
	text := output.String()
	if strings.Contains(text, secret) {
		t.Fatalf("raw reason or error leaked: %s", text)
	}
	for _, expected := range []string{`"hostname":"logincdn.msauth.net"`, `"scanner":"subdomain_entropy"`, `"reason_code":"client_tls_handshake_failed"`, `"reason_code":"client_disconnect"`, `"event":"tls_handshake_failed"`, `"level":"info"`} {
		if !strings.Contains(text, expected) {
			t.Errorf("missing %s in %s", expected, text)
		}
	}
}

func TestAsyncEvidenceSinkKeepsCallerResponsive(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	slow := EvidenceSinkFunc(func(_ context.Context, event Event) error {
		if event.EventID == "one" {
			close(started)
		}
		<-release
		return nil
	})
	sink := WithAsyncEvidenceSink(slow, 2, nil, nil)
	defer close(release)
	defer sink.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := sink.Record(ctx, Event{EventID: "one"}); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := sink.Record(ctx, Event{EventID: "two"}); err != nil {
		t.Fatal(err)
	}
}

type EvidenceSinkFunc func(context.Context, Event) error

func (f EvidenceSinkFunc) Name() string                                  { return "test" }
func (f EvidenceSinkFunc) Record(ctx context.Context, event Event) error { return f(ctx, event) }
