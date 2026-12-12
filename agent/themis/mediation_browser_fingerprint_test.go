package themis

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

type browserFingerprintSink struct{ events []Event }

func (*browserFingerprintSink) Name() string { return "browser-fingerprint-test" }
func (s *browserFingerprintSink) Record(_ context.Context, event Event) error {
	s.events = append(s.events, event)
	return nil
}

func TestMediationAddsPromptFingerprint(t *testing.T) {
	sink := &browserFingerprintSink{}
	engine, err := NewEngine(Options{Mode: "audit", Sinks: []EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observer := &MediationObserver{Engine: engine}
	text := "Themis\r\nCafe\u0301"
	observer.exportOne(context.Background(), observedRecord{requestID: "request-1", surface: capture.SurfaceDLP, transport: "http"}, geminiMessage{requestID: "request-1", sessionID: "c_73b1766d95cc7985", direction: DirectionOutbound, text: text, conversation: true, final: true})
	if len(sink.events) != 1 {
		t.Fatalf("events=%d", len(sink.events))
	}
	if got, want := sink.events[0].Decision.ContentFingerprint, BrowserPromptFingerprint(text); got != want {
		t.Fatalf("fingerprint=%q want %q", got, want)
	}
}
