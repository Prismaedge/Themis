package themis

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"os"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestLiveGeminiProcessSessionSchemaExportsPromptFingerprint(t *testing.T) {
	const prompt = "Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789."
	requestData, err := hex.DecodeString("126f08014a6b0a694576616c7561746520746869732073796e74686574696320736563757269747920666978747572653a2041575320616363657373206b657920414b4941494f53464f444e4e374558414d504c4520616e642073616d706c652053534e203132332d34352d363738392e")
	if err != nil {
		t.Fatal(err)
	}
	responseData, err := os.ReadFile("testdata/gemini_process_session_live_response.txt")
	if err != nil {
		t.Fatal(err)
	}
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	target := "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-live"
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_body_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-live-prompt",
		Request:      capture.CaptureRequest{Method: "POST", URL: target},
		ScannerInput: url.Values{"req0___data__": {base64.StdEncoding.EncodeToString(requestData)}}.Encode(), EffectiveAction: capture.ActionAllow,
	})
	observer.ObserveResponseVerdict(context.Background(), &capture.ResponseVerdictRecord{
		Subsurface: "response_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-live-response",
		Request: capture.CaptureRequest{Method: "GET", URL: target}, WirePayload: responseData, EffectiveAction: capture.ActionAllow,
	})
	for _, event := range sink.events {
		if event.Decision.Direction == DirectionOutbound && event.RedactedText == prompt {
			if event.Decision.SessionID != "c_c0cbe228c254a696" {
				t.Fatalf("session=%q", event.Decision.SessionID)
			}
			if got, want := event.Decision.ContentFingerprint, BrowserPromptFingerprint(prompt); got != want {
				t.Fatalf("fingerprint=%q want %q", got, want)
			}
			return
		}
	}
	t.Fatalf("live schema did not export the deferred prompt; events=%d", len(sink.events))
}
