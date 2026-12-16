package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

func semanticTurnMessage() browserproto.Message {
	outbound := "Synthetic credential AKIAIOSFODNN7EXAMPLE"
	inbound := "Synthetic provider response"
	text := outbound + "\n" + inbound
	digest := sha256.Sum256([]byte(text))
	return browserproto.Message{
		SchemaVersion: 1, Type: "semantic_turn", AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679",
		Provider: "gemini", Action: "submit", ArtifactKind: "prompt", ExtensionVersion: "0.1.1", ExtensionID: governedExtensionID,
		MediaType: "text/plain", DeclaredSize: len(text),
		SemanticTurn: &browserproto.SemanticTurn{
			Conversation: themis.SemanticConversation{ConversationID: "conversation-test", TurnID: "turn-test", Complete: true, CollectedAt: time.Now().UTC()},
			Content: themis.SemanticContent{
				Mode: "redacted", Text: text, OutboundText: outbound, InboundText: inbound, Language: "en", TextSHA256: hex.EncodeToString(digest[:]),
				RetentionSeconds: 60, Redaction: themis.SemanticRedaction{Status: "not_applied", ScanCompleted: false, Categories: []string{}}, Attachments: []themis.SemanticAttachment{},
			},
		},
	}
}

func TestNativeSemanticTurnRedactsBeforeEncryptedSubmission(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", EndpointID: "NGHKPC1002", EndpointUser: `DOMAIN\analyst`, Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.SetSemanticAnalysisPolicy(themis.SemanticAnalysisPolicy{
		Enabled: true, ContentMode: "redacted", MaxTextBytes: 256 * 1024, RetentionSeconds: 60, Engines: []string{"presidio", "ai_guardrail"},
	}); err != nil {
		t.Fatal(err)
	}
	var uploaded themis.SemanticAnalysisRequest
	spool, err := newSemanticSpoolWithUploader(t.TempDir(), filepath.Join(t.TempDir(), "key.json"), func(_ context.Context, request themis.SemanticAnalysisRequest) (int, error) {
		uploaded = request
		return 202, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	handler := &browserObservationHandler{engine: engine, owner: &localInspectionServer{managementURL: "https://example"}, semanticSpool: spool}
	handler.semanticOnce.Do(func() {})
	message := semanticTurnMessage()
	response := handler.semanticTurnResponse(message)
	if response.Status != browserproto.StatusObserved || response.ReasonCode != "semantic_queued" || response.AnalysisID != message.AttemptID {
		t.Fatalf("semantic response=%+v", response)
	}
	if _, err := spool.ProcessNext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if uploaded.Content.Redaction.ScanCompleted != true || uploaded.Content.Redaction.Status != "pipelock" {
		t.Fatalf("verified redaction missing: %+v", uploaded.Content.Redaction)
	}
	if strings.Contains(uploaded.Content.Text, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(uploaded.Content.OutboundText, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("raw credential reached the semantic uploader")
	}
	if len(uploaded.PolicyHash) != 64 {
		t.Fatalf("semantic policy hash must be SHA-256: %q", uploaded.PolicyHash)
	}
	if uploaded.AnalysisID != message.AttemptID || uploaded.Analysis.EvaluationMode != "shadow" {
		t.Fatalf("semantic request identity=%+v", uploaded)
	}
	filename := filepath.Join(spool.dir, message.AttemptID+".json")
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatal("accepted semantic turn was not removed from the spool")
	}
	response = browserproto.Response{}
	handler.decorate(&response, message)
	if response.PromptGate == nil || response.PromptGate.SemanticAnalysis == nil || !response.PromptGate.SemanticAnalysis.Enabled {
		t.Fatalf("semantic gate was not projected: %+v", response.PromptGate)
	}
}

func TestNativeSemanticTurnRequiresSignedEnablement(t *testing.T) {
	engine := newPromptTestEngine(t)
	handler := &browserObservationHandler{engine: engine}
	response := handler.semanticTurnResponse(semanticTurnMessage())
	if response.Status != browserproto.StatusUnavailable || response.ReasonCode != "semantic_disabled" {
		t.Fatalf("disabled semantic response=%+v", response)
	}
}
