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

	"github.com/Prismaedge/Themis/agent/themis"
)

func semanticRequestFixture() themis.SemanticAnalysisRequest {
	now := time.Now().UTC()
	text := "SENSITIVE-SPOOL-SECRET"
	digest := sha256.Sum256([]byte(text))
	return themis.SemanticAnalysisRequest{
		SchemaVersion: semanticRequestVersion, AnalysisID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1",
		EndpointID: "NGHKPC1002", EndpointUser: `DOMAIN\analyst`, OccurredAt: now, Provider: "gemini",
		Sensor:       themis.SemanticSensor{ExtensionID: governedExtensionID, ExtensionVersion: "0.1.1", AgentVersion: "0.1.22", Health: "available", PolicyStatus: "current", LastObservationAt: now},
		PolicyHash:   strings.Repeat("c", 64),
		Conversation: themis.SemanticConversation{ConversationID: "conversation-test", TurnID: "turn-test", Complete: true, CollectedAt: now},
		Context:      themis.SemanticContext{Host: "gemini.google.com", Action: "conversation_turn", Direction: "bidirectional"},
		Content: themis.SemanticContent{
			Mode: "redacted", Text: text, OutboundText: text, InboundText: "safe response", Language: "en", TextSHA256: hex.EncodeToString(digest[:]),
			RetentionSeconds: 60, Redaction: themis.SemanticRedaction{Status: "pipelock", ScanCompleted: true, Categories: []string{"credential"}}, Attachments: []themis.SemanticAttachment{},
		},
		Analysis: themis.SemanticAnalysisOptions{Engines: []string{"presidio", "ai_guardrail"}, EvaluationMode: "shadow", RequestedAt: now, TimeoutSeconds: 30},
	}
}

func TestSemanticSpoolEncryptsAndUploadsWithoutPlaintext(t *testing.T) {
	directory := t.TempDir()
	var uploaded themis.SemanticAnalysisRequest
	spool, err := newSemanticSpoolWithUploader(filepath.Join(directory, "spool"), filepath.Join(directory, "keys", "key.json"), func(_ context.Context, request themis.SemanticAnalysisRequest) (int, error) {
		uploaded = request
		return 202, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	request := semanticRequestFixture()
	if err := spool.Submit(request); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, "spool", request.AnalysisID+".json")
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "SENSITIVE-SPOOL-SECRET") {
		t.Fatal("plaintext secret was written to the spool")
	}
	job, err := spool.readJob(filename)
	if err != nil || job.Encryption == nil {
		t.Fatalf("encrypted job missing: %+v, %v", job, err)
	}
	if err := spool.Submit(request); err != nil {
		t.Fatalf("duplicate submission must be idempotent: %v", err)
	}
	worked, err := spool.ProcessNext(context.Background())
	if err != nil || !worked {
		t.Fatalf("processNext worked=%v err=%v", worked, err)
	}
	if uploaded.Content.Text != request.Content.Text || uploaded.Content.Redaction.ScanCompleted != true {
		t.Fatalf("uploaded request was not restored correctly: %+v", uploaded.Content)
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatal("accepted job was not deleted")
	}
}

func TestSemanticSpoolRecoversQueuedWorkAndRetries(t *testing.T) {
	directory := t.TempDir()
	calls := 0
	upload := func(_ context.Context, _ themis.SemanticAnalysisRequest) (int, error) {
		calls++
		if calls == 1 {
			return 503, nil
		}
		return 202, nil
	}
	first, err := newSemanticSpoolWithUploader(filepath.Join(directory, "spool"), filepath.Join(directory, "keys", "key.json"), upload)
	if err != nil {
		t.Fatal(err)
	}
	request := semanticRequestFixture()
	if err := first.Submit(request); err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(directory, "spool", request.AnalysisID+".json")
	job, err := first.readJob(filename)
	if err != nil {
		t.Fatal(err)
	}
	job.Status = "processing"
	if err := first.writeJob(filename, job); err != nil {
		t.Fatal(err)
	}
	second, err := newSemanticSpoolWithUploader(filepath.Join(directory, "spool"), filepath.Join(directory, "keys", "key.json"), upload)
	if err != nil {
		t.Fatal(err)
	}
	second.retryDelays = []time.Duration{0}
	if _, err := second.ProcessNext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := second.ProcessNext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("upload calls=%d", calls)
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatal("recovered job was not deleted after acceptance")
	}
}

func TestSemanticSpoolRejectsRawExpiryAndQueueLimits(t *testing.T) {
	directory := t.TempDir()
	calls := 0
	spool, err := newSemanticSpoolWithUploader(filepath.Join(directory, "spool"), filepath.Join(directory, "keys", "key.json"), func(_ context.Context, _ themis.SemanticAnalysisRequest) (int, error) {
		calls++
		return 202, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	spool.maxPending = 1
	request := semanticRequestFixture()
	raw := request
	raw.Content.Mode = "raw"
	if err := spool.Submit(raw); err == nil {
		t.Fatal("raw semantic request was accepted")
	}
	if err := spool.Submit(request); err != nil {
		t.Fatal(err)
	}
	other := request
	other.AnalysisID = "4f0ea805-c4ac-4e4c-9e14-4f95b1e45d01"
	if err := spool.Submit(other); err == nil {
		t.Fatal("queue limit was not enforced")
	}
	if err := spool.Submit(request); err != nil {
		t.Fatalf("duplicate must remain idempotent at queue capacity: %v", err)
	}
	expiring := semanticRequestFixture()
	expiring.AnalysisID = "6b7c8d9e-0f1a-4b3c-8d2e-4f7093a5b6c7"
	expiring.Content.RetentionSeconds = 0
	if err := spool.Submit(expiring); err == nil {
		t.Fatal("a second pending job was accepted before expiry")
	}
	spool.maxPending = 2
	if err := spool.Submit(expiring); err != nil {
		t.Fatal(err)
	}
	spool.enabled = func() bool { return false }
	if _, err := spool.ProcessNext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatal("expired job reached the analyzer")
	}
}
