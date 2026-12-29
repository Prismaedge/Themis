package browserproto

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func validMessage() Message {
	return Message{SchemaVersion: 1, Type: "start", AttemptID: uuid.NewString(), ArtifactID: uuid.NewString(), Provider: "gemini", Action: "submit", ArtifactKind: "prompt", ExtensionVersion: "0.1.0", MediaType: "text/plain", DeclaredSize: 4}
}

func TestValidateMessage(t *testing.T) {
	valid := validMessage()
	if err := ValidateMessage(valid); err != nil {
		t.Fatal(err)
	}
	valid.Type = "chunk"
	valid.Sequence = 0
	valid.ContentBase64 = "VGVzdA=="
	if err := ValidateMessage(valid); err != nil {
		t.Fatal(err)
	}
	chunk, err := DecodeChunk(valid)
	if err != nil || string(chunk) != "Test" {
		t.Fatalf("chunk=%q err=%v", chunk, err)
	}
	bad := valid
	bad.ContentBase64 = strings.Repeat("A", MaxChunkBase64Bytes+1)
	if err := ValidateMessage(bad); err == nil {
		t.Fatal("oversized chunk accepted")
	}
	badDigest := validMessage()
	badDigest.Type = "complete"
	badDigest.ContentSHA256 = strings.Repeat("z", 64)
	if err := ValidateMessage(badDigest); err == nil {
		t.Fatal("non-hex digest accepted")
	}
}

func TestBrowserMetadataAcceptsOnlyNormalizedIdentity(t *testing.T) {
	message := validMessage()
	message.BrowserFamily, message.BrowserVersion = "Chrome", "143.0.0.0"
	if err := ValidateMessage(message); err != nil {
		t.Fatalf("normalized browser identity rejected: %v", err)
	}
	for _, testCase := range []struct{ family, version string }{
		{"Chrome Mozilla/5.0", "143.0.0.0"},
		{"Chrome", "143.0.0.0;private-user-agent"},
		{"", "143.0.0.0"},
		{"Chrome", ""},
	} {
		message.BrowserFamily, message.BrowserVersion = testCase.family, testCase.version
		if err := ValidateMessage(message); err == nil {
			t.Fatalf("unsafe or incomplete browser identity accepted: %+v", testCase)
		}
	}
}

func TestBrowserDecisionResponseValidationAndPrivacy(t *testing.T) {
	response := Response{
		SchemaVersion: 2, AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679",
		Status: StatusObserved, ReasonCode: "sensitive_data",
		Decision: &BrowserDecision{
			Action: "block", PolicyHash: "policy-v1", ReasonCode: "sensitive_data", AllowContinue: true,
			ContentFingerprint: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			ExpiresAt:          time.Now().UTC().Add(time.Minute),
			Findings:           []BrowserFinding{{Source: "pipelock", Kind: "secret_or_dlp", RuleID: "AWS Access ID", Severity: "critical", DataCategories: []string{"passwords_and_keys"}}},
		},
	}
	if err := response.Decision.Validate(); err != nil {
		t.Fatalf("valid decision rejected: %v", err)
	}
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("AKIAIOSFODNN7EXAMPLE")) {
		t.Fatal("source content serialized")
	}
	response.Decision.Action = "unsafe"
	if err := response.Decision.Validate(); err == nil {
		t.Fatal("unsafe action accepted")
	}
}

func TestExpandedApplicationCopyMessages(t *testing.T) {
	for _, provider := range []string{"gemini", "microsoft_copilot", "gmail", "outlook", "facebook", "onedrive", "google_drive"} {
		t.Run(provider, func(t *testing.T) {
			message := validMessage()
			message.Provider = provider
			message.Action = "copy"
			if err := ValidateMessage(message); err != nil {
				t.Fatalf("valid expanded-application Copy message rejected: %v", err)
			}
		})
	}
}
