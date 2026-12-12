package themis

import (
	"encoding/json"
	"fmt"
	"time"
)

type BrowserEvidence struct {
	AttemptID        string    `json:"attempt_id"`
	ArtifactID       string    `json:"artifact_id"`
	Provider         string    `json:"provider"`
	Action           string    `json:"action"`
	ArtifactKind     string    `json:"artifact_kind"`
	ExtensionVersion string    `json:"extension_version"`
	ContentSHA256    string    `json:"content_sha256"`
	MediaType        string    `json:"media_type,omitempty"`
	SizeBytes        int       `json:"size_bytes"`
	Coverage         string    `json:"coverage"`
	ReasonCode       string    `json:"reason_code"`
	CorrelationState string    `json:"correlation_state"`
	MatchedEventID   string    `json:"matched_event_id,omitempty"`
	MatchedAttemptID string    `json:"matched_attempt_id,omitempty"`
	CapturedAt       time.Time `json:"captured_at"`
	CompletedAt      time.Time `json:"completed_at"`
}

func (e BrowserEvidence) Valid() bool {
	return e.AttemptID != "" && e.ArtifactID != "" && e.ContentSHA256 != "" && e.Coverage != "" && e.CorrelationState != ""
}

func (e BrowserEvidence) MarshalJSON() ([]byte, error) {
	if !e.Valid() {
		return nil, fmt.Errorf("invalid browser evidence")
	}
	type alias BrowserEvidence
	return json.Marshal(alias(e))
}
