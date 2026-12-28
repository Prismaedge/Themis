// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
)

func TestSecurityEventV2ProjectionDoesNotShareNestedFindingStorage(t *testing.T) {
	event := validEnvelopeEvent()
	event.Decision.Findings = []Finding{{
		Source: "pipelock", Kind: "dlp", RuleID: "ORIGINAL", Severity: "high", Action: "observe",
		Description: "synthetic", DataCategories: []string{"pii"},
	}}
	envelope, err := NewSecurityEventV2(event, validEnvelopeMetadata())
	if err != nil {
		t.Fatal(err)
	}
	projected := envelope.ProjectV1()
	projected.Decision.Findings[0].DataCategories[0] = "credentials"
	if event.Decision.Findings[0].DataCategories[0] != "pii" || envelope.Decision.Findings[0].DataCategories[0] != "pii" {
		t.Fatalf(
			"nested finding storage is shared: original=%v envelope=%v projected=%v",
			event.Decision.Findings[0].DataCategories,
			envelope.Decision.Findings[0].DataCategories,
			projected.Decision.Findings[0].DataCategories,
		)
	}
}

func mutateProjectedDecision(t *testing.T, event Event, mutate func(*Decision), assert func(*testing.T, Decision, Decision)) {
	t.Helper()
	envelope, err := NewSecurityEventV2(event, validEnvelopeMetadata())
	if err != nil {
		t.Fatal(err)
	}
	projected := envelope.ProjectV1()
	mutate(&projected.Decision)
	assert(t, event.Decision, envelope.Decision)
}

func TestSecurityEventV2ProjectionDoesNotShareMutableDecisionStorage(t *testing.T) {
	t.Run("attack mappings", func(t *testing.T) {
		event := validEnvelopeEvent()
		event.Decision.Findings = []Finding{{Source: "pipelock", Kind: "dlp", Severity: "high", Action: "observe", AttackMappings: []AttackMapping{{TechniqueID: "T1048"}}}}
		mutateProjectedDecision(t, event, func(decision *Decision) {
			decision.Findings[0].AttackMappings[0].TechniqueID = "T9999"
		}, func(t *testing.T, original, envelope Decision) {
			if original.Findings[0].AttackMappings[0].TechniqueID != "T1048" || envelope.Findings[0].AttackMappings[0].TechniqueID != "T1048" {
				t.Fatal("attack mapping storage is shared")
			}
		})
	})
	t.Run("attachment and nested columns", func(t *testing.T) {
		event := validEnvelopeEvent()
		event.Decision.Findings = []Finding{{Source: "pipelock", Kind: "dlp", Severity: "high", Action: "observe", Attachment: &attachment.Evidence{
			Format: "csv", SensitiveColumns: []attachment.ColumnEvidence{{Categories: []string{"pii"}, PatternMatches: map[string]int{"hkid": 1}}},
		}}}
		mutateProjectedDecision(t, event, func(decision *Decision) {
			evidence := decision.Findings[0].Attachment
			evidence.Format = "json"
			evidence.SensitiveColumns[0].Categories[0] = "credentials"
			evidence.SensitiveColumns[0].PatternMatches["hkid"] = 2
		}, func(t *testing.T, original, envelope Decision) {
			for _, decision := range []Decision{original, envelope} {
				evidence := decision.Findings[0].Attachment
				if evidence.Format != "csv" || evidence.SensitiveColumns[0].Categories[0] != "pii" || evidence.SensitiveColumns[0].PatternMatches["hkid"] != 1 {
					t.Fatalf("attachment storage is shared: %+v", evidence)
				}
			}
		})
	})
	t.Run("delivery errors", func(t *testing.T) {
		event := validEnvelopeEvent()
		event.Decision.DeliveryErrors = []string{"original"}
		mutateProjectedDecision(t, event, func(decision *Decision) {
			decision.DeliveryErrors[0] = "changed"
		}, func(t *testing.T, original, envelope Decision) {
			if original.DeliveryErrors[0] != "original" || envelope.DeliveryErrors[0] != "original" {
				t.Fatal("delivery error storage is shared")
			}
		})
	})
	t.Run("activity and behavior", func(t *testing.T) {
		event := validEnvelopeEvent()
		event.Decision.Activity = &Activity{
			Artifact:   &ArtifactMetadata{MediaType: "text/plain"},
			Behavior:   &BehaviorEvidence{ReasonCodes: []string{"original"}},
			Inspection: &InspectionEvidence{Status: "original"},
		}
		mutateProjectedDecision(t, event, func(decision *Decision) {
			decision.Activity.Artifact.MediaType = "application/json"
			decision.Activity.Behavior.ReasonCodes[0] = "changed"
			decision.Activity.Inspection.Status = "changed"
		}, func(t *testing.T, original, envelope Decision) {
			for _, decision := range []Decision{original, envelope} {
				if decision.Activity.Artifact.MediaType != "text/plain" || decision.Activity.Behavior.ReasonCodes[0] != "original" || decision.Activity.Inspection.Status != "original" {
					t.Fatalf("activity storage is shared: %+v", decision.Activity)
				}
			}
		})
	})
	t.Run("redactions", func(t *testing.T) {
		event := validEnvelopeEvent()
		event.Decision.redactions = []Redaction{{Start: 1, End: 2, Entity: "original"}}
		mutateProjectedDecision(t, event, func(decision *Decision) {
			decision.redactions[0].Entity = "changed"
		}, func(t *testing.T, original, envelope Decision) {
			if original.redactions[0].Entity != "original" || envelope.redactions[0].Entity != "original" {
				t.Fatal("redaction storage is shared")
			}
		})
	})
}

func TestSecurityEventV2MetadataDoesNotShareMutableStorage(t *testing.T) {
	instant := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	later := instant.Add(time.Hour)
	metadata := validEnvelopeMetadata()
	metadata.IngestedAt = &instant
	metadata.Analysis.AnalysisIDs = []string{"original"}
	metadata.Analysis.LatestEvaluatedAt = &instant
	metadata.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: []string{"pii"}}
	metadata.FieldMeta["data.types"] = FieldAvailability{State: "present", ObservedAt: &instant}
	metadata.Retention = &EventRetention{MetadataExpiresAt: &instant, EvidenceExpiresAt: &instant, ContentDeletedAt: &instant}
	envelope, err := NewSecurityEventV2(validEnvelopeEvent(), metadata)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.IngestedAt == metadata.IngestedAt || envelope.Analysis.LatestEvaluatedAt == metadata.Analysis.LatestEvaluatedAt ||
		envelope.FieldMeta["data.types"].ObservedAt == metadata.FieldMeta["data.types"].ObservedAt ||
		envelope.Retention.MetadataExpiresAt == metadata.Retention.MetadataExpiresAt {
		t.Fatal("metadata timestamp pointers are shared")
	}
	*envelope.IngestedAt = later
	*envelope.Analysis.LatestEvaluatedAt = later
	envelope.Analysis.AnalysisIDs[0] = "changed"
	envelope.Content.Redaction.Status = "presidio"
	envelope.Content.Redaction.Categories[0] = "credentials"
	*envelope.FieldMeta["data.types"].ObservedAt = later
	*envelope.Retention.MetadataExpiresAt = later
	*envelope.Retention.EvidenceExpiresAt = later
	*envelope.Retention.ContentDeletedAt = later
	if !metadata.IngestedAt.Equal(instant) || !metadata.Analysis.LatestEvaluatedAt.Equal(instant) {
		t.Fatal("analysis or ingestion timestamp storage is shared")
	}
	if metadata.Analysis.AnalysisIDs[0] != "original" || metadata.Content.Redaction.Status != "pipelock" || metadata.Content.Redaction.Categories[0] != "pii" {
		t.Fatal("analysis ID or redaction storage is shared")
	}
	if !metadata.FieldMeta["data.types"].ObservedAt.Equal(instant) {
		t.Fatal("field availability timestamp storage is shared")
	}
	if !metadata.Retention.MetadataExpiresAt.Equal(instant) || !metadata.Retention.EvidenceExpiresAt.Equal(instant) || !metadata.Retention.ContentDeletedAt.Equal(instant) {
		t.Fatal("retention timestamp storage is shared")
	}
}

func propertyEventSnapshot(event Event) Event {
	snapshot := event
	snapshot.Decision.Findings = slices.Clone(event.Decision.Findings)
	for index, finding := range event.Decision.Findings {
		snapshot.Decision.Findings[index].DataCategories = slices.Clone(finding.DataCategories)
		snapshot.Decision.Findings[index].AttackMappings = slices.Clone(finding.AttackMappings)
	}
	snapshot.Decision.DestinationCategories = slices.Clone(event.Decision.DestinationCategories)
	return snapshot
}

func propertyJSONSnapshot[T any](t *testing.T, value T) T {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot T
	if err := json.Unmarshal(encoded, &snapshot); err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func propertyInspectEnvelopeJSON(t *testing.T, value any, path string) {
	t.Helper()
	switch item := value.(type) {
	case map[string]any:
		for key, child := range item {
			switch strings.ToLower(key) {
			case "network", "source_ip", "destination_ip", "src_ip", "dst_ip", "ip_address", "authorization", "cookie":
				t.Fatalf("forbidden envelope key %s.%s", path, key)
			}
			propertyInspectEnvelopeJSON(t, child, path+"."+key)
		}
	case []any:
		for _, child := range item {
			propertyInspectEnvelopeJSON(t, child, path)
		}
	}
}

func TestPropertySecurityEventV2RoundTripPrivacyAndImmutability(t *testing.T) {
	for iteration := 0; iteration < 250; iteration++ {
		random := propertyRand(int64(1000 + iteration))
		event := canonicalEvent(random, iteration)
		metadata := canonicalMetadata(random, event)
		eventSnapshot := propertyEventSnapshot(event)
		metadataSnapshot := propertyJSONSnapshot(t, metadata)
		envelope, err := NewSecurityEventV2(event, metadata)
		if err != nil {
			t.Fatalf("valid generated envelope rejected at iteration %d: %v", iteration, err)
		}
		if !reflect.DeepEqual(event, eventSnapshot) {
			t.Fatalf("event snapshot mismatch at iteration %d:\nactual=%#v\nsnapshot=%#v", iteration, event, eventSnapshot)
		}
		if !reflect.DeepEqual(metadata, metadataSnapshot) {
			t.Fatalf("metadata snapshot mismatch at iteration %d:\nactual=%#v\nsnapshot=%#v", iteration, metadata, metadataSnapshot)
		}
		projected := envelope.ProjectV1()
		if !reflect.DeepEqual(event, projected) {
			t.Fatalf("v1 projection changed canonical event at iteration %d", iteration)
		}
		if len(projected.Decision.Findings) > 0 {
			projected.Decision.Findings[0].DataCategories[0] = "mutated"
			projected.Decision.Findings[0].AttackMappings[0].TechniqueID = "T9999"
		}
		if len(projected.Decision.DestinationCategories) > 0 {
			projected.Decision.DestinationCategories[0] = "mutated"
		}
		if !reflect.DeepEqual(event, eventSnapshot) || !reflect.DeepEqual(envelope.Decision, eventSnapshot.Decision) {
			t.Fatalf("projection shares mutable storage at iteration %d", iteration)
		}
		encoded, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		propertyInspectEnvelopeJSON(t, decoded, "envelope")
		if event.RedactedText != "" {
			if strings.Count(string(encoded), event.RedactedText) != 1 {
				t.Fatalf("redacted evidence was duplicated at iteration %d", iteration)
			}
			delete(decoded, "redacted_text")
			withoutEvidence, _ := json.Marshal(decoded)
			if strings.Contains(string(withoutEvidence), event.RedactedText) {
				t.Fatalf("redacted evidence entered metadata at iteration %d", iteration)
			}
		}
	}
}

func TestPropertySecurityEventV2RejectsMalformedGeneratedInputs(t *testing.T) {
	for iteration := 0; iteration < 100; iteration++ {
		random := propertyRand(int64(2000 + iteration))
		event := canonicalEvent(random, iteration)
		metadata := canonicalMetadata(random, event)
		switch iteration % 10 {
		case 0:
			event.Decision.Coverage.ContentInspected = false
			metadata.Content.Status = "inspected"
		case 1:
			metadata.Analysis = AnalysisReferenceV2{Requested: false, Status: "pending"}
		case 2:
			metadata.FieldMeta["decision.findings"] = FieldAvailability{State: "mystery", Reason: "invalid"}
		case 3:
			metadata.Producer.Version = strings.Repeat("x", 65)
		case 4:
			metadata.Producer.ID = "agent\x00id"
		case 5:
			event.PolicyHash = "invalid"
		case 6:
			event.EventID = "invalid"
		case 7:
			event.Decision.Coverage.ContentInspected = false
			metadata.Content.Status = "not_requested"
			metadata.FieldMeta["data.types"] = FieldAvailability{State: "observed_none", Reason: "no_sensitive_data_detected"}
		case 8:
			delete(metadata.FieldMeta, "decision.findings")
			metadata.FieldMeta["Invalid"] = FieldAvailability{State: "present"}
		case 9:
			metadata.Correlation.TraceID = "invalid"
		}
		envelope, err := NewSecurityEventV2(event, metadata)
		if err == nil {
			t.Fatalf("malformed generated input accepted at iteration %d", iteration)
		}
		if !reflect.DeepEqual(envelope, SecurityEventV2{}) {
			t.Fatalf("partial envelope returned at iteration %d", iteration)
		}
	}
}
