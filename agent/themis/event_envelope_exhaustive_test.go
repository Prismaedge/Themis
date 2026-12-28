// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import "testing"

func envelopeContractBase(inspected bool) (Event, EventMetadataV2) {
	event := validEnvelopeEvent()
	metadata := validEnvelopeMetadata()
	event.Decision.Coverage.ContentInspected = inspected
	if inspected {
		metadata.Content.Status = "inspected"
		metadata.FieldMeta = map[string]FieldAvailability{"decision.findings": {State: "present"}}
	} else {
		metadata.Content.Status = "not_requested"
		metadata.FieldMeta = map[string]FieldAvailability{"decision.findings": {State: "not_inspected", Reason: "content_not_inspected"}}
	}
	return event, metadata
}

func TestExhaustiveEnvelopeContentCoverageDomain(t *testing.T) {
	statuses := []string{"not_requested", "inspected", "partial", "unsupported", "disabled", "failed"}
	checks := 0
	for _, inspected := range []bool{false, true} {
		for _, status := range statuses {
			event, metadata := envelopeContractBase(inspected)
			metadata.Content.Status = status
			expected := status == "inspected" || status == "partial"
			if !inspected {
				expected = status == "not_requested" || status == "unsupported" || status == "disabled" || status == "failed"
			}
			_, err := NewSecurityEventV2(event, metadata)
			if (err == nil) != expected {
				t.Fatalf("coverage mismatch: inspected=%t status=%q expected=%t error=%v", inspected, status, expected, err)
			}
			checks++
		}
	}
	if checks != 12 {
		t.Fatalf("content domain checks = %d", checks)
	}
	t.Logf("exhaustively checked %d content/coverage combinations", checks)
}

func TestExhaustiveEnvelopeAnalysisRequestDomain(t *testing.T) {
	statuses := []string{"not_requested", "pending", "completed", "partial", "failed", "timeout", "cancelled", "abstained", "stale", "superseded"}
	checks := 0
	for _, requested := range []bool{false, true} {
		for _, status := range statuses {
			event, metadata := envelopeContractBase(false)
			metadata.Analysis = AnalysisReferenceV2{Requested: requested, Status: status}
			expected := requested && status != "not_requested" || !requested && status == "not_requested"
			_, err := NewSecurityEventV2(event, metadata)
			if (err == nil) != expected {
				t.Fatalf("analysis request mismatch: requested=%t status=%q expected=%t error=%v", requested, status, expected, err)
			}
			checks++
		}
	}
	if checks != 20 {
		t.Fatalf("analysis domain checks = %d", checks)
	}
	t.Logf("exhaustively checked %d analysis request/status combinations", checks)
}

func TestExhaustiveEnvelopeAvailabilityStateDomain(t *testing.T) {
	states := []string{
		"present", "observed_none", "not_applicable", "not_collected", "not_inspected",
		"disabled_by_policy", "redacted", "pending", "unavailable", "abstained", "stale", "conflict", "legacy_unavailable",
	}
	checks := 0
	for _, state := range states {
		for _, hasReason := range []bool{false, true} {
			for _, inspected := range []bool{false, true} {
				event, metadata := envelopeContractBase(inspected)
				availability := FieldAvailability{State: state}
				if hasReason {
					availability.Reason = "property_reason"
				}
				metadata.FieldMeta = map[string]FieldAvailability{"decision.findings": availability}
				expected := (state == "present" || hasReason) && (state != "observed_none" || inspected)
				_, err := NewSecurityEventV2(event, metadata)
				if (err == nil) != expected {
					t.Fatalf("availability mismatch: state=%q reason=%t inspected=%t expected=%t error=%v", state, hasReason, inspected, expected, err)
				}
				checks++
			}
		}
	}
	if checks != 52 {
		t.Fatalf("availability domain checks = %d", checks)
	}
	t.Logf("exhaustively checked %d availability state/reason/inspection combinations", checks)
}

func TestExhaustiveEnvelopeObservedNoneFieldDomain(t *testing.T) {
	checks := 0
	for _, field := range []string{"decision.findings", "data.types", "data-types", "detector"} {
		for _, inspected := range []bool{false, true} {
			event, metadata := envelopeContractBase(inspected)
			metadata.FieldMeta = map[string]FieldAvailability{field: {State: "observed_none", Reason: "no_security_findings_detected"}}
			_, err := NewSecurityEventV2(event, metadata)
			if (err == nil) != inspected {
				t.Fatalf("observed_none field mismatch: field=%q inspected=%t error=%v", field, inspected, err)
			}
			checks++
		}
	}
	if checks != 8 {
		t.Fatalf("observed_none field checks = %d", checks)
	}
	t.Logf("exhaustively checked %d observed_none field/inspection combinations", checks)
}
