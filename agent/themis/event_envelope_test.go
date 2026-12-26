// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func validEnvelopeEvent() Event {
	occurred := time.Date(2026, 12, 26, 12, 20, 2, 0, time.UTC)
	return Event{
		EventID: "evt-envelope-001", EndpointID: "NGHKPC1002", OccurredAt: occurred, PolicyHash: strings.Repeat("a", 64),
		Decision: Decision{
			ID: "flow-envelope-001", SessionID: "session-envelope-001", Verdict: VerdictAllow, Transport: TransportHTTP, Direction: DirectionOutbound,
			CreatedAt: occurred, Attribution: Attribution{Provider: "Gemini", Channel: "web_or_api", Evidence: "destination", Confidence: 0.85},
			Findings: []Finding{}, Coverage: Coverage{Mediated: true, ContentInspected: false},
		},
	}
}

func validEnvelopeMetadata() EventMetadataV2 {
	return EventMetadataV2{
		Correlation:     EventCorrelation{RequestID: "req-envelope-001", SessionID: "session-envelope-001"},
		Producer:        EventProducer{Type: "agent", ID: "NGHKPC1002", Version: "0.1.28", ContractVersion: "security-event-v2"},
		EndpointContext: &EndpointContext{Hostname: "NGHKPC1002", OS: EventOS{Name: "Windows", Version: "11"}, AgentVersion: "0.1.28", User: "NGHKPC1002\\tsupport", IdentitySource: "sic"},
		Content:         ContentContextV2{Status: "not_requested"},
		Analysis:        AnalysisReferenceV2{Requested: false, Status: "not_requested"},
		FieldMeta: map[string]FieldAvailability{
			"decision.findings": {State: "not_inspected", Reason: "content_not_inspected", Source: "endpoint_agent"},
			"browser.family":    {State: "not_applicable", Reason: "browser_observation_absent"},
		},
	}
}

func TestSecurityEventV2MarshalAndV1Projection(t *testing.T) {
	event := validEnvelopeEvent()
	event.RedactedText = "synthetic-redacted-evidence"
	envelope, err := NewSecurityEventV2(event, validEnvelopeMetadata())
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	for _, required := range []string{SecurityEventSchemaV2, "security-event-v2", "not_requested", "content_not_inspected"} {
		if !strings.Contains(string(encoded), required) {
			t.Fatalf("v2 envelope lacks %q", required)
		}
	}
	if strings.Contains(string(encoded), "network") || strings.Count(string(encoded), event.RedactedText) != 1 {
		t.Fatalf("unexpected metadata or duplicated evidence: %s", encoded)
	}
	projected := envelope.ProjectV1()
	if !reflect.DeepEqual(event, projected) {
		t.Fatalf("v1 projection changed the event:\noriginal=%#v\nprojected=%#v", event, projected)
	}
}

func TestSecurityEventV2ProjectionDoesNotShareFindingStorage(t *testing.T) {
	event := validEnvelopeEvent()
	event.Decision.Findings = append(event.Decision.Findings, Finding{Source: "pipelock", Kind: "dlp", RuleID: "ORIGINAL", Severity: "high", Action: "block", Description: "synthetic"})
	envelope, err := NewSecurityEventV2(event, validEnvelopeMetadata())
	if err != nil {
		t.Fatal(err)
	}
	projected := envelope.ProjectV1()
	projected.Decision.Findings[0].RuleID = "CHANGED"
	if envelope.Decision.Findings[0].RuleID != "ORIGINAL" || event.Decision.Findings[0].RuleID != "ORIGINAL" {
		t.Fatal("v1 projection shares finding storage")
	}
}

func TestSecurityEventV2RejectsInvalidContracts(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*Event, *EventMetadataV2)
	}{
		{name: "coverage mismatch", mutate: func(_ *Event, m *EventMetadataV2) { m.Content.Status = "inspected" }},
		{name: "inspected without content", mutate: func(e *Event, m *EventMetadataV2) { e.Decision.Coverage.ContentInspected = true }},
		{name: "analysis mismatch", mutate: func(_ *Event, m *EventMetadataV2) { m.Analysis.Status = "pending" }},
		{name: "missing availability state", mutate: func(_ *Event, m *EventMetadataV2) {
			m.FieldMeta["decision.findings"] = FieldAvailability{Reason: "content_not_inspected"}
		}},
		{name: "missing availability reason", mutate: func(_ *Event, m *EventMetadataV2) {
			m.FieldMeta["decision.findings"] = FieldAvailability{State: "not_inspected"}
		}},
		{name: "unknown availability state", mutate: func(_ *Event, m *EventMetadataV2) {
			m.FieldMeta["decision.findings"] = FieldAvailability{State: "mystery", Reason: "unknown"}
		}},
		{name: "false observed none", mutate: func(_ *Event, m *EventMetadataV2) {
			m.FieldMeta["data.types"] = FieldAvailability{State: "observed_none", Reason: "no_sensitive_data_detected"}
		}},
		{name: "long producer value", mutate: func(_ *Event, m *EventMetadataV2) { m.Producer.Version = strings.Repeat("x", 65) }},
		{name: "control character", mutate: func(_ *Event, m *EventMetadataV2) { m.Producer.ID = "agent\x00id" }},
		{name: "empty producer type", mutate: func(_ *Event, m *EventMetadataV2) { m.Producer.Type = "" }},
		{name: "empty producer version", mutate: func(_ *Event, m *EventMetadataV2) { m.Producer.Version = "" }},
		{name: "invalid policy hash", mutate: func(e *Event, _ *EventMetadataV2) { e.PolicyHash = "invalid" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			test.mutate(&event, &metadata)
			if _, err := NewSecurityEventV2(event, metadata); err == nil {
				t.Fatal("invalid v2 envelope was accepted")
			}
		})
	}
}
