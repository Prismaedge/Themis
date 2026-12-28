// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

type envelopeStringBoundaryContract struct {
	name     string
	maximum  int
	required bool
	set      func(*EventMetadataV2, string)
}

func checkEnvelopeValidationOutcome(t *testing.T, event Event, metadata EventMetadataV2, wantValid bool) {
	t.Helper()
	envelope, err := NewSecurityEventV2(event, metadata)
	if wantValid {
		if err != nil {
			t.Fatalf("valid envelope rejected: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("invalid envelope accepted")
	}
	if !reflect.DeepEqual(envelope, SecurityEventV2{}) {
		t.Fatal("invalid envelope returned partial output")
	}
}

func testEnvelopeBrowser(metadata *EventMetadataV2) *BrowserContext {
	if metadata.BrowserContext == nil {
		metadata.BrowserContext = &BrowserContext{}
	}
	return metadata.BrowserContext
}

func TestExhaustiveSecurityEventV2StringBoundaries(t *testing.T) {
	contracts := []envelopeStringBoundaryContract{
		{name: "correlation.request_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.RequestID = v }},
		{name: "correlation.session_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.SessionID = v }},
		{name: "correlation.conversation_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.ConversationID = v }},
		{name: "correlation.turn_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.TurnID = v }},
		{name: "correlation.attempt_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.AttemptID = v }},
		{name: "correlation.artifact_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.ArtifactID = v }},
		{name: "correlation.analysis_id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Correlation.AnalysisID = v }},
		{name: "producer.id", maximum: 128, required: true, set: func(m *EventMetadataV2, v string) { m.Producer.ID = v }},
		{name: "producer.version", maximum: 64, required: true, set: func(m *EventMetadataV2, v string) { m.Producer.Version = v }},
		{name: "producer.contract_version", maximum: 64, required: true, set: func(m *EventMetadataV2, v string) { m.Producer.ContractVersion = v }},
		{name: "endpoint.hostname", maximum: 253, set: func(m *EventMetadataV2, v string) { m.EndpointContext.Hostname = v }},
		{name: "endpoint.os_name", maximum: 128, set: func(m *EventMetadataV2, v string) { m.EndpointContext.OS.Name = v }},
		{name: "endpoint.os_version", maximum: 128, set: func(m *EventMetadataV2, v string) { m.EndpointContext.OS.Version = v }},
		{name: "endpoint.agent_version", maximum: 64, set: func(m *EventMetadataV2, v string) { m.EndpointContext.AgentVersion = v }},
		{name: "endpoint.user", maximum: 256, set: func(m *EventMetadataV2, v string) { m.EndpointContext.User = v }},
		{name: "endpoint.identity_source", maximum: 64, set: func(m *EventMetadataV2, v string) { m.EndpointContext.IdentitySource = v }},
		{name: "browser.family", maximum: 64, set: func(m *EventMetadataV2, v string) { testEnvelopeBrowser(m).Family = v }},
		{name: "browser.version", maximum: 64, set: func(m *EventMetadataV2, v string) { testEnvelopeBrowser(m).Version = v }},
		{name: "browser.extension_id", maximum: 64, set: func(m *EventMetadataV2, v string) { testEnvelopeBrowser(m).ExtensionID = v }},
		{name: "browser.extension_version", maximum: 64, set: func(m *EventMetadataV2, v string) { testEnvelopeBrowser(m).ExtensionVersion = v }},
		{name: "browser.observation_id", maximum: 128, set: func(m *EventMetadataV2, v string) { testEnvelopeBrowser(m).ObservationID = v }},
		{name: "content.language", maximum: 16, set: func(m *EventMetadataV2, v string) { m.Content.Language = v }},
		{name: "redaction.category", maximum: 64, set: func(m *EventMetadataV2, v string) {
			m.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: []string{v}}
		}},
		{name: "analysis.id", maximum: 128, set: func(m *EventMetadataV2, v string) { m.Analysis.AnalysisIDs = []string{v} }},
		{name: "field_meta.source", maximum: 128, set: func(m *EventMetadataV2, v string) {
			availability := m.FieldMeta["decision.findings"]
			availability.Source = v
			m.FieldMeta["decision.findings"] = availability
		}},
		{name: "field_meta.analysis_id", maximum: 128, set: func(m *EventMetadataV2, v string) {
			availability := m.FieldMeta["decision.findings"]
			availability.AnalysisID = v
			m.FieldMeta["decision.findings"] = availability
		}},
		{name: "field_meta.reason", maximum: 64, required: true, set: func(m *EventMetadataV2, v string) {
			availability := m.FieldMeta["decision.findings"]
			availability.Reason = v
			m.FieldMeta["decision.findings"] = availability
		}},
		{name: "retention.policy_class", maximum: 64, set: func(m *EventMetadataV2, v string) {
			m.Retention = &EventRetention{PolicyClass: v}
		}},
	}
	for _, contract := range contracts {
		tests := []struct {
			name      string
			value     string
			wantValid bool
		}{
			{name: "maximum", value: strings.Repeat("x", contract.maximum), wantValid: true},
			{name: "over_maximum", value: strings.Repeat("x", contract.maximum+1), wantValid: false},
			{name: "empty", value: "", wantValid: !contract.required},
		}
		for _, test := range tests {
			t.Run(contract.name+"/"+test.name, func(t *testing.T) {
				event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
				contract.set(&metadata, test.value)
				checkEnvelopeValidationOutcome(t, event, metadata, test.wantValid)
			})
		}
	}
}

func envelopeTestValues(prefix string, count int) []string {
	values := make([]string, count)
	for index := range values {
		values[index] = fmt.Sprintf("%s-%03d", prefix, index)
	}
	return values
}

func TestExhaustiveSecurityEventV2CollectionAndDuplicateBoundaries(t *testing.T) {
	tests := []struct {
		name      string
		wantValid bool
		mutate    func(*EventMetadataV2)
	}{
		{name: "redaction categories maximum", wantValid: true, mutate: func(m *EventMetadataV2) {
			m.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: envelopeTestValues("category", 64)}
		}},
		{name: "redaction categories over maximum", mutate: func(m *EventMetadataV2) {
			m.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: envelopeTestValues("category", 65)}
		}},
		{name: "redaction categories unique", wantValid: true, mutate: func(m *EventMetadataV2) {
			m.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: []string{"pii", "credentials"}}
		}},
		{name: "redaction categories duplicate", mutate: func(m *EventMetadataV2) {
			m.Content.Redaction = &ContentRedaction{Status: "pipelock", Categories: []string{"pii", "pii"}}
		}},
		{name: "analysis ids maximum", wantValid: true, mutate: func(m *EventMetadataV2) {
			m.Analysis.AnalysisIDs = envelopeTestValues("analysis", 16)
		}},
		{name: "analysis ids over maximum", mutate: func(m *EventMetadataV2) {
			m.Analysis.AnalysisIDs = envelopeTestValues("analysis", 17)
		}},
		{name: "analysis ids unique", wantValid: true, mutate: func(m *EventMetadataV2) {
			m.Analysis.AnalysisIDs = []string{"analysis-a", "analysis-b"}
		}},
		{name: "analysis ids duplicate", mutate: func(m *EventMetadataV2) {
			m.Analysis.AnalysisIDs = []string{"analysis-a", "analysis-a"}
		}},
		{name: "field meta maximum", wantValid: true, mutate: func(m *EventMetadataV2) {
			m.FieldMeta = make(map[string]FieldAvailability, 100)
			for _, field := range envelopeTestValues("field", 100) {
				m.FieldMeta[field] = FieldAvailability{State: "present"}
			}
		}},
		{name: "field meta over maximum", mutate: func(m *EventMetadataV2) {
			m.FieldMeta = make(map[string]FieldAvailability, 101)
			for _, field := range envelopeTestValues("field", 101) {
				m.FieldMeta[field] = FieldAvailability{State: "present"}
			}
		}},
		{name: "field meta empty", mutate: func(m *EventMetadataV2) {
			m.FieldMeta = map[string]FieldAvailability{}
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			test.mutate(&metadata)
			checkEnvelopeValidationOutcome(t, event, metadata, test.wantValid)
		})
	}
}

func TestExhaustiveSecurityEventV2EnumMembership(t *testing.T) {
	for _, producerType := range []string{"agent", "browser_sensor", "gateway", "firewall", "management", "reviewer"} {
		t.Run("producer/"+producerType, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			metadata.Producer.Type = producerType
			checkEnvelopeValidationOutcome(t, event, metadata, true)
		})
	}
	for _, errorClass := range []string{"", "timeout", "unavailable", "invalid_response", "over_budget", "cancelled"} {
		name := errorClass
		if name == "" {
			name = "empty"
		}
		t.Run("analysis_error/"+name, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			metadata.Analysis.ErrorClass = errorClass
			checkEnvelopeValidationOutcome(t, event, metadata, true)
		})
	}
	for _, status := range []string{"not_applied", "pipelock", "presidio", "pipelock+presidio"} {
		t.Run("redaction/"+status, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			metadata.Content.Redaction = &ContentRedaction{Status: status, Categories: []string{"pii"}}
			checkEnvelopeValidationOutcome(t, event, metadata, true)
		})
	}
}

func TestExhaustiveSecurityEventV2NumericAndVersionBoundaries(t *testing.T) {
	tests := []struct {
		name      string
		wantValid bool
		mutate    func(*Event, *EventMetadataV2)
	}{
		{name: "negative publication revision", mutate: func(_ *Event, m *EventMetadataV2) { m.Correlation.PublicationRevision = -1 }},
		{name: "zero publication revision", wantValid: true, mutate: func(_ *Event, m *EventMetadataV2) { m.Correlation.PublicationRevision = 0 }},
		{name: "negative confidence", mutate: func(e *Event, _ *EventMetadataV2) { e.Decision.Attribution.Confidence = -0.01 }},
		{name: "zero confidence", wantValid: true, mutate: func(e *Event, _ *EventMetadataV2) { e.Decision.Attribution.Confidence = 0 }},
		{name: "confidence maximum", wantValid: true, mutate: func(e *Event, _ *EventMetadataV2) { e.Decision.Attribution.Confidence = 1 }},
		{name: "confidence over maximum", mutate: func(e *Event, _ *EventMetadataV2) { e.Decision.Attribution.Confidence = 1.01 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			event, metadata := validEnvelopeEvent(), validEnvelopeMetadata()
			test.mutate(&event, &metadata)
			checkEnvelopeValidationOutcome(t, event, metadata, test.wantValid)
		})
	}
	envelope, err := NewSecurityEventV2(validEnvelopeEvent(), validEnvelopeMetadata())
	if err != nil {
		t.Fatal(err)
	}
	if envelope.FieldMetaVersion != 1 {
		t.Fatalf("field metadata version changed: %d", envelope.FieldMetaVersion)
	}
}
