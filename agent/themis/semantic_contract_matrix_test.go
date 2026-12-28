// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"
)

func semanticContractEvidence(t *testing.T, flow Flow, attribution Attribution, maxRunes int) map[string]any {
	t.Helper()
	encoded, err := semanticEvidence(flow, attribution, maxRunes)
	if err != nil {
		t.Fatal(err)
	}
	var evidence map[string]any
	if err := json.Unmarshal(encoded, &evidence); err != nil {
		t.Fatal(err)
	}
	return evidence
}

func TestContractSemanticEvidenceStringLimits(t *testing.T) {
	findingValue := func(field string) func(map[string]any) string {
		return func(evidence map[string]any) string {
			findings := evidence["existing_findings"].([]any)
			return findings[0].(map[string]any)[field].(string)
		}
	}
	attributionValue := func(field string) func(map[string]any) string {
		return func(evidence map[string]any) string {
			return evidence["attribution"].(map[string]any)[field].(string)
		}
	}
	tests := []struct {
		name string
		max  int
		set  func(*Flow, *Attribution, string)
		get  func(map[string]any) string
	}{
		{name: "host", max: 255, set: func(f *Flow, _ *Attribution, v string) { f.Host = v }, get: func(e map[string]any) string { return e["host"].(string) }},
		{name: "tool_method", max: 128, set: func(f *Flow, _ *Attribution, v string) { f.ToolMethod = v }, get: func(e map[string]any) string { return e["tool_method"].(string) }},
		{name: "flow.service_name", max: 160, set: func(f *Flow, _ *Attribution, v string) { f.ServiceName = v }, get: func(e map[string]any) string { return e["service_name"].(string) }},
		{name: "policy_hash", max: 160, set: func(f *Flow, _ *Attribution, v string) { f.PolicyHash = v }, get: func(e map[string]any) string { return e["policy_hash"].(string) }},
		{name: "attribution.provider", max: 100, set: func(_ *Flow, a *Attribution, v string) { a.Provider = v }, get: attributionValue("provider")},
		{name: "attribution.channel", max: 80, set: func(_ *Flow, a *Attribution, v string) { a.Channel = v }, get: attributionValue("channel")},
		{name: "attribution.service_name", max: 160, set: func(_ *Flow, a *Attribution, v string) { a.ServiceName = v }, get: attributionValue("service_name")},
		{name: "finding.source", max: 64, set: func(f *Flow, _ *Attribution, v string) { f.EvidenceFindings = []Finding{{Source: v}} }, get: findingValue("source")},
		{name: "finding.kind", max: 80, set: func(f *Flow, _ *Attribution, v string) { f.EvidenceFindings = []Finding{{Kind: v}} }, get: findingValue("kind")},
		{name: "finding.rule_id", max: 160, set: func(f *Flow, _ *Attribution, v string) { f.EvidenceFindings = []Finding{{RuleID: v}} }, get: findingValue("rule_id")},
		{name: "finding.severity", max: 24, set: func(f *Flow, _ *Attribution, v string) { f.EvidenceFindings = []Finding{{Severity: v}} }, get: findingValue("severity")},
		{name: "finding.action", max: 24, set: func(f *Flow, _ *Attribution, v string) { f.EvidenceFindings = []Finding{{Action: v}} }, get: findingValue("action")},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			flow := Flow{}
			attribution := Attribution{}
			test.set(&flow, &attribution, strings.Repeat("x", test.max+1))
			evidence := semanticContractEvidence(t, flow, attribution, 100)
			if got, want := test.get(evidence), strings.Repeat("x", test.max); got != want {
				t.Fatalf("field length/value = %d/%q, want %d/%q", utf8.RuneCountInString(got), got, test.max, want)
			}
		})
	}
}

func TestContractSemanticEvidenceContentAndDefaultBounds(t *testing.T) {
	if defaultSemanticContentRunes != 6000 {
		t.Fatalf("default semantic content bound = %d", defaultSemanticContentRunes)
	}
	if maxSemanticResponse != 1<<20 {
		t.Fatalf("maximum semantic response = %d", maxSemanticResponse)
	}
	for _, maxRunes := range []int{-1, 0, 1} {
		t.Run(fmt.Sprintf("max_runes_%d", maxRunes), func(t *testing.T) {
			evidence := semanticContractEvidence(t, Flow{Text: strings.Repeat("x", 6001)}, Attribution{}, maxRunes)
			expected := maxRunes
			if expected <= 0 {
				expected = 6000
			}
			content := evidence["redacted_content"].(string)
			if utf8.RuneCountInString(content) != expected || evidence["content_truncated"] != true {
				t.Fatalf("content length/truncation = %d/%v, want %d/true", utf8.RuneCountInString(content), evidence["content_truncated"], expected)
			}
		})
	}
	evidence := semanticContractEvidence(t, Flow{Text: "short"}, Attribution{}, 100)
	if evidence["redacted_content"] != "short" || evidence["content_truncated"] != false {
		t.Fatalf("untruncated content changed: %v", evidence)
	}
}

func TestContractSemanticEvidenceConversationTurnBounds(t *testing.T) {
	for _, test := range []struct {
		name             string
		outbound         string
		inbound          string
		wantOutTruncated bool
		wantInTruncated  bool
		wantOutLength    int
		wantInLength     int
	}{
		{name: "exact", outbound: "ooo", inbound: "iiiiii", wantOutLength: 3, wantInLength: 6},
		{name: "over", outbound: "oooo", inbound: "iiiiiii", wantOutTruncated: true, wantInTruncated: true, wantOutLength: 3, wantInLength: 6},
	} {
		t.Run(test.name, func(t *testing.T) {
			flow := Flow{Text: "top-level content must be omitted", Turn: &ConversationTurn{OutboundText: test.outbound, InboundText: test.inbound, Complete: true}}
			evidence := semanticContractEvidence(t, flow, Attribution{}, 9)
			turn := evidence["conversation_turn"].(map[string]any)
			outbound := turn["outbound_text"].(string)
			inbound := turn["inbound_text"].(string)
			if utf8.RuneCountInString(outbound) != test.wantOutLength || utf8.RuneCountInString(inbound) != test.wantInLength {
				t.Fatalf("turn lengths = %d/%d, want %d/%d", utf8.RuneCountInString(outbound), utf8.RuneCountInString(inbound), test.wantOutLength, test.wantInLength)
			}
			if turn["outbound_truncated"] != test.wantOutTruncated || turn["inbound_truncated"] != test.wantInTruncated {
				t.Fatalf("turn truncation = %v/%v, want %v/%v", turn["outbound_truncated"], turn["inbound_truncated"], test.wantOutTruncated, test.wantInTruncated)
			}
			if _, exists := evidence["redacted_content"]; exists {
				t.Fatal("conversation turn retained top-level redacted content")
			}
			if _, exists := evidence["content_truncated"]; exists {
				t.Fatal("conversation turn retained top-level truncation state")
			}
		})
	}
}

func TestContractSemanticEvidenceCollectionBounds(t *testing.T) {
	findings := make([]Finding, 33)
	for index := range findings {
		findings[index] = Finding{Source: "synthetic", RuleID: fmt.Sprintf("RULE-%d", index)}
	}
	evidence := semanticContractEvidence(t, Flow{EvidenceFindings: findings}, Attribution{}, 100)
	if got := len(evidence["existing_findings"].([]any)); got != 32 {
		t.Fatalf("finding count = %d, want 32", got)
	}
	mappings := make([]AttackMapping, 9)
	for index := range mappings {
		mappings[index].TechniqueID = fmt.Sprintf("T%04d", 1000+index)
	}
	evidence = semanticContractEvidence(t, Flow{EvidenceFindings: []Finding{{AttackMappings: mappings}}}, Attribution{}, 100)
	techniques := evidence["existing_findings"].([]any)[0].(map[string]any)["techniques"].([]any)
	if len(techniques) != 8 {
		t.Fatalf("technique count = %d, want 8", len(techniques))
	}
}

func TestContractSemanticResponseSchemaAndUnknownFields(t *testing.T) {
	schema := semanticResponseSchema()
	if schema["additionalProperties"] != false {
		t.Fatalf("additionalProperties = %v", schema["additionalProperties"])
	}
	properties := schema["properties"].(map[string]any)
	confidence := properties["confidence"].(map[string]any)
	if confidence["minimum"] != 0 || confidence["maximum"] != 1 {
		t.Fatalf("confidence bounds = %v/%v", confidence["minimum"], confidence["maximum"])
	}
	categories := properties["sensitive_categories"].(map[string]any)
	if categories["uniqueItems"] != true || categories["maxItems"] != 10 {
		t.Fatalf("sensitive category constraints = %v", categories)
	}
	var assessment map[string]any
	if err := json.Unmarshal([]byte(propertyValidAssessmentContent(t)), &assessment); err != nil {
		t.Fatal(err)
	}
	assessment["unexpected_contract_field"] = "synthetic"
	encoded, err := json.Marshal(assessment)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := semanticEvaluationFromContent(string(encoded), "contract-model", DefaultSemanticSettings()); err == nil {
		t.Fatal("semantic assessment with an unknown field was accepted")
	}
}
