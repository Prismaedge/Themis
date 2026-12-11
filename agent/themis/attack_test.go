// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestCaptureAttackMappingsUseCuratedScannerTechniques(t *testing.T) {
	tests := []struct {
		kind    string
		pattern string
		want    string
	}{
		{capture.KindDLP, "AWS Access ID", "T1048"},
		{capture.KindDLP, "ssrf", "T1046"},
		{capture.KindInjection, "Prompt Injection", "T1059"},
		{capture.KindToolPoison, "tool", "T1195.002"},
		{capture.KindContentEntropy, "body_entropy", "T1048"},
		{capture.KindContract, "policy", ""},
	}
	for _, test := range tests {
		mappings := captureAttackMappings(capture.Finding{Kind: test.kind, PatternName: test.pattern})
		if test.want == "" {
			if len(mappings) != 0 {
				t.Fatalf("%s unexpectedly mapped: %+v", test.kind, mappings)
			}
			continue
		}
		if len(mappings) != 1 || mappings[0].TechniqueID != test.want || mappings[0].MappingOrigin != "pipelock_scanner_map" {
			t.Fatalf("%s mapping = %+v, want %s", test.kind, mappings, test.want)
		}
	}
}

func TestExternalAttackMappingsCannotForgeCuratedProvenance(t *testing.T) {
	mappings := externalAttackMappings([]AttackMapping{
		{Framework: "mitre_attack", TechniqueID: "T1048", TechniqueName: "untrusted", MappingOrigin: "pipelock_scanner_map", MappingConfidence: 0.8},
		{Framework: "other", TechniqueID: "T1059"},
		{Framework: "mitre_attack", TechniqueID: "invalid"},
	}, "guardrail_inferred")
	if len(mappings) != 1 || mappings[0].TechniqueID != "T1048" || mappings[0].MappingOrigin != "guardrail_inferred" || mappings[0].TechniqueName != "" || mappings[0].MappingConfidence != 0.8 {
		t.Fatalf("external mappings = %+v", mappings)
	}
}
