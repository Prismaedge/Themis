// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"regexp"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/capture"
)

var attackTechniqueID = regexp.MustCompile(`^T[0-9]{4}(?:\.[0-9]{3})?$`)

func attackMappings(id, origin string) []AttackMapping {
	if !attackTechniqueID.MatchString(id) {
		return nil
	}
	return []AttackMapping{{Framework: "mitre_attack", TechniqueID: id, MappingOrigin: origin}}
}

func captureAttackMappings(finding capture.Finding) []AttackMapping {
	if finding.Kind == capture.KindChainDetection {
		return attackMappings(audit.TechniqueForChainPattern(finding.Chain), "pipelock_scanner_map")
	}
	label := ""
	switch finding.Kind {
	case capture.KindDLP:
		label = finding.PatternName
		if audit.TechniqueForScanner(label) == "" {
			label = "dlp"
		}
	case capture.KindURL:
		label = finding.PatternName
	case capture.KindContentEntropy:
		label = "body_entropy"
	case capture.KindAddressProtection:
		label = "ssrf"
	case capture.KindInjection:
		label = "response_scan"
	case capture.KindRedirect:
		label = "redirect"
	case capture.KindCEE:
		label = "dlp"
	case capture.KindToolPoison, capture.KindToolDrift:
		label = "mcp_tool_scanning"
	case capture.KindToolPolicy:
		label = "policy"
	default:
		return nil
	}
	return attackMappings(audit.TechniqueForScanner(label), "pipelock_scanner_map")
}

// externalAttackMappings preserves only valid ATT&CK identifiers and replaces
// untrusted provenance. A semantic analyzer can propose mappings, but cannot
// mark them as curated native Pipelock mappings or inject display metadata.
func externalAttackMappings(values []AttackMapping, origin string) []AttackMapping {
	var result []AttackMapping
	seen := make(map[string]bool)
	for _, value := range values {
		if value.Framework != "" && value.Framework != "mitre_attack" {
			continue
		}
		if seen[value.TechniqueID] {
			continue
		}
		mappings := attackMappings(value.TechniqueID, origin)
		if len(mappings) == 0 {
			continue
		}
		if value.MappingConfidence > 0 && value.MappingConfidence <= 1 {
			mappings[0].MappingConfidence = value.MappingConfidence
		}
		result = append(result, mappings...)
		seen[value.TechniqueID] = true
		if len(result) == 8 {
			break
		}
	}
	return result
}
