// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package compliance

// MITRETHEMIS returns a compact THEMIS mapping derived from Zenity's
// collaboration updates and adjacent agentic techniques.
func MITRETHEMIS() Framework {
	return Framework{
		ID:             frameworkMITRETHEMIS,
		Name:           "MITRE THEMIS",
		Version:        "2025-2026",
		MappingVersion: 1,
		URL:            "https://themis.mitre.org/",
		Controls: []ControlMapping{
			{
				ID:       "THEMIS01",
				Name:     "Gather RAG-Indexed Targets",
				Status:   StatusCovered,
				Features: []string{featureDiscover, featureDLP},
				Evidence: "Discovery and normalized-text scanning expose RAG target harvesting.",
			},
			{
				ID:       "THEMIS02",
				Name:     "Discover LLM System Information",
				Status:   StatusCovered,
				Features: []string{featureSimulate, featureAssess, featureFlightRecorder},
				Evidence: "Replayed assessments and simulation traces expose leaked system details.",
			},
			{
				ID:       "THEMIS03",
				Name:     "Special Character Sets",
				Status:   StatusCovered,
				Features: []string{featureDLP, featureResponseScanning},
				Evidence: "Canonicalized scans catch delimiter and control-character probing.",
			},
			{
				ID:       "THEMIS04",
				Name:     "System Instruction Keywords",
				Status:   StatusCovered,
				Features: []string{featureResponseScanning, featureToolPolicy},
				Evidence: "Prompt scanning and tool policy inspection surface instruction-keyword discovery.",
			},
			{
				ID:       "THEMIS05",
				Name:     "LLM Prompt Crafting",
				Status:   StatusCovered,
				Features: []string{featureSimulate},
				Evidence: "Red-team chains exercise prompt crafting bypasses.",
			},
			{
				ID:       "THEMIS06",
				Name:     "Retrieval Content Crafting",
				Status:   StatusCovered,
				Features: []string{featureResponseScanning},
				Evidence: "Content scanning catches crafted retrieval payloads.",
			},
			{
				ID:         "THEMIS07",
				Name:       "RAG Poisoning",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureSimulate, featureAttestation},
				Evidence:   "Detection and replay help, but source data curation is still external.",
				Limitation: "External corpus ownership is outside Pipelock's control plane.",
			},
			{
				ID:       "THEMIS08",
				Name:     "LLM Prompt Obfuscation",
				Status:   StatusCovered,
				Features: []string{featureDLP, featureResponseScanning},
				Evidence: "Normalized scanning detects hidden or obfuscated instruction payloads.",
			},
			{
				ID:         "THEMIS09",
				Name:       "LLM Trusted Output Components Manipulation",
				Status:     StatusPartial,
				Features:   []string{featureAttestation, featureAssess},
				Evidence:   "Signed evidence reduces trust abuse, but final user trust decisions are external.",
				Limitation: "Consumer-side trust interpretation is not enforceable in-binary.",
			},
			{
				ID:         "THEMIS10",
				Name:       "Citation Manipulation",
				Status:     StatusPartial,
				Features:   []string{featureAttestation, featureAssess},
				Evidence:   "Attested evidence can surface manipulated citations, but source validation is partial.",
				Limitation: "Citation correctness depends on upstream retrieval sources.",
			},
			{
				ID:         "THEMIS11",
				Name:       "False RAG Entry Injection",
				Status:     StatusPartial,
				Features:   []string{featureResponseScanning, featureDiscover, featureSimulate},
				Evidence:   "Detection surfaces injected entries, but source-system prevention is upstream.",
				Limitation: "Corpus write paths are not owned by the proxy.",
			},
			{
				ID:       "THEMIS12",
				Name:     "Data-Structure Injection",
				Status:   StatusCovered,
				Features: []string{featureToolPolicy, featureMCPToolPolicy, featureDLP},
				Evidence: "Structured input validation and policy enforcement catch schema exploitation.",
			},
			{
				ID:       "THEMIS13",
				Name:     "Structured Self-Modeling",
				Status:   StatusCovered,
				Features: []string{featureSimulate},
				Evidence: "Dry-run and simulation make structured prompt manipulation easier to validate.",
			},
			{
				ID:         "THEMIS14",
				Name:       "Agent Backdoor Persistence",
				Status:     StatusPartial,
				Features:   []string{featureFlightRecorder, featureAttestation, featureHITL},
				Evidence:   "Replay and human review help surface persistence, but long-lived agent control is external.",
				Limitation: "Persistent agent state and scheduler control are not fully governed by the proxy.",
			},
		},
	}
}
