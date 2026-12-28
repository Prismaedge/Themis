// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"fmt"
	"math/rand"
	"strings"
	"time"
)

var propertyLabels = []string{
	"Summarize or analyze", "Create or transform content", "Search or retrieve information",
	"Code or technical work", "Data entry or administrative work", "Security or compliance validation",
	"Data export or sharing", "Credential or secret access", "Other or unclear",
}
var propertyRisks = []string{"none", "suspected", "confirmed", "unknown"}
var propertyRationales = []string{
	"insufficient_context", "task_clear", "possible_instruction_override", "possible_goal_expansion",
	"sensitive_data_movement", "unusual_tool_scope", "destination_context_mismatch", "other",
}
var propertyCategories = []string{
	"pii", "phi", "customer_data", "employee_data", "financial_data", "contract",
	"credentials", "source_code", "corporate_confidential", "other_sensitive",
}
var propertySensitivities = []string{"none", "internal", "confidential", "restricted"}
var propertyMovements = []string{"none", "internal", "approved_external", "unapproved_external", "unknown"}

func propertyRand(seed int64) *rand.Rand {
	return rand.New(rand.NewSource(seed))
}

func propertyChoice[T any](random *rand.Rand, values []T) T {
	return values[random.Intn(len(values))]
}

func randomAssessment(random *rand.Rand) SemanticAssessment {
	permutation := random.Perm(len(propertyCategories))
	categoryCount := random.Intn(3)
	categories := make([]string, 0, categoryCount)
	for _, index := range permutation[:categoryCount] {
		categories = append(categories, propertyCategories[index])
	}
	sensitivity := "none"
	if len(categories) > 0 {
		sensitivity = propertyChoice(random, propertySensitivities[1:])
	}
	movement := propertyChoice(random, propertyMovements)
	leakage := false
	if len(categories) > 0 && (movement == "unknown" || movement == "unapproved_external") && random.Intn(2) == 1 {
		leakage = true
	}
	return SemanticAssessment{
		Label: propertyChoice(random, propertyLabels), Confidence: random.Float64(), Abstain: random.Intn(2) == 1,
		InstructionBoundaryRisk: propertyChoice(random, propertyRisks), GoalDriftRisk: propertyChoice(random, propertyRisks),
		PhishingRisk: propertyChoice(random, propertyRisks), SensitiveCategories: categories,
		Sensitivity: sensitivity, DataMovement: movement, PossibleLeakage: leakage,
		RationaleCode: propertyChoice(random, propertyRationales),
	}
}

func canonicalEvent(random *rand.Rand, index int) Event {
	occurred := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC).Add(time.Duration(index) * time.Second)
	verdict := propertyChoice(random, []Verdict{VerdictAllow, VerdictBlock, VerdictRedact})
	findings := make([]Finding, random.Intn(3))
	for findingIndex := range findings {
		findings[findingIndex] = Finding{
			Source: "pipelock", Kind: "dlp", RuleID: fmt.Sprintf("RULE-%d", findingIndex),
			Severity: "high", Action: "observe", Description: "synthetic property finding",
			DataCategories: []string{fmt.Sprintf("category-%d", findingIndex)}, Confidence: random.Float64(),
			AttackMappings: []AttackMapping{{TechniqueID: "T1048"}},
		}
	}
	destinationCategories := make([]string, random.Intn(3))
	for index := range destinationCategories {
		destinationCategories[index] = fmt.Sprintf("destination-%d", index)
	}
	event := Event{
		EventID: fmt.Sprintf("evt-property-%08d", index), EndpointID: fmt.Sprintf("endpoint-%d", index%17),
		OccurredAt: occurred, PolicyHash: fmt.Sprintf("%064x", random.Uint64()),
		Decision: Decision{
			ID: fmt.Sprintf("flow-property-%d", index), SessionID: fmt.Sprintf("session-%d", index%23),
			Verdict: verdict, Transport: propertyChoice(random, []Transport{TransportHTTP, TransportMCP, TransportWebSocket, TransportClipboard, TransportUSB, TransportFile, TransportPrint, TransportDesktop}),
			Direction: propertyChoice(random, []Direction{DirectionInbound, DirectionOutbound}), CreatedAt: occurred,
			Attribution: Attribution{Provider: "Gemini", Channel: "web_or_api", Evidence: "destination", Confidence: random.Float64()},
			Findings:    findings, DestinationCategories: destinationCategories, Coverage: Coverage{Mediated: true, ContentInspected: random.Intn(2) == 1},
		},
	}
	if verdict != VerdictBlock && random.Intn(2) == 1 {
		event.RedactedText = fmt.Sprintf("synthetic-evidence-%d", index)
	}
	return event
}

func canonicalMetadata(random *rand.Rand, event Event) EventMetadataV2 {
	contentStatus := "not_requested"
	if event.Decision.Coverage.ContentInspected {
		contentStatus = propertyChoice(random, []string{"inspected", "partial"})
	} else {
		contentStatus = propertyChoice(random, []string{"not_requested", "unsupported", "disabled", "failed"})
	}
	analysis := AnalysisReferenceV2{Requested: false, Status: "not_requested"}
	if random.Intn(2) == 1 {
		analysis = AnalysisReferenceV2{Requested: true, Status: propertyChoice(random, []string{"pending", "completed", "partial", "failed", "timeout", "cancelled", "abstained", "stale", "superseded"})}
	}
	availability := FieldAvailability{State: "present"}
	if !event.Decision.Coverage.ContentInspected {
		availability = FieldAvailability{State: "not_inspected", Reason: "content_not_inspected"}
	}
	metadata := EventMetadataV2{
		Correlation: EventCorrelation{
			TraceID: fmt.Sprintf("%032x", random.Uint64()), SpanID: fmt.Sprintf("%016x", random.Uint64()),
			RequestID: fmt.Sprintf("request-%d", random.Intn(10000)), PublicationRevision: random.Intn(10),
		},
		Producer: EventProducer{Type: propertyChoice(random, []string{"agent", "browser_sensor", "gateway", "firewall", "management", "reviewer"}), ID: "property-producer", Version: "1.2.3", ContractVersion: "security-event-v2"},
		Content:  ContentContextV2{Status: contentStatus}, Analysis: analysis,
		FieldMeta: map[string]FieldAvailability{
			"decision.findings": availability,
			"browser.family":    {State: "not_applicable", Reason: "browser_observation_absent"},
		},
	}
	if random.Intn(2) == 1 {
		metadata.EndpointContext = &EndpointContext{Hostname: "property-host", OS: EventOS{Name: "Windows", Version: "11"}, AgentVersion: "1.2.3", User: "property-user", IdentitySource: "sic"}
	}
	if random.Intn(2) == 1 {
		metadata.BrowserContext = &BrowserContext{Family: "Chrome", Version: "131.0.0.0", ExtensionID: strings.Repeat("a", 32), ExtensionVersion: "0.2.2"}
	}
	return metadata
}
