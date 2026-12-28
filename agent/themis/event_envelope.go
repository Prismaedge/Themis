// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const SecurityEventSchemaV2 = "themis.security_event.v2"

var (
	envelopeEventIDPattern  = regexp.MustCompile(`^evt-[A-Za-z0-9-]{8,64}$`)
	envelopeEndpointPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
	envelopePolicyPattern   = regexp.MustCompile(`^(sha256:)?[a-f0-9]{64}$`)
	envelopeFieldPattern    = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,127}$`)
	envelopeTracePattern    = regexp.MustCompile(`^[a-f0-9]{32}$`)
	envelopeSpanPattern     = regexp.MustCompile(`^[a-f0-9]{16}$`)
	envelopeSHA256Pattern   = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

type EventCorrelation struct {
	TraceID             string `json:"trace_id,omitempty"`
	SpanID              string `json:"span_id,omitempty"`
	RequestID           string `json:"request_id,omitempty"`
	SessionID           string `json:"session_id,omitempty"`
	ConversationID      string `json:"conversation_id,omitempty"`
	TurnID              string `json:"turn_id,omitempty"`
	AttemptID           string `json:"attempt_id,omitempty"`
	ArtifactID          string `json:"artifact_id,omitempty"`
	AnalysisID          string `json:"analysis_id,omitempty"`
	PublicationRevision int    `json:"publication_revision,omitempty"`
}

type EventProducer struct {
	Type            string `json:"type"`
	ID              string `json:"id"`
	Version         string `json:"version"`
	ContractVersion string `json:"contract_version"`
}

type EventOS struct {
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
}

type EndpointContext struct {
	Hostname       string  `json:"hostname,omitempty"`
	OS             EventOS `json:"os,omitempty"`
	AgentVersion   string  `json:"agent_version,omitempty"`
	User           string  `json:"user,omitempty"`
	IdentitySource string  `json:"identity_source,omitempty"`
}

type BrowserContext struct {
	Family           string `json:"family,omitempty"`
	Version          string `json:"version,omitempty"`
	ExtensionID      string `json:"extension_id,omitempty"`
	ExtensionVersion string `json:"extension_version,omitempty"`
	ObservationID    string `json:"observation_id,omitempty"`
}

type ContentRedaction struct {
	Status     string   `json:"status"`
	Categories []string `json:"categories"`
}

type ContentContextV2 struct {
	Status        string            `json:"status"`
	Language      string            `json:"language,omitempty"`
	Truncated     bool              `json:"truncated,omitempty"`
	ContentSHA256 string            `json:"content_sha256,omitempty"`
	TurnComplete  bool              `json:"turn_complete,omitempty"`
	Redaction     *ContentRedaction `json:"redaction,omitempty"`
}

type AnalysisReferenceV2 struct {
	Requested         bool       `json:"requested"`
	Status            string     `json:"status"`
	AnalysisIDs       []string   `json:"analysis_ids,omitempty"`
	LatestEvaluatedAt *time.Time `json:"latest_evaluated_at,omitempty"`
	ErrorClass        string     `json:"error_class,omitempty"`
}

type FieldAvailability struct {
	State      string     `json:"state"`
	Reason     string     `json:"reason,omitempty"`
	Source     string     `json:"source,omitempty"`
	ObservedAt *time.Time `json:"observed_at,omitempty"`
	AnalysisID string     `json:"analysis_id,omitempty"`
}

type EventRetention struct {
	MetadataExpiresAt *time.Time `json:"metadata_expires_at,omitempty"`
	EvidenceExpiresAt *time.Time `json:"evidence_expires_at,omitempty"`
	ContentDeletedAt  *time.Time `json:"content_deleted_at,omitempty"`
	PolicyClass       string     `json:"policy_class,omitempty"`
}

type EventMetadataV2 struct {
	IngestedAt      *time.Time
	Correlation     EventCorrelation
	Producer        EventProducer
	EndpointContext *EndpointContext
	BrowserContext  *BrowserContext
	Content         ContentContextV2
	Analysis        AnalysisReferenceV2
	FieldMeta       map[string]FieldAvailability
	Retention       *EventRetention
}

type SecurityEventV2 struct {
	SchemaVersion    string                       `json:"schema_version"`
	EventID          string                       `json:"event_id"`
	EndpointID       string                       `json:"endpoint_id"`
	EndpointUser     string                       `json:"endpoint_user,omitempty"`
	OccurredAt       time.Time                    `json:"occurred_at"`
	IngestedAt       *time.Time                   `json:"ingested_at,omitempty"`
	PolicyHash       string                       `json:"policy_hash"`
	RedactedText     string                       `json:"redacted_text,omitempty"`
	Decision         Decision                     `json:"decision"`
	Correlation      EventCorrelation             `json:"correlation"`
	Producer         EventProducer                `json:"producer"`
	EndpointContext  *EndpointContext             `json:"endpoint_context,omitempty"`
	BrowserContext   *BrowserContext              `json:"browser_context,omitempty"`
	Content          ContentContextV2             `json:"content_context"`
	Analysis         AnalysisReferenceV2          `json:"analysis"`
	FieldMetaVersion int                          `json:"field_meta_version"`
	FieldMeta        map[string]FieldAvailability `json:"field_meta"`
	Retention        *EventRetention              `json:"retention,omitempty"`
}

func validEnvelopeText(value string, maximum int, required bool) bool {
	if required && strings.TrimSpace(value) == "" {
		return false
	}
	return utf8.RuneCountInString(value) <= maximum && !strings.ContainsAny(value, "\x00\r\n")
}

func envelopeProblem(field string) error {
	return fmt.Errorf("invalid security event v2 envelope: %s", field)
}

func cloneTimePointer(input *time.Time) *time.Time {
	if input == nil {
		return nil
	}
	copy := *input
	return &copy
}

func cloneFinding(input Finding) Finding {
	output := input
	output.DataCategories = slices.Clone(input.DataCategories)
	output.AttackMappings = slices.Clone(input.AttackMappings)
	if input.Attachment != nil {
		copy := *input.Attachment
		copy.SensitiveColumns = slices.Clone(input.Attachment.SensitiveColumns)
		for index, column := range input.Attachment.SensitiveColumns {
			copy.SensitiveColumns[index].Categories = slices.Clone(column.Categories)
			if column.PatternMatches != nil {
				patterns := make(map[string]int, len(column.PatternMatches))
				for pattern, count := range column.PatternMatches {
					patterns[pattern] = count
				}
				copy.SensitiveColumns[index].PatternMatches = patterns
			}
		}
		output.Attachment = &copy
	}
	return output
}

func cloneActivity(input *Activity) *Activity {
	if input == nil {
		return nil
	}
	copy := *input
	if input.Artifact != nil {
		artifact := *input.Artifact
		copy.Artifact = &artifact
	}
	if input.Behavior != nil {
		behavior := *input.Behavior
		behavior.ReasonCodes = slices.Clone(input.Behavior.ReasonCodes)
		copy.Behavior = &behavior
	}
	if input.Inspection != nil {
		inspection := *input.Inspection
		copy.Inspection = &inspection
	}
	return &copy
}

func cloneDecision(input Decision) Decision {
	output := input
	output.Findings = slices.Clone(input.Findings)
	for index, finding := range input.Findings {
		output.Findings[index] = cloneFinding(finding)
	}
	output.DestinationCategories = slices.Clone(input.DestinationCategories)
	output.DeliveryErrors = slices.Clone(input.DeliveryErrors)
	output.redactions = slices.Clone(input.redactions)
	if input.BrowserEvidence != nil {
		copy := *input.BrowserEvidence
		output.BrowserEvidence = &copy
	}
	if input.Intent != nil {
		copy := *input.Intent
		output.Intent = &copy
	}
	if input.Sensor != nil {
		copy := *input.Sensor
		output.Sensor = &copy
	}
	if input.PolicyOverride != nil {
		copy := *input.PolicyOverride
		output.PolicyOverride = &copy
	}
	output.Activity = cloneActivity(input.Activity)
	return output
}

func cloneMetadata(input EventMetadataV2) EventMetadataV2 {
	output := input
	output.IngestedAt = cloneTimePointer(input.IngestedAt)
	output.Analysis.AnalysisIDs = slices.Clone(input.Analysis.AnalysisIDs)
	output.Analysis.LatestEvaluatedAt = cloneTimePointer(input.Analysis.LatestEvaluatedAt)
	if input.EndpointContext != nil {
		copy := *input.EndpointContext
		output.EndpointContext = &copy
	}
	if input.BrowserContext != nil {
		copy := *input.BrowserContext
		output.BrowserContext = &copy
	}
	if input.Content.Redaction != nil {
		copy := *input.Content.Redaction
		copy.Categories = slices.Clone(input.Content.Redaction.Categories)
		output.Content.Redaction = &copy
	}
	if input.Retention != nil {
		copy := *input.Retention
		copy.MetadataExpiresAt = cloneTimePointer(input.Retention.MetadataExpiresAt)
		copy.EvidenceExpiresAt = cloneTimePointer(input.Retention.EvidenceExpiresAt)
		copy.ContentDeletedAt = cloneTimePointer(input.Retention.ContentDeletedAt)
		output.Retention = &copy
	}
	output.FieldMeta = make(map[string]FieldAvailability, len(input.FieldMeta))
	for key, value := range input.FieldMeta {
		value.ObservedAt = cloneTimePointer(value.ObservedAt)
		output.FieldMeta[key] = value
	}
	return output
}

func validateCorrelation(correlation EventCorrelation) error {
	for field, item := range map[string]struct {
		value string
		max   int
	}{
		"request_id": {correlation.RequestID, 128}, "session_id": {correlation.SessionID, 128},
		"conversation_id": {correlation.ConversationID, 128}, "turn_id": {correlation.TurnID, 128},
		"attempt_id": {correlation.AttemptID, 128}, "artifact_id": {correlation.ArtifactID, 128}, "analysis_id": {correlation.AnalysisID, 128},
	} {
		if !validEnvelopeText(item.value, item.max, false) {
			return envelopeProblem(field)
		}
	}
	if correlation.TraceID != "" && !envelopeTracePattern.MatchString(correlation.TraceID) {
		return envelopeProblem("trace_id")
	}
	if correlation.SpanID != "" && !envelopeSpanPattern.MatchString(correlation.SpanID) {
		return envelopeProblem("span_id")
	}
	if correlation.PublicationRevision < 0 {
		return envelopeProblem("publication_revision")
	}
	return nil
}

func validateMetadata(metadata EventMetadataV2, event Event) error {
	producerTypes := map[string]bool{"agent": true, "browser_sensor": true, "gateway": true, "firewall": true, "management": true, "reviewer": true}
	if !producerTypes[metadata.Producer.Type] || !validEnvelopeText(metadata.Producer.ID, 128, true) || !validEnvelopeText(metadata.Producer.Version, 64, true) || !validEnvelopeText(metadata.Producer.ContractVersion, 64, true) {
		return envelopeProblem("producer")
	}
	if metadata.EndpointContext != nil {
		context := metadata.EndpointContext
		if !validEnvelopeText(context.Hostname, 253, false) || !validEnvelopeText(context.OS.Name, 128, false) || !validEnvelopeText(context.OS.Version, 128, false) || !validEnvelopeText(context.AgentVersion, 64, false) || !validEnvelopeText(context.User, 256, false) || !validEnvelopeText(context.IdentitySource, 64, false) {
			return envelopeProblem("endpoint_context")
		}
	}
	if metadata.BrowserContext != nil {
		context := metadata.BrowserContext
		if !validEnvelopeText(context.Family, 64, false) || !validEnvelopeText(context.Version, 64, false) || !validEnvelopeText(context.ExtensionID, 64, false) || !validEnvelopeText(context.ExtensionVersion, 64, false) || !validEnvelopeText(context.ObservationID, 128, false) {
			return envelopeProblem("browser_context")
		}
	}
	contentStatuses := map[string]bool{"not_requested": true, "inspected": true, "partial": true, "unsupported": true, "disabled": true, "failed": true}
	if !contentStatuses[metadata.Content.Status] || !validEnvelopeText(metadata.Content.Language, 16, false) {
		return envelopeProblem("content_context")
	}
	if event.Decision.Coverage.ContentInspected {
		if metadata.Content.Status != "inspected" && metadata.Content.Status != "partial" {
			return envelopeProblem("content coverage mismatch")
		}
	} else if metadata.Content.Status == "inspected" || metadata.Content.Status == "partial" {
		return envelopeProblem("content coverage mismatch")
	}
	if metadata.Content.ContentSHA256 != "" && !envelopeSHA256Pattern.MatchString(metadata.Content.ContentSHA256) {
		return envelopeProblem("content_sha256")
	}
	if metadata.Content.Redaction != nil {
		redactionStatuses := map[string]bool{"not_applied": true, "pipelock": true, "presidio": true, "pipelock+presidio": true}
		if !redactionStatuses[metadata.Content.Redaction.Status] || metadata.Content.Redaction.Categories == nil || len(metadata.Content.Redaction.Categories) > 64 {
			return envelopeProblem("redaction")
		}
		seen := make(map[string]bool, len(metadata.Content.Redaction.Categories))
		for _, category := range metadata.Content.Redaction.Categories {
			if !validEnvelopeText(category, 64, false) || seen[category] {
				return envelopeProblem("redaction categories")
			}
			seen[category] = true
		}
	}
	analysisStatuses := map[string]bool{"not_requested": true, "pending": true, "completed": true, "partial": true, "failed": true, "timeout": true, "cancelled": true, "abstained": true, "stale": true, "superseded": true}
	if !analysisStatuses[metadata.Analysis.Status] || (!metadata.Analysis.Requested && metadata.Analysis.Status != "not_requested") || (metadata.Analysis.Requested && metadata.Analysis.Status == "not_requested") {
		return envelopeProblem("analysis")
	}
	if len(metadata.Analysis.AnalysisIDs) > 16 {
		return envelopeProblem("analysis_ids")
	}
	seenAnalysis := make(map[string]bool, len(metadata.Analysis.AnalysisIDs))
	for _, id := range metadata.Analysis.AnalysisIDs {
		if !validEnvelopeText(id, 128, false) || seenAnalysis[id] {
			return envelopeProblem("analysis_ids")
		}
		seenAnalysis[id] = true
	}
	errorClasses := map[string]bool{"": true, "timeout": true, "unavailable": true, "invalid_response": true, "over_budget": true, "cancelled": true}
	if !errorClasses[metadata.Analysis.ErrorClass] {
		return envelopeProblem("error_class")
	}
	availabilityStates := map[string]bool{"present": true, "observed_none": true, "not_applicable": true, "not_collected": true, "not_inspected": true, "disabled_by_policy": true, "redacted": true, "pending": true, "unavailable": true, "abstained": true, "stale": true, "conflict": true, "legacy_unavailable": true}
	if len(metadata.FieldMeta) == 0 || len(metadata.FieldMeta) > 100 {
		return envelopeProblem("field_meta")
	}
	for field, availability := range metadata.FieldMeta {
		if !envelopeFieldPattern.MatchString(field) || !availabilityStates[availability.State] || !validEnvelopeText(availability.Source, 128, false) || !validEnvelopeText(availability.AnalysisID, 128, false) {
			return envelopeProblem("field_meta")
		}
		if availability.State != "present" && !validEnvelopeText(availability.Reason, 64, true) {
			return envelopeProblem("field_meta reason")
		}
		if availability.State == "observed_none" && !event.Decision.Coverage.ContentInspected && (field == "decision.findings" || field == "data.types" || field == "data-types" || field == "detector") {
			return envelopeProblem("observed_none without inspection")
		}
	}
	if metadata.Retention != nil && !validEnvelopeText(metadata.Retention.PolicyClass, 64, false) {
		return envelopeProblem("retention")
	}
	return validateCorrelation(metadata.Correlation)
}

func NewSecurityEventV2(event Event, metadata EventMetadataV2) (SecurityEventV2, error) {
	if !envelopeEventIDPattern.MatchString(event.EventID) || !envelopeEndpointPattern.MatchString(event.EndpointID) || event.EndpointID == "" || event.OccurredAt.IsZero() || !envelopePolicyPattern.MatchString(event.PolicyHash) {
		return SecurityEventV2{}, envelopeProblem("base event")
	}
	if event.Decision.ID == "" || event.Decision.CreatedAt.IsZero() || (event.Decision.Verdict != VerdictAllow && event.Decision.Verdict != VerdictBlock && event.Decision.Verdict != VerdictRedact) || strings.TrimSpace(event.Decision.Attribution.Provider) == "" || strings.TrimSpace(event.Decision.Attribution.Channel) == "" || strings.TrimSpace(event.Decision.Attribution.Evidence) == "" || event.Decision.Attribution.Confidence < 0 || event.Decision.Attribution.Confidence > 1 || (event.Decision.Direction != DirectionInbound && event.Decision.Direction != DirectionOutbound) || strings.TrimSpace(string(event.Decision.Transport)) == "" {
		return SecurityEventV2{}, envelopeProblem("decision")
	}
	if err := validateMetadata(metadata, event); err != nil {
		return SecurityEventV2{}, err
	}
	metadata = cloneMetadata(metadata)
	decision := cloneDecision(event.Decision)
	if decision.Findings == nil {
		decision.Findings = []Finding{}
	}
	endpointUser := ""
	if metadata.EndpointContext != nil {
		endpointUser = metadata.EndpointContext.User
	}
	return SecurityEventV2{
		SchemaVersion: SecurityEventSchemaV2, EventID: event.EventID, EndpointID: event.EndpointID, EndpointUser: endpointUser,
		OccurredAt: event.OccurredAt, IngestedAt: metadata.IngestedAt, PolicyHash: event.PolicyHash, RedactedText: event.RedactedText,
		Decision: decision, Correlation: metadata.Correlation, Producer: metadata.Producer,
		EndpointContext: metadata.EndpointContext, BrowserContext: metadata.BrowserContext, Content: metadata.Content,
		Analysis: metadata.Analysis, FieldMetaVersion: 1, FieldMeta: metadata.FieldMeta, Retention: metadata.Retention,
	}, nil
}

func (event SecurityEventV2) ProjectV1() Event {
	return Event{
		EventID: event.EventID, EndpointID: event.EndpointID, OccurredAt: event.OccurredAt,
		Decision: cloneDecision(event.Decision), RedactedText: event.RedactedText, PolicyHash: event.PolicyHash,
	}
}
