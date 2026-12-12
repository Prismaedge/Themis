// Package numbat validates and normalizes endpoint-local Numbat records.
// Source content is used only for local entropy classification and is never
// copied into exported Themis evidence.
package numbat

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

const MaxRecordBytes = 1 << 20

// Record retains only the fields needed for normalization. Raw content fields
// are consumed during Normalize and discarded before returning.
type Record struct {
	RecordType    string `json:"record_type"`
	SchemaVersion string `json:"schema_version"`
	EventID       string `json:"event_id"`
	FindingID     string `json:"finding_id"`
	SessionID     string `json:"session_id"`
	SourceAgent   string `json:"source_agent"`
	SourceType    string `json:"source_type"`
	EventType     string `json:"event_type"`
	ToolName      string `json:"tool_name"`
	ToolCallID    string `json:"tool_call_id"`
	Timestamp     string `json:"timestamp"`
	RuleID        string `json:"rule_id"`
	RuleVersion   string `json:"rule_version"`
	Severity      string `json:"severity"`
	Title         string `json:"title"`
	Content       string `json:"content"`
	ToolInput     string `json:"tool_input"`
	ToolResult    string `json:"tool_result"`
	MCPServer     string `json:"mcp_server"`
}

var attackTag = regexp.MustCompile(`(?i)^attack\.(t[0-9]{4}(?:\.[0-9]{3})?)$`)

func EntropyBand(content string) string {
	if len(content) < 64 {
		return "insufficient"
	}
	counts := [256]int{}
	for _, value := range []byte(content) {
		counts[value]++
	}
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		probability := float64(count) / float64(len(content))
		entropy -= probability * math.Log2(probability)
	}
	switch {
	case entropy >= 5.3 && len(content) >= 256:
		return "high"
	case entropy >= 3.5:
		return "medium"
	default:
		return "low"
	}
}

func provider(source string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(source)) {
	case "gemini":
		return "Gemini", true
	case "copilot", "vscode":
		return "Microsoft Copilot", true
	case "kimi":
		return "Kimi", true
	default:
		return "", false
	}
}

func safeSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "low", "medium", "high", "critical":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "medium"
	}
}

// TagsToAttackMappings converts only explicit, syntactically valid Numbat rule
// tags. No technique is inferred from prose or event content.
func TagsToAttackMappings(tags []string) []themis.AttackMapping {
	var mappings []themis.AttackMapping
	seen := make(map[string]bool)
	for _, tag := range tags {
		matches := attackTag.FindStringSubmatch(strings.TrimSpace(tag))
		if len(matches) != 2 {
			continue
		}
		technique := strings.ToUpper(matches[1])
		if seen[technique] {
			continue
		}
		seen[technique] = true
		mappings = append(mappings, themis.AttackMapping{Framework: "mitre_attack", TechniqueID: technique, MappingOrigin: "numbat_rule_tag"})
	}
	return mappings
}

// Normalize parses one bounded NDJSON record. Unsupported record types or
// agents return ok=false without an error so unrelated Numbat output can share
// the spool without becoming Themis evidence.
func Normalize(data []byte, endpointID string) (event themis.Event, ok bool, err error) {
	if len(data) == 0 || len(data) > MaxRecordBytes {
		return event, false, fmt.Errorf("Numbat record exceeds %d-byte bound", MaxRecordBytes)
	}
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	var record Record
	if err := decoder.Decode(&record); err != nil {
		// Numbat adds fields independently. Decode a second time without strict
		// field rejection while retaining the same bounded known-field contract.
		if json.Unmarshal(data, &record) != nil {
			return event, false, errors.New("invalid Numbat record JSON")
		}
	}
	if record.SchemaVersion != "0.5.0" {
		return event, false, fmt.Errorf("unsupported Numbat schema %q", record.SchemaVersion)
	}
	if record.RecordType != "event" && record.RecordType != "finding" {
		return event, false, nil
	}
	providerName, supported := provider(record.SourceAgent)
	if !supported {
		return event, false, nil
	}
	identity := record.EventID
	if record.RecordType == "finding" {
		identity = record.FindingID
	}
	identity = strings.TrimSpace(identity)
	if identity == "" || len(identity) > 256 || strings.ContainsAny(identity, "\x00\r\n") {
		return event, false, errors.New("Numbat record identity is missing or invalid")
	}
	occurredAt := time.Now().UTC()
	if record.Timestamp != "" {
		parsed, parseErr := time.Parse(time.RFC3339Nano, record.Timestamp)
		if parseErr != nil {
			return event, false, errors.New("invalid Numbat record timestamp")
		}
		occurredAt = parsed.UTC()
	}
	if strings.TrimSpace(endpointID) == "" {
		return event, false, errors.New("endpoint identity is required")
	}
	content := strings.Join([]string{record.Content, record.ToolInput, record.ToolResult}, "\n")
	band := EntropyBand(content)
	sessionID := strings.TrimSpace(record.SessionID)
	if sessionID == "" {
		sessionID = "unscoped"
	}
	if len(sessionID) > 256 || strings.ContainsAny(sessionID, "\x00\r\n") {
		return event, false, errors.New("Numbat session identity is invalid")
	}
	direction := themis.DirectionOutbound
	if record.EventType == "assistant.message" || strings.HasSuffix(record.EventType, ".result") {
		direction = themis.DirectionInbound
	}
	transport := themis.TransportHTTP
	if record.MCPServer != "" {
		transport = themis.TransportMCP
	}
	sourceType := strings.TrimSpace(record.SourceType)
	if sourceType == "" {
		sourceType = "unknown"
	}
	event = themis.Event{
		EventID: "numbat:" + identity, EndpointID: endpointID, OccurredAt: occurredAt,
		Decision: themis.Decision{
			ID: "numbat:" + identity, SessionID: "numbat:" + strings.ToLower(record.SourceAgent) + ":" + sessionID,
			Verdict: themis.VerdictAllow, Transport: transport, Direction: direction,
			Attribution: themis.Attribution{Provider: providerName, ServiceName: providerName, Channel: "installed_application", Evidence: "numbat_" + sourceType, Confidence: 0.75, ShadowAI: false},
			Findings:    []themis.Finding{},
			Sensor:      &themis.SensorEvidence{Name: "numbat", Version: record.SchemaVersion, RecordType: record.RecordType, EventType: record.EventType, EntropyBand: band, ContentBytes: len(content)},
			Coverage:    themis.Coverage{Mediated: false, ContentInspected: len(content) > 0, Note: "Endpoint-local Numbat telemetry; raw mapped content withheld"},
			CreatedAt:   occurredAt,
		},
	}
	if record.RecordType == "finding" {
		title := strings.TrimSpace(record.Title)
		if len(title) > 200 {
			title = title[:200]
		}
		if title == "" {
			title = "Numbat local rule matched; source content withheld"
		}
		event.Decision.Findings = append(event.Decision.Findings, themis.Finding{
			Source: "numbat", Kind: "secret_or_dlp", RuleID: record.RuleID, Severity: safeSeverity(record.Severity),
			Action: "observe", Description: title, PolicyVersion: record.RuleVersion,
		})
	}
	if band == "high" {
		event.Decision.Findings = append(event.Decision.Findings, themis.Finding{
			Source: "numbat_entropy", Kind: "secret_or_dlp", RuleID: "numbat.entropy.high", Severity: "high",
			Action: "observe", Description: "High-entropy installed-agent content observed locally; content withheld",
			ConfidenceBasis: "numbat_local_shannon_entropy",
		})
	}
	return event, true, nil
}
