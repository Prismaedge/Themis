package browserproto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/google/uuid"
)

const (
	MaxChunkBytes                = 256 * 1024
	MaxChunkBase64Bytes          = 4 * ((MaxChunkBytes + 2) / 3)
	MaxPromptBytes               = 1 << 20
	MaxAttachmentBytes           = 25 * 1024 * 1024
	MaxInspectionTextBytes       = 512 * 1024
	MaxInspectionTextBase64Bytes = 4 * ((MaxInspectionTextBytes + 2) / 3)
	MaxJustificationBytes        = 1000
	MaxSemanticTextBytes         = 256 * 1024
)

const (
	StatusObserved    = "observed"
	StatusIncomplete  = "incomplete"
	StatusUnavailable = "unavailable"
)

var (
	fileExtensionPattern    = regexp.MustCompile(`^\.[a-z0-9]{1,10}$`)
	extensionIDPattern      = regexp.MustCompile(`^[a-p]{32}$`)
	browserFamilyPattern    = regexp.MustCompile(`^(?:Chrome|Edge|Firefox|Safari)$`)
	browserVersionPattern   = regexp.MustCompile(`^\d+(?:\.\d+){0,3}$`)
	semanticLanguagePattern = regexp.MustCompile(`^[a-z]{2}(?:-[A-Z]{2})?$`)
)

type Message struct {
	SchemaVersion        int           `json:"schema_version"`
	Type                 string        `json:"type"`
	AttemptID            string        `json:"attempt_id"`
	ArtifactID           string        `json:"artifact_id"`
	Provider             string        `json:"provider"`
	Action               string        `json:"action"`
	ArtifactKind         string        `json:"artifact_kind"`
	ExtensionVersion     string        `json:"extension_version"`
	ExtensionID          string        `json:"extension_id,omitempty"`
	BrowserFamily        string        `json:"browser_family,omitempty"`
	BrowserVersion       string        `json:"browser_version,omitempty"`
	MediaType            string        `json:"media_type"`
	DeclaredSize         int           `json:"declared_size"`
	Sequence             int           `json:"sequence"`
	ContentBase64        string        `json:"content_base64,omitempty"`
	ContentSHA256        string        `json:"content_sha256,omitempty"`
	FileExtension        string        `json:"file_extension,omitempty"`
	InspectionTextBase64 string        `json:"inspection_text_base64,omitempty"`
	InspectionTextSHA256 string        `json:"inspection_text_sha256,omitempty"`
	Justification        string        `json:"justification,omitempty"`
	SemanticTurn         *SemanticTurn `json:"semantic_turn,omitempty"`
	URL                  string        `json:"url,omitempty"`
	Capability           string        `json:"capability,omitempty"`
	ReuseVerified        bool          `json:"reuse_verified,omitempty"`
}

type Response struct {
	SchemaVersion int              `json:"schema_version"`
	AttemptID     string           `json:"attempt_id"`
	ArtifactID    string           `json:"artifact_id"`
	Status        string           `json:"status"`
	ReasonCode    string           `json:"reason_code"`
	Decision      *BrowserDecision `json:"decision,omitempty"`
	AnalysisID    string           `json:"analysis_id,omitempty"`
	// PromptGate tells the extension whether any signed browser_prompt warn or
	// block policy is active, so submissions are held only when necessary.
	PromptGate     *PromptGate                    `json:"prompt_gate,omitempty"`
	URLVerdict     *URLVerdictMetadata            `json:"url_verdict,omitempty"`
	NavigationGate *NavigationGate                `json:"navigation_gate,omitempty"`
	SecureBrowsing *themis.SecureBrowsingSettings `json:"secure_browsing,omitempty"`
}

type URLVerdictMetadata struct {
	Status          string    `json:"status"`
	Provider        string    `json:"provider,omitempty"`
	ProviderVersion string    `json:"provider_version,omitempty"`
	Categories      []string  `json:"categories,omitempty"`
	Confidence      float64   `json:"confidence,omitempty"`
	ExpiresAt       time.Time `json:"expires_at,omitempty"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
	Stale           bool      `json:"stale,omitempty"`
	FailureMode     string    `json:"failure_mode"`
}

type NavigationGate struct {
	Enabled         bool   `json:"enabled"`
	DownloadEnabled bool   `json:"download_enabled"`
	FailureMode     string `json:"failure_mode"`
}

type PromptGate struct {
	Hold             bool                  `json:"hold"`
	FailClosed       bool                  `json:"fail_closed"`
	Disabled         bool                  `json:"disabled"`
	SemanticAnalysis *SemanticAnalysisGate `json:"semantic_analysis,omitempty"`
}

type SemanticAnalysisGate struct {
	Enabled      bool   `json:"enabled"`
	ContentMode  string `json:"content_mode"`
	MaxTextBytes int    `json:"max_text_bytes"`
}

type SemanticTurn struct {
	Conversation themis.SemanticConversation `json:"conversation"`
	Content      themis.SemanticContent      `json:"content"`
}

type BrowserFinding struct {
	Source         string   `json:"source"`
	Kind           string   `json:"kind"`
	RuleID         string   `json:"rule_id,omitempty"`
	Severity       string   `json:"severity"`
	DataCategories []string `json:"data_categories,omitempty"`
}

type BrowserDecision struct {
	Action                 string           `json:"action"`
	PolicyHash             string           `json:"policy_hash"`
	PolicyAction           string           `json:"policy_action,omitempty"`
	ReasonCode             string           `json:"reason_code"`
	AllowContinue          bool             `json:"allow_continue"`
	FailClosed             bool             `json:"fail_closed"`
	ExpiresAt              time.Time        `json:"expires_at"`
	ContentFingerprint     string           `json:"content_fingerprint"`
	Findings               []BrowserFinding `json:"findings"`
	PolicyID               string           `json:"policy_id,omitempty"`
	WarningText            string           `json:"warning_text,omitempty"`
	PolicyURL              string           `json:"policy_url,omitempty"`
	OverrideAllowed        bool             `json:"override_allowed,omitempty"`
	OverrideReasonRequired bool             `json:"override_reason_required,omitempty"`
}

func safeDecisionText(value string, maximum int) bool {
	return len(value) <= maximum && !strings.ContainsAny(value, "\x00\r\n")
}

func (d BrowserDecision) Validate() error {
	if d.Action != "allow" && d.Action != "observe" && d.Action != "block" && d.Action != "warn" {
		return fmt.Errorf("invalid browser action")
	}
	if d.PolicyAction != "" && d.PolicyAction != "block" && d.PolicyAction != "observe" && d.PolicyAction != "redact" && d.PolicyAction != "warn" && d.PolicyAction != "prevent" && d.PolicyAction != "off" {
		return fmt.Errorf("invalid browser policy action")
	}
	if d.PolicyHash == "" || d.ReasonCode == "" || d.ExpiresAt.IsZero() || len(d.Findings) > 32 {
		return fmt.Errorf("invalid browser decision metadata")
	}
	if !safeDecisionText(d.WarningText, 500) || !safeDecisionText(d.PolicyURL, 512) || !safeDecisionText(d.PolicyID, 64) {
		return fmt.Errorf("invalid browser warn metadata")
	}
	if d.Action == "warn" && (strings.TrimSpace(d.WarningText) == "" || d.PolicyID == "") {
		return fmt.Errorf("warn decisions require warning text and policy identity")
	}
	fingerprint, err := hex.DecodeString(d.ContentFingerprint)
	if err != nil || len(fingerprint) != 32 {
		return fmt.Errorf("invalid browser fingerprint")
	}
	for _, finding := range d.Findings {
		if finding.Source == "" || finding.Kind == "" || finding.Severity == "" {
			return fmt.Errorf("invalid browser finding")
		}
	}
	return nil
}

func ValidateMessage(m Message) error {
	if m.SchemaVersion != 1 {
		return fmt.Errorf("unsupported schema")
	}
	if _, err := uuid.Parse(m.AttemptID); err != nil {
		return fmt.Errorf("invalid attempt")
	}
	if _, err := uuid.Parse(m.ArtifactID); err != nil {
		return fmt.Errorf("invalid artifact")
	}
	switch m.Provider {
	case "gemini", "microsoft_copilot", "gmail", "outlook", "facebook", "onedrive", "google_drive":
	case "browser":
		if m.ArtifactKind != "navigation" {
			return fmt.Errorf("invalid browser navigation provider")
		}
	default:
		return fmt.Errorf("invalid provider")
	}
	if m.Action != "paste" && m.Action != "copy" && m.Action != "file_select" && m.Action != "drop" && m.Action != "submit" && m.Action != "connect" && m.Action != "download" {
		return fmt.Errorf("invalid action")
	}
	if m.ArtifactKind != "prompt" && m.ArtifactKind != "attachment" && m.ArtifactKind != "navigation" {
		return fmt.Errorf("invalid artifact kind")
	}
	if m.ArtifactKind == "navigation" && (m.Provider != "browser" || m.Action != "connect" && m.Action != "submit" && m.Action != "download") {
		return fmt.Errorf("invalid navigation metadata")
	}
	if m.ArtifactKind != "navigation" && (m.Provider == "browser" || m.Action == "connect" || m.Action == "download" || m.Action == "submit" && m.Provider == "browser") {
		return fmt.Errorf("navigation metadata requires a navigation artifact")
	}
	if m.ExtensionVersion == "" || len(m.ExtensionVersion) > 32 || len(m.MediaType) > 128 {
		return fmt.Errorf("invalid metadata")
	}
	if m.ExtensionID != "" && !extensionIDPattern.MatchString(m.ExtensionID) {
		return fmt.Errorf("invalid extension identity")
	}
	if (m.BrowserFamily == "") != (m.BrowserVersion == "") || m.BrowserFamily != "" && (!browserFamilyPattern.MatchString(m.BrowserFamily) || !browserVersionPattern.MatchString(m.BrowserVersion)) {
		return fmt.Errorf("invalid browser identity")
	}
	limit := MaxAttachmentBytes
	if m.ArtifactKind == "prompt" {
		limit = MaxPromptBytes
	}
	if m.ArtifactKind == "navigation" {
		limit = 0
		if m.Capability == "file_download" {
			limit = 1 << 40
		}
	}
	if m.DeclaredSize < 0 || m.DeclaredSize > limit {
		return fmt.Errorf("invalid declared size")
	}
	if m.FileExtension != "" && !fileExtensionPattern.MatchString(m.FileExtension) {
		return fmt.Errorf("invalid file extension")
	}
	if m.ArtifactKind != "attachment" && m.FileExtension != "" && m.Capability != "file_download" {
		return fmt.Errorf("file extension requires a file activity")
	}
	if m.ArtifactKind != "attachment" && (m.InspectionTextBase64 != "" || m.InspectionTextSHA256 != "") {
		return fmt.Errorf("inspection text requires an attachment")
	}
	if (m.InspectionTextBase64 == "") != (m.InspectionTextSHA256 == "") {
		return fmt.Errorf("inspection text and digest must be provided together")
	}
	if m.InspectionTextBase64 != "" {
		if m.Type != "complete" || m.FileExtension == "" || len(m.InspectionTextBase64) > MaxInspectionTextBase64Bytes {
			return fmt.Errorf("invalid inspection text metadata")
		}
		decoded, err := base64.StdEncoding.DecodeString(m.InspectionTextBase64)
		if err != nil || len(decoded) == 0 || len(decoded) > MaxInspectionTextBytes || !utf8.Valid(decoded) {
			return fmt.Errorf("invalid inspection text")
		}
		digest, err := hex.DecodeString(m.InspectionTextSHA256)
		if err != nil || len(digest) != 32 {
			return fmt.Errorf("invalid inspection text digest")
		}
		sum := sha256.Sum256(decoded)
		if hex.EncodeToString(sum[:]) != m.InspectionTextSHA256 {
			return fmt.Errorf("inspection text digest mismatch")
		}
	}
	if m.Type != "web_policy" && (m.URL != "" || m.Capability != "" || m.ReuseVerified) {
		return fmt.Errorf("destination fields require web policy evaluation")
	}
	switch m.Type {
	case "web_policy":
		validCapability := m.Capability == "web_access" || m.Capability == "web_access_audit" || m.Capability == "phishing_protection" || m.Capability == "password_reuse" || m.Capability == "search_reputation" || m.Capability == "file_download" || m.Capability == "navigation"
		if m.ArtifactKind != "navigation" || !validCapability || len(m.URL) == 0 || len(m.URL) > 2048 || m.ContentBase64 != "" || m.ContentSHA256 != "" || m.InspectionTextBase64 != "" || m.InspectionTextSHA256 != "" || m.Justification != "" {
			return fmt.Errorf("invalid web policy envelope")
		}
		validAction := m.Capability == "password_reuse" && m.Action == "submit" && m.ReuseVerified || m.Capability == "file_download" && m.Action == "download" && !m.ReuseVerified || m.Capability != "password_reuse" && m.Capability != "file_download" && m.Action == "connect" && !m.ReuseVerified
		if !validAction {
			return fmt.Errorf("invalid browser policy activity evidence")
		}
		parsed, err := url.Parse(m.URL)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Scheme != "https" && parsed.Scheme != "http" {
			return fmt.Errorf("invalid web policy URL")
		}
		return nil
	case "semantic_turn":
		return validateSemanticTurn(m)
	case "start", "abort":
		return nil
	case "override":
		if m.ContentBase64 != "" || m.ContentSHA256 != "" || m.InspectionTextBase64 != "" || m.InspectionTextSHA256 != "" || m.FileExtension != "" {
			return fmt.Errorf("override messages must not carry content")
		}
		if len(m.Justification) > MaxJustificationBytes || !utf8.ValidString(m.Justification) {
			return fmt.Errorf("invalid override justification")
		}
		return nil
	case "config":
		if m.ContentBase64 != "" || m.ContentSHA256 != "" || m.InspectionTextBase64 != "" || m.InspectionTextSHA256 != "" || m.FileExtension != "" || m.Justification != "" {
			return fmt.Errorf("config messages must not carry content")
		}
		return nil
	case "chunk":
		if m.Sequence < 0 || len(m.ContentBase64) == 0 || len(m.ContentBase64) > MaxChunkBase64Bytes {
			return fmt.Errorf("invalid chunk")
		}
		_, err := DecodeChunk(m)
		return err
	case "complete":
		digest, err := hex.DecodeString(m.ContentSHA256)
		if err != nil || len(digest) != 32 {
			return fmt.Errorf("invalid digest")
		}
		return nil
	default:
		return fmt.Errorf("invalid message type")
	}
}

func validateSemanticTurn(m Message) error {
	if m.SemanticTurn == nil || m.ContentBase64 != "" || m.ContentSHA256 != "" || m.InspectionTextBase64 != "" || m.InspectionTextSHA256 != "" || m.Justification != "" {
		return fmt.Errorf("invalid semantic turn envelope")
	}
	turn := m.SemanticTurn
	if turn.Conversation.ConversationID == "" || turn.Conversation.TurnID == "" || len(turn.Conversation.ConversationID) > 128 || len(turn.Conversation.TurnID) > 128 || !turn.Conversation.Complete || turn.Conversation.CollectedAt.IsZero() {
		return fmt.Errorf("invalid semantic conversation")
	}
	content := turn.Content
	if content.Mode != "redacted" || content.RawContentApproved || content.Redaction.ScanCompleted || content.Redaction.Status != "not_applied" || len(content.Redaction.Categories) != 0 {
		return fmt.Errorf("unverified semantic redaction")
	}
	if content.Text == "" || !utf8.ValidString(content.Text) || !utf8.ValidString(content.OutboundText) || !utf8.ValidString(content.InboundText) || len(content.Text) > MaxSemanticTextBytes || len(content.OutboundText) > MaxSemanticTextBytes || len(content.InboundText) > MaxSemanticTextBytes || m.DeclaredSize != len(content.Text) {
		return fmt.Errorf("invalid semantic content")
	}
	if !semanticLanguagePattern.MatchString(content.Language) || content.RetentionSeconds < 0 || content.RetentionSeconds > 3600 || len(content.Attachments) != 0 {
		return fmt.Errorf("invalid semantic metadata")
	}
	digest := sha256.Sum256([]byte(content.Text))
	if content.TextSHA256 != hex.EncodeToString(digest[:]) {
		return fmt.Errorf("semantic content digest mismatch")
	}
	return nil
}

func DecodeChunk(m Message) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(m.ContentBase64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64")
	}
	if len(decoded) == 0 || len(decoded) > MaxChunkBytes {
		return nil, fmt.Errorf("invalid chunk size")
	}
	return decoded, nil
}
