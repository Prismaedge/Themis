package themis

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const ActivitySchemaV1 = 1

type ActivityChannel string

const (
	ChannelBrowserUpload   ActivityChannel = "browser_upload"
	ChannelBrowserPrompt   ActivityChannel = "browser_prompt"
	ChannelBrowserDownload ActivityChannel = "browser_download"
	ChannelClipboard       ActivityChannel = "clipboard"
	ChannelFileAccess      ActivityChannel = "file_access"
	ChannelUSB             ActivityChannel = "usb"
	ChannelPrint           ActivityChannel = "print"
	ChannelDesktopApp      ActivityChannel = "desktop_app"
	ChannelHTTP            ActivityChannel = "http"
	ChannelMCP             ActivityChannel = "mcp"
	ChannelWebSocket       ActivityChannel = "websocket"
)

type ActivityAction string

const (
	ActionSelect     ActivityAction = "select"
	ActionCopy       ActivityAction = "copy"
	ActionUpload     ActivityAction = "upload"
	ActionDownload   ActivityAction = "download"
	ActionWrite      ActivityAction = "write"
	ActionPrint      ActivityAction = "print"
	ActionOpen       ActivityAction = "open"
	ActionConnect    ActivityAction = "connect"
	ActionDisconnect ActivityAction = "disconnect"
	ActionSubmit     ActivityAction = "submit"
	ActionPaste      ActivityAction = "paste"
	ActionToolCall   ActivityAction = "tool_call"
)

type ProcessIdentity struct {
	Name string `json:"name,omitempty"`
	PID  int    `json:"pid,omitempty"`
}

type Destination struct {
	Service     string `json:"service,omitempty"`
	Host        string `json:"host,omitempty"`
	DeviceClass string `json:"device_class,omitempty"`
	MountID     string `json:"mount_id,omitempty"`
}

type ArtifactMetadata struct {
	MediaType     string `json:"media_type,omitempty"`
	FileExtension string `json:"file_extension,omitempty"`
	DeclaredSize  int64  `json:"declared_size,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

type BehaviorEvidence struct {
	WindowFileCount int      `json:"window_file_count,omitempty"`
	WindowBytes     int64    `json:"window_bytes,omitempty"`
	FilesPerMinute  float64  `json:"files_per_minute,omitempty"`
	ActiveSessions  int      `json:"active_sessions,omitempty"`
	MassTransfer    bool     `json:"mass_transfer,omitempty"`
	AfterHours      bool     `json:"after_hours,omitempty"`
	LargeTransfer   bool     `json:"large_transfer,omitempty"`
	ReasonCodes     []string `json:"reason_codes,omitempty"`
}

type InspectionEvidence struct {
	Status     string `json:"status"`
	ReasonCode string `json:"reason_code,omitempty"`
}

// Activity is a privacy-safe endpoint action. Raw content never belongs to this
// serializable record; an optional ArtifactStream supplies bounded local bytes.
type Activity struct {
	SchemaVersion int                 `json:"schema_version"`
	ActivityID    string              `json:"activity_id"`
	OccurredAt    time.Time           `json:"occurred_at"`
	EndpointID    string              `json:"endpoint_id"`
	EndpointUser  string              `json:"endpoint_user"`
	Process       ProcessIdentity     `json:"process"`
	Provider      string              `json:"provider"`
	Channel       ActivityChannel     `json:"channel"`
	Action        ActivityAction      `json:"action"`
	Destination   Destination         `json:"destination"`
	Artifact      *ArtifactMetadata   `json:"artifact,omitempty"`
	Behavior      *BehaviorEvidence   `json:"behavior,omitempty"`
	Inspection    *InspectionEvidence `json:"inspection,omitempty"`
	PolicyVersion string              `json:"policy_version,omitempty"`
}

type ArtifactStream interface {
	io.ReadCloser
	Metadata() ArtifactMetadata
}

type ActivitySink interface {
	Emit(ctx context.Context, activity Activity, artifact ArtifactStream) error
}

type Sensor interface {
	Run(ctx context.Context, sink ActivitySink) error
	Close() error
}

var (
	activityHostPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)
	artifactExtPattern  = regexp.MustCompile(`^\.[a-z0-9]{1,10}$`)
)

func NewActivity(channel ActivityChannel, action ActivityAction) Activity {
	return Activity{SchemaVersion: ActivitySchemaV1, ActivityID: uuid.NewString(), OccurredAt: time.Now().UTC(), Channel: channel, Action: action, Provider: "Unclassified"}
}

func safeActivityText(value string, maximum int) bool {
	return len(value) > 0 && len(value) <= maximum && !strings.ContainsAny(value, "\x00\r\n")
}

func (a Activity) SchemaName() string { return "themis.activity.v1" }

func (a Activity) Normalized() (Activity, error) {
	if a.SchemaVersion != ActivitySchemaV1 {
		return a, fmt.Errorf("unsupported activity schema")
	}
	if _, err := uuid.Parse(a.ActivityID); err != nil {
		return a, fmt.Errorf("invalid activity ID")
	}
	if a.OccurredAt.IsZero() {
		return a, fmt.Errorf("activity timestamp is required")
	}
	if !safeActivityText(a.EndpointID, 256) || !safeActivityText(a.EndpointUser, 256) {
		return a, fmt.Errorf("endpoint identity is required")
	}
	if !safeActivityText(a.Provider, 128) {
		return a, fmt.Errorf("provider identity is required")
	}
	switch a.Channel {
	case ChannelBrowserUpload, ChannelBrowserPrompt, ChannelBrowserDownload, ChannelClipboard, ChannelFileAccess, ChannelUSB, ChannelPrint, ChannelDesktopApp, ChannelHTTP, ChannelMCP, ChannelWebSocket:
	default:
		return a, fmt.Errorf("unsupported activity channel")
	}
	switch a.Action {
	case ActionSelect, ActionCopy, ActionUpload, ActionDownload, ActionWrite, ActionPrint, ActionOpen, ActionConnect, ActionDisconnect, ActionSubmit, ActionPaste, ActionToolCall:
	default:
		return a, fmt.Errorf("unsupported activity action")
	}
	if a.Process.PID < 0 || a.Process.PID > 1<<31-1 {
		return a, fmt.Errorf("invalid process ID")
	}
	if a.Process.Name != "" && (!safeActivityText(a.Process.Name, 260) || strings.ContainsAny(a.Process.Name, `/\`)) {
		return a, fmt.Errorf("process name must not contain a path")
	}
	if a.Destination.Service != "" && !safeActivityText(a.Destination.Service, 128) {
		return a, fmt.Errorf("invalid destination service")
	}
	if a.Destination.DeviceClass != "" && !safeActivityText(a.Destination.DeviceClass, 64) {
		return a, fmt.Errorf("invalid device class")
	}
	if a.Destination.MountID != "" && !safeActivityText(a.Destination.MountID, 128) {
		return a, fmt.Errorf("invalid mount identity")
	}
	if a.Destination.Host != "" {
		a.Destination.Host = strings.ToLower(strings.TrimSpace(a.Destination.Host))
		if len(a.Destination.Host) > 253 || !activityHostPattern.MatchString(a.Destination.Host) {
			return a, fmt.Errorf("invalid destination host")
		}
	}
	if a.Artifact != nil {
		artifact := *a.Artifact
		artifact.FileExtension = strings.ToLower(strings.TrimSpace(artifact.FileExtension))
		a.Artifact = &artifact
		if artifact.MediaType != "" && !safeActivityText(artifact.MediaType, 128) {
			return a, fmt.Errorf("invalid artifact media type")
		}
		if artifact.FileExtension != "" && !artifactExtPattern.MatchString(artifact.FileExtension) {
			return a, fmt.Errorf("invalid artifact suffix")
		}
		if artifact.DeclaredSize < 0 || artifact.DeclaredSize > 25<<20 {
			return a, fmt.Errorf("invalid artifact size")
		}
		if artifact.ContentSHA256 != "" {
			digest, err := hex.DecodeString(artifact.ContentSHA256)
			if err != nil || len(digest) != 32 {
				return a, fmt.Errorf("invalid artifact digest")
			}
		}
	}
	if a.Behavior != nil {
		behavior := *a.Behavior
		if behavior.WindowFileCount < 0 || behavior.WindowBytes < 0 || behavior.FilesPerMinute < 0 || behavior.ActiveSessions < 0 {
			return a, fmt.Errorf("invalid behavior counter")
		}
		behavior.ReasonCodes = append([]string(nil), behavior.ReasonCodes...)
		for _, reason := range behavior.ReasonCodes {
			if !safeActivityText(reason, 64) {
				return a, fmt.Errorf("invalid behavior reason")
			}
		}
		a.Behavior = &behavior
	}
	if a.Inspection != nil {
		inspection := *a.Inspection
		switch inspection.Status {
		case "observed", "incomplete", "unsupported", "unavailable":
		default:
			return a, fmt.Errorf("invalid inspection status")
		}
		if inspection.ReasonCode != "" && !safeActivityText(inspection.ReasonCode, 64) {
			return a, fmt.Errorf("invalid inspection reason")
		}
		a.Inspection = &inspection
	}
	a.OccurredAt = a.OccurredAt.UTC()
	return a, nil
}

func (a Activity) transport() Transport {
	switch a.Channel {
	case ChannelClipboard:
		return TransportClipboard
	case ChannelUSB:
		return TransportUSB
	case ChannelFileAccess:
		return TransportFile
	case ChannelPrint:
		return TransportPrint
	case ChannelDesktopApp:
		return TransportDesktop
	case ChannelMCP:
		return TransportMCP
	case ChannelWebSocket:
		return TransportWebSocket
	default:
		return TransportHTTP
	}
}

func (a Activity) toFlow(text string) Flow {
	return Flow{
		ID: a.ActivityID, SessionID: "activity:" + a.EndpointID + ":" + string(a.Channel),
		Transport: a.transport(), Direction: DirectionOutbound, Host: a.Destination.Host, Text: text,
		Peer:        LocalPeer{ProcessID: a.Process.PID, ProcessName: a.Process.Name, Username: a.EndpointUser},
		ServiceName: a.Destination.Service, IdentitySource: "normalized_activity", PolicyHash: a.PolicyVersion,
		Activity: &a,
	}
}

// InspectActivity reuses the existing inspection, analyzer, redaction, and
// authenticated evidence boundary for one normalized endpoint activity.
func (e *Engine) InspectActivity(ctx context.Context, activity Activity, text string) (Decision, error) {
	normalized, err := activity.Normalized()
	if err != nil {
		return Decision{}, err
	}
	return e.Inspect(ctx, normalized.toFlow(text))
}
