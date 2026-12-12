package usb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Prismaedge/Themis/agent/themis"
)

const (
	deviceConnect    = "connect"
	deviceDisconnect = "disconnect"
)

type Config struct {
	EndpointID   string
	EndpointUser string
	ProcessName  string
	ProcessID    int
	MaxSessions  int
}

type deviceEvent struct {
	action string
	path   string
}

type Sensor struct {
	config   Config
	events   chan deviceEvent
	ready    chan struct{}
	finished chan struct{}
	once     sync.Once
	mu       sync.Mutex
	cancel   context.CancelFunc
	native   *nativeUSBState
	sessions map[string]bool
}

func NewSensor(config Config) *Sensor {
	if config.MaxSessions <= 0 {
		config.MaxSessions = 1024
	}
	if config.ProcessID <= 0 {
		config.ProcessID = os.Getpid()
	}
	if config.ProcessName == "" {
		executable, _ := os.Executable()
		config.ProcessName = filepath.Base(executable)
	}
	return &Sensor{
		config: config, events: make(chan deviceEvent, 64), ready: make(chan struct{}), finished: make(chan struct{}),
		sessions: make(map[string]bool),
	}
}

func (s *Sensor) Run(ctx context.Context, sink themis.ActivitySink) error {
	if s.config.EndpointID == "" || s.config.EndpointUser == "" {
		return fmt.Errorf("USB endpoint identity is required")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	defer cancel()
	defer close(s.finished)
	return s.runNative(ctx, sink)
}

func (s *Sensor) Close() error {
	s.once.Do(func() {
		s.mu.Lock()
		cancel := s.cancel
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		s.closeNative()
	})
	return nil
}

func deviceIdentity(path string) (string, error) {
	path = strings.TrimSpace(path)
	if len(path) < 8 || strings.ContainsAny(path, "\x00\r\n") {
		return "", fmt.Errorf("invalid USB device identity")
	}
	digest := sha256.Sum256([]byte(path))
	return hex.EncodeToString(digest[:]), nil
}

func (s *Sensor) handleDeviceEvent(ctx context.Context, sink themis.ActivitySink, action, path string) error {
	if action != deviceConnect && action != deviceDisconnect {
		return fmt.Errorf("unsupported USB device event")
	}
	identity, err := deviceIdentity(path)
	if err != nil {
		return err
	}
	s.mu.Lock()
	connected := s.sessions[identity]
	if action == deviceConnect && connected {
		s.mu.Unlock()
		return nil
	}
	if action == deviceDisconnect && !connected {
		s.mu.Unlock()
		return nil
	}
	if action == deviceConnect && len(s.sessions) >= s.config.MaxSessions {
		s.mu.Unlock()
		return fmt.Errorf("USB session budget exceeded")
	}
	if action == deviceConnect {
		s.sessions[identity] = true
	} else {
		delete(s.sessions, identity)
	}
	activeSessions := len(s.sessions)
	s.mu.Unlock()

	activityAction := themis.ActionConnect
	reason := "usb_device_connected"
	if action == deviceDisconnect {
		activityAction = themis.ActionDisconnect
		reason = "usb_device_disconnected"
	}
	activity := themis.NewActivity(themis.ChannelUSB, activityAction)
	activity.EndpointID = s.config.EndpointID
	activity.EndpointUser = s.config.EndpointUser
	activity.Process = themis.ProcessIdentity{Name: s.config.ProcessName, PID: s.config.ProcessID}
	activity.Destination = themis.Destination{DeviceClass: "usb", MountID: identity}
	activity.Behavior = &themis.BehaviorEvidence{ActiveSessions: activeSessions, ReasonCodes: []string{reason, "supporting_evidence_only"}}
	activity.Inspection = &themis.InspectionEvidence{Status: "observed", ReasonCode: "device_event"}
	if err := sink.Emit(ctx, activity, nil); err != nil {
		s.mu.Lock()
		if action == deviceConnect {
			delete(s.sessions, identity)
		} else {
			s.sessions[identity] = true
		}
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *Sensor) activeSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
