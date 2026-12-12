package clipboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Prismaedge/Themis/agent/themis"
)

type Config struct {
	EndpointID   string
	EndpointUser string
	ProcessName  string
	ProcessID    int
	MaxTextBytes int
}

type Sensor struct {
	config  Config
	updates chan struct{}
	ready   chan struct{}
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	cancel  context.CancelFunc
	native  *nativeClipboardState
	lastSHA string
}

type textArtifact struct {
	io.Reader
	metadata themis.ArtifactMetadata
}

func (a *textArtifact) Metadata() themis.ArtifactMetadata { return a.metadata }
func (a *textArtifact) Close() error                     { return nil }

func NewSensor(config Config) *Sensor {
	if config.MaxTextBytes <= 0 {
		config.MaxTextBytes = 1 << 20
	}
	if config.ProcessID <= 0 {
		config.ProcessID = os.Getpid()
	}
	if config.ProcessName == "" {
		executable, _ := os.Executable()
		config.ProcessName = filepath.Base(executable)
	}
	return &Sensor{config: config, updates: make(chan struct{}, 1), ready: make(chan struct{}), done: make(chan struct{})}
}

func (s *Sensor) Run(ctx context.Context, sink themis.ActivitySink) error {
	if s.config.EndpointID == "" || s.config.EndpointUser == "" {
		return fmt.Errorf("clipboard endpoint identity is required")
	}
	ctx, cancel := context.WithCancel(ctx)
	s.mu.Lock()
	s.cancel = cancel
	s.mu.Unlock()
	defer cancel()
	defer close(s.done)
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

func (s *Sensor) emitText(ctx context.Context, sink themis.ActivitySink, text string) error {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	if len(text) > s.config.MaxTextBytes {
		return fmt.Errorf("clipboard text exceeds the inspection budget")
	}
	digest := sha256.Sum256([]byte(text))
	fingerprint := hex.EncodeToString(digest[:])
	s.mu.Lock()
	if s.lastSHA == fingerprint {
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	activity := themis.NewActivity(themis.ChannelClipboard, themis.ActionCopy)
	activity.EndpointID = s.config.EndpointID
	activity.EndpointUser = s.config.EndpointUser
	activity.Process = themis.ProcessIdentity{Name: s.config.ProcessName, PID: s.config.ProcessID}
	activity.Destination = themis.Destination{Service: "local clipboard"}
	activity.Artifact = &themis.ArtifactMetadata{
		MediaType: "text/plain", FileExtension: ".txt", DeclaredSize: int64(len(text)), ContentSHA256: fingerprint,
	}
	artifact := &textArtifact{Reader: bytes.NewReader([]byte(text)), metadata: *activity.Artifact}
	defer artifact.Close()
	if err := sink.Emit(ctx, activity, artifact); err != nil {
		return err
	}
	s.mu.Lock()
	s.lastSHA = fingerprint
	s.mu.Unlock()
	return nil
}
