package clipboard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type testArtifact struct {
	io.Reader
	metadata themis.ArtifactMetadata
	closed   bool
}

func (a *testArtifact) Metadata() themis.ArtifactMetadata { return a.metadata }
func (a *testArtifact) Close() error                     { a.closed = true; return nil }

type recordingSink struct {
	activities []themis.Activity
	artifacts  []*testArtifact
}

func (s *recordingSink) Emit(_ context.Context, activity themis.Activity, artifact themis.ArtifactStream) error {
	s.activities = append(s.activities, activity)
	if artifact != nil {
		_, _ = io.ReadAll(artifact)
		_ = artifact.Close()
	}
	return nil
}

func TestClipboardTextInspectionDeduplicatesAndReleasesArtifact(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser", MaxTextBytes: 1024})
	sink := &recordingSink{}
	const marker = "synthetic clipboard marker"
	if err := sensor.emitText(context.Background(), sink, marker); err != nil {
		t.Fatal(err)
	}
	if err := sensor.emitText(context.Background(), sink, marker); err != nil {
		t.Fatal(err)
	}
	if len(sink.activities) != 1 {
		t.Fatalf("activities = %d", len(sink.activities))
	}
	activity := sink.activities[0]
	if activity.Channel != themis.ChannelClipboard || activity.Artifact == nil {
		t.Fatalf("activity = %+v", activity)
	}
	digest := sha256.Sum256([]byte(marker))
	if activity.Artifact.ContentSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatal("clipboard transport digest mismatch")
	}
	if activity.Artifact.DeclaredSize != int64(len(marker)) {
		t.Fatal("clipboard declared size mismatch")
	}
}

func TestClipboardTextRejectsOverBudgetContent(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser", MaxTextBytes: 16})
	sink := &recordingSink{}
	if err := sensor.emitText(context.Background(), sink, strings.Repeat("x", 17)); err == nil {
		t.Fatal("over-budget clipboard text accepted")
	}
	if len(sink.activities) != 0 {
		t.Fatal("over-budget content reached the sink")
	}
}

func TestClipboardSensorStopsAndClosesNativeResources(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser", MaxTextBytes: 1024})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if runtime.GOOS != "windows" {
		if err := sensor.Run(ctx, &recordingSink{}); err == nil || !strings.Contains(err.Error(), "supported only on Windows") {
			t.Fatalf("non-Windows clipboard sensor error = %v", err)
		}
		if err := sensor.Close(); err != nil {
			t.Fatal(err)
		}
		return
	}
	done := make(chan error, 1)
	go func() { done <- sensor.Run(ctx, &recordingSink{}) }()
	select {
	case <-sensor.ready:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("clipboard native listener did not initialize")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("clipboard listener did not stop")
	}
	if err := sensor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sensor.Close(); err != nil {
		t.Fatal("idempotent close failed")
	}
}

var _ themis.Sensor = (*Sensor)(nil)
