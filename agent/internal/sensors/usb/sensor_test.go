package usb

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type recordingSink struct {
	activities []themis.Activity
}

func (s *recordingSink) Emit(_ context.Context, activity themis.Activity, _ themis.ArtifactStream) error {
	s.activities = append(s.activities, activity)
	return nil
}

func TestUSBDeviceEventsUseHashedIdentityAndDeduplicate(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser"})
	sink := &recordingSink{}
	const devicePath = `\\?\USB#VID_SYNTH#0001#{themis-test}`
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceConnect, devicePath); err != nil {
		t.Fatal(err)
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceConnect, devicePath); err != nil {
		t.Fatal(err)
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceDisconnect, devicePath); err != nil {
		t.Fatal(err)
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceDisconnect, devicePath); err != nil {
		t.Fatal(err)
	}
	if len(sink.activities) != 2 || sensor.activeSessions() != 0 {
		t.Fatalf("activities=%d sessions=%d", len(sink.activities), sensor.activeSessions())
	}
	if sink.activities[0].Action != themis.ActionConnect || sink.activities[1].Action != themis.ActionDisconnect {
		t.Fatalf("actions = %s, %s", sink.activities[0].Action, sink.activities[1].Action)
	}
	if sink.activities[0].Behavior == nil || sink.activities[0].Behavior.ActiveSessions != 1 {
		t.Fatalf("connect behavior = %+v", sink.activities[0].Behavior)
	}
	if sink.activities[1].Behavior == nil || sink.activities[1].Behavior.ActiveSessions != 0 {
		t.Fatalf("disconnect behavior = %+v", sink.activities[1].Behavior)
	}
	encoded, err := json.Marshal(sink.activities)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "VID_SYNTH") {
		t.Fatal("raw USB device identity entered activity evidence")
	}
}

func TestUSBDeviceSessionBudgetAndInvalidEvents(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser", MaxSessions: 1})
	sink := &recordingSink{}
	if err := sensor.handleDeviceEvent(context.Background(), sink, "unknown", `\\?\USB#VID_ONE#0001#{themis-test}`); err == nil {
		t.Fatal("unsupported USB event accepted")
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceConnect, "short"); err == nil {
		t.Fatal("invalid device identity accepted")
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceConnect, `\\?\USB#VID_ONE#0001#{themis-test}`); err != nil {
		t.Fatal(err)
	}
	if err := sensor.handleDeviceEvent(context.Background(), sink, deviceConnect, `\\?\USB#VID_TWO#0002#{themis-test}`); err == nil {
		t.Fatal("USB session budget was ignored")
	}
	if sensor.activeSessions() != 1 {
		t.Fatalf("sessions = %d", sensor.activeSessions())
	}
}

func TestUSBSensorStopsAndClosesNativeResources(t *testing.T) {
	sensor := NewSensor(Config{EndpointID: "WIN11-TEST", EndpointUser: "testuser"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if runtime.GOOS != "windows" {
		if err := sensor.Run(ctx, &recordingSink{}); err == nil || !strings.Contains(err.Error(), "supported only on Windows") {
			t.Fatalf("non-Windows USB sensor error = %v", err)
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
		t.Fatal("USB native listener did not initialize")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("USB listener did not stop")
	}
	if err := sensor.Close(); err != nil {
		t.Fatal(err)
	}
	if err := sensor.Close(); err != nil {
		t.Fatal("idempotent close failed")
	}
}

var _ themis.Sensor = (*Sensor)(nil)
