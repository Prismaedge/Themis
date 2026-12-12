//go:build !windows

package usb

import (
	"context"
	"fmt"

	"github.com/Prismaedge/Themis/agent/themis"
)

type nativeUSBState struct{}

func (s *Sensor) runNative(_ context.Context, _ themis.ActivitySink) error {
	return fmt.Errorf("USB sensor is supported only on Windows")
}

func (s *Sensor) closeNative() {}
