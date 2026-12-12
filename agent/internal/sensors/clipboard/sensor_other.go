//go:build !windows

package clipboard

import (
	"context"
	"fmt"

	"github.com/Prismaedge/Themis/agent/themis"
)

type nativeClipboardState struct{}

func (s *Sensor) runNative(_ context.Context, _ themis.ActivitySink) error {
	return fmt.Errorf("clipboard sensor is supported only on Windows")
}

func (s *Sensor) closeNative() {}
