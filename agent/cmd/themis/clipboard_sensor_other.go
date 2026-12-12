//go:build !windows

package main

import (
	"context"

	"github.com/Prismaedge/Themis/agent/themis"
)

func startClipboardSensor(_ context.Context, _ *agentFlags, _ *themis.Engine) themis.Sensor {
	return nil
}
