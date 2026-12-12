//go:build windows

package main

import (
	"context"

	"github.com/Prismaedge/Themis/agent/themis"
	clipboardsensor "github.com/Prismaedge/Themis/agent/internal/sensors/clipboard"
)

func startClipboardSensor(ctx context.Context, opts *agentFlags, engine *themis.Engine) themis.Sensor {
	if !opts.clipboardSensor {
		return nil
	}
	sensor := clipboardsensor.NewSensor(clipboardsensor.Config{EndpointID: hostnameForNumbat(), EndpointUser: endpointUser()})
	go func() {
		if err := sensor.Run(ctx, themis.EngineActivitySink{Engine: engine}); err != nil {
			agentLog.Error("clipboard_sensor_failed", "Native clipboard sensor stopped", map[string]any{"component": "clipboard_sensor"})
		}
	}()
	return sensor
}
