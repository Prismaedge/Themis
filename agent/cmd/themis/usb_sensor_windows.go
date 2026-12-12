//go:build windows

package main

import (
	"context"

	"github.com/Prismaedge/Themis/agent/themis"
	usbsensor "github.com/Prismaedge/Themis/agent/internal/sensors/usb"
)

func startUSBSensor(ctx context.Context, opts *agentFlags, engine *themis.Engine) themis.Sensor {
	if !opts.usbSensor {
		return nil
	}
	sensor := usbsensor.NewSensor(usbsensor.Config{EndpointID: hostnameForNumbat(), EndpointUser: endpointUser()})
	go func() {
		if err := sensor.Run(ctx, themis.EngineActivitySink{Engine: engine}); err != nil {
			agentLog.Error("usb_sensor_failed", "Native USB sensor stopped", map[string]any{"component": "usb_sensor"})
		}
	}()
	return sensor
}
