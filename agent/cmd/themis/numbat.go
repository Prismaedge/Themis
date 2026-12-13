// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	numbatsensor "github.com/Prismaedge/Themis/agent/internal/numbat"
	"github.com/Prismaedge/Themis/agent/themis"
)

const (
	numbatBatchBytes   = 4 << 20
	numbatBatchRecords = 256
)

type numbatSpoolReader struct {
	mu     sync.Mutex
	offset int64
}

func numbatSensorHealth() map[string]any {
	spool := os.Getenv("THEMIS_NUMBAT_SPOOL")
	if spool == "" {
		return map[string]any{"enabled": false, "status": "disabled", "schema": "0.5.0"}
	}
	_, err := os.Stat(spool)
	present := err == nil
	status := "waiting_for_records"
	if present {
		status = "spool_available"
	}
	return map[string]any{
		"enabled": true, "status": status, "schema": "0.5.0",
		"version": os.Getenv("THEMIS_NUMBAT_VERSION"), "spool_present": present,
		"content_export": "metadata_and_redacted_findings_only",
	}
}

func startNumbatSensor(ctx context.Context, opts *agentFlags) {
	if opts.gatewayMode || opts.managementURL == "" || os.Getenv("THEMIS_NUMBAT_SPOOL") == "" {
		return
	}
	reader := &numbatSpoolReader{}
	go func() {
		if err := reader.runBatch(ctx, opts); err != nil {
			agentLog.Error("numbat_delivery_failed", "Numbat evidence batch failed", map[string]any{"component": "numbat_sensor"})
		}
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := reader.runBatch(ctx, opts); err != nil {
					agentLog.Error("numbat_delivery_failed", "Numbat evidence batch failed", map[string]any{"component": "numbat_sensor"})
				}
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (r *numbatSpoolReader) runBatch(ctx context.Context, opts *agentFlags) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	spool := os.Getenv("THEMIS_NUMBAT_SPOOL")
	if spool == "" {
		return nil
	}
	file, err := os.Open(spool)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() < r.offset {
		r.offset = 0
	}
	if _, err := file.Seek(r.offset, io.SeekStart); err != nil {
		return err
	}
	reader := bufio.NewReader(io.LimitReader(file, numbatBatchBytes))
	processed := 0
	for processed < numbatBatchRecords {
		line, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return readErr
		}
		if errors.Is(readErr, io.EOF) {
			// A partial final line is retained by keeping its starting offset. An
			// over-budget fragment is skipped rather than buffering without bound.
			if len(line) > numbatsensor.MaxRecordBytes {
				r.offset += int64(len(line))
				agentLog.Info("numbat_record_skipped", "Oversized incomplete Numbat record skipped", map[string]any{"component": "numbat_sensor"})
			}
			return nil
		}
		if len(line) == 0 {
			return nil
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			event, supported, normalizeErr := numbatsensor.Normalize(trimmed, hostnameForNumbat())
			if normalizeErr != nil {
				agentLog.Info("numbat_record_skipped", "Invalid or unsupported Numbat record skipped", map[string]any{"component": "numbat_sensor"})
			} else if supported {
				if err := postNumbatEvent(ctx, opts, event); err != nil {
					return err
				}
			}
		}
		r.offset += int64(len(line))
		processed++
	}
	return nil
}

func hostnameForNumbat() string {
	hostname, _ := os.Hostname()
	return hostname
}

func postNumbatEvent(ctx context.Context, opts *agentFlags, event themis.Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return err
	}
	endpoint := managementEndpointURL(opts.managementURL, "/api/events")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token := os.Getenv("THEMIS_MANAGEMENT_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client, err := managementHTTPClient(endpoint, 10*time.Second)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("Numbat Management delivery returned HTTP %d", resp.StatusCode)
	}
	return nil
}
