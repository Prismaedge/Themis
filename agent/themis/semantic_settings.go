// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"errors"
	"time"
)

// SemanticSettings contains only bounded inference and shadow-triage controls.
// Model identity and endpoint remain deployment settings, not caller-controlled input.
type SemanticSettings struct {
	Temperature       float64 `json:"temperature"`
	Seed              int     `json:"seed"`
	NumPredict        int     `json:"num_predict"`
	NumContext        int     `json:"num_context"`
	Threads           int     `json:"threads"`
	TimeoutSeconds    int     `json:"timeout_seconds"`
	KeepAliveSeconds  int     `json:"keep_alive_seconds"`
	MaxRunes          int     `json:"max_runes"`
	FindingConfidence float64 `json:"finding_confidence"`
	Thinking          bool    `json:"thinking"`
}

func DefaultSemanticSettings() SemanticSettings {
	return SemanticSettings{
		Temperature: 0, Seed: 42, NumPredict: 192, NumContext: 4096,
		Threads: 16, TimeoutSeconds: 120, KeepAliveSeconds: 3600, MaxRunes: defaultSemanticContentRunes,
		FindingConfidence: 0.6, Thinking: false,
	}
}

func ValidateSemanticSettings(settings SemanticSettings) error {
	if settings.Temperature < 0 || settings.Temperature > 1 {
		return errors.New("temperature must be between 0 and 1")
	}
	if settings.Seed < 0 || settings.Seed > 2147483647 {
		return errors.New("seed must be between 0 and 2147483647")
	}
	if settings.NumPredict < 64 || settings.NumPredict > 512 {
		return errors.New("num_predict must be between 64 and 512")
	}
	if settings.NumContext < 1024 || settings.NumContext > 8192 {
		return errors.New("num_context must be between 1024 and 8192")
	}
	if settings.Threads < 1 || settings.Threads > 16 {
		return errors.New("threads must be between 1 and 16")
	}
	if settings.TimeoutSeconds < 30 || settings.TimeoutSeconds > 300 {
		return errors.New("timeout_seconds must be between 30 and 300")
	}
	if settings.KeepAliveSeconds < 60 || settings.KeepAliveSeconds > 86400 {
		return errors.New("keep_alive_seconds must be between 60 and 86400")
	}
	if settings.MaxRunes < 500 || settings.MaxRunes > defaultSemanticContentRunes {
		return errors.New("max_runes must be between 500 and 6000")
	}
	if settings.FindingConfidence < 0.35 || settings.FindingConfidence > 0.95 {
		return errors.New("finding_confidence must be between 0.35 and 0.95")
	}
	return nil
}

func (m *SemanticModel) CurrentSettings() SemanticSettings {
	m.settingsMu.RLock()
	defer m.settingsMu.RUnlock()
	if m.settings != nil {
		return *m.settings
	}
	settings := DefaultSemanticSettings()
	if m.Threads > 0 {
		settings.Threads = m.Threads
	}
	if m.MaxRunes > 0 {
		settings.MaxRunes = m.MaxRunes
	}
	if m.Timeout > 0 {
		settings.TimeoutSeconds = int(m.Timeout / time.Second)
	}
	return settings
}

func (m *SemanticModel) Configure(settings SemanticSettings) error {
	if err := ValidateSemanticSettings(settings); err != nil {
		return err
	}
	m.settingsMu.Lock()
	defer m.settingsMu.Unlock()
	m.settings = &settings
	return nil
}
