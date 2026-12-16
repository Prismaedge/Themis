// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"fmt"
	"regexp"
)

var semanticEndpointPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

const maxSemanticTextBytes = 256 * 1024

type SemanticAnalysisPolicy struct {
	Configured       bool     `json:"-"`
	Enabled          bool     `json:"enabled"`
	EndpointIDs      []string `json:"endpoint_ids"`
	ContentMode      string   `json:"content_mode"`
	MaxTextBytes     int      `json:"max_text_bytes"`
	RetentionSeconds int      `json:"retention_seconds"`
	Engines          []string `json:"engines"`
	UpdatedAt        string   `json:"updated_at"`
}

func ValidateSemanticAnalysisPolicy(policy SemanticAnalysisPolicy) error {
	if policy.ContentMode != "redacted" {
		return fmt.Errorf("semantic analysis supports redacted content only")
	}
	if policy.MaxTextBytes < 1024 || policy.MaxTextBytes > maxSemanticTextBytes {
		return fmt.Errorf("invalid semantic text limit")
	}
	if policy.RetentionSeconds < 0 || policy.RetentionSeconds > 3600 {
		return fmt.Errorf("invalid semantic retention")
	}
	if len(policy.EndpointIDs) > 64 || len(policy.Engines) == 0 || len(policy.Engines) > 2 {
		return fmt.Errorf("invalid semantic policy scope")
	}
	for _, endpointID := range policy.EndpointIDs {
		if !semanticEndpointPattern.MatchString(endpointID) {
			return fmt.Errorf("invalid semantic endpoint ID")
		}
	}
	seen := make(map[string]bool)
	for _, engine := range policy.Engines {
		if (engine != "presidio" && engine != "ai_guardrail") || seen[engine] {
			return fmt.Errorf("invalid semantic analyzers")
		}
		seen[engine] = true
	}
	return nil
}

func (e *Engine) SetSemanticAnalysisPolicy(policy SemanticAnalysisPolicy) error {
	policy.Configured = true
	if err := ValidateSemanticAnalysisPolicy(policy); err != nil {
		return err
	}
	policy.EndpointIDs = append([]string(nil), policy.EndpointIDs...)
	policy.Engines = append([]string(nil), policy.Engines...)
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	e.semanticPolicy = policy
	e.policySyncStatus = "current"
	return nil
}

func (e *Engine) SetPolicySyncStatus(status string) {
	if status != "current" && status != "outdated" && status != "failed" && status != "unknown" {
		return
	}
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	e.policySyncStatus = status
}

func (e *Engine) PolicySyncStatus() string {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return e.policySyncStatus
}

func (e *Engine) SemanticAnalysisPolicy() SemanticAnalysisPolicy {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	policy := e.semanticPolicy
	policy.EndpointIDs = append([]string(nil), policy.EndpointIDs...)
	policy.Engines = append([]string(nil), policy.Engines...)
	return policy
}

func (e *Engine) SemanticAnalysisEnabled(endpointID string) bool {
	policy := e.SemanticAnalysisPolicy()
	if !policy.Configured || !policy.Enabled || e.PolicySyncStatus() != "current" {
		return false
	}
	if len(policy.EndpointIDs) == 0 {
		return true
	}
	for _, candidate := range policy.EndpointIDs {
		if candidate == endpointID {
			return true
		}
	}
	return false
}
