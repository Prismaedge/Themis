package themis

import (
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// BrowserPolicy controls endpoint-local browser upload enforcement. FailureMode
// applies only to incomplete or unavailable inspection, never to clean results.
type BrowserPolicy struct {
	Action      string
	FailureMode string
}

// BrowserScanSnapshot exposes the engine's immutable config, scanner, and
// browser policy. Callers must not mutate either config or scanner.
type BrowserScanSnapshot struct {
	Config           *config.Config
	Scanner          *scanner.Scanner
	PolicyHash       string
	BrowserPolicy    BrowserPolicy
	ChannelPolicies  []ChannelPolicy
	EndpointID       string
	EndpointUser     string
	SemanticPolicy   SemanticAnalysisPolicy
	PolicySyncStatus string
}

func (e *Engine) BrowserScanSnapshot() BrowserScanSnapshot {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	semanticPolicy := e.semanticPolicy
	semanticPolicy.EndpointIDs = append([]string(nil), semanticPolicy.EndpointIDs...)
	semanticPolicy.Engines = append([]string(nil), semanticPolicy.Engines...)
	return BrowserScanSnapshot{Config: e.cfg, Scanner: e.scanner, PolicyHash: e.policyHash, BrowserPolicy: e.browserPolicy, ChannelPolicies: append([]ChannelPolicy(nil), e.channelPolicies...), EndpointID: e.endpointID, EndpointUser: e.endpointUser, SemanticPolicy: semanticPolicy, PolicySyncStatus: e.policySyncStatus}
}

func (e *Engine) SetBrowserPolicy(policy BrowserPolicy) {
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	if policy.Action == "" {
		policy.Action = "observe"
	}
	if policy.FailureMode == "" {
		policy.FailureMode = "fail_open"
	}
	e.browserPolicy = policy
}
