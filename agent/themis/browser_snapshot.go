package themis

import (
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// BrowserPolicy controls endpoint-local browser upload enforcement. FailureMode
// applies only to incomplete or unavailable inspection, never to clean results.
type BrowserPolicy struct {
	Action               string
	FailureMode          string
	NavigationEnabled    bool
	DownloadsEnabled     bool
	URLVerdictCacheDays  int
	URLVerdictAllowStale bool
	URLVerdictRevision   uint64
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
	if policy.Action == "" {
		policy.Action = "observe"
	}
	if policy.FailureMode == "" {
		policy.FailureMode = "fail_open"
	}
	if policy.URLVerdictCacheDays == 0 {
		policy.URLVerdictCacheDays = 30
	}
	e.browserPolicy = policy
	cache := e.urlVerdicts
	e.policyMu.Unlock()
	if cache != nil {
		_ = cache.setPolicy(policy.URLVerdictCacheDays, policy.URLVerdictAllowStale)
		cache.setRevision(policy.URLVerdictRevision)
	}
}

// SetURLVerdictProvider activates the signed Management relay or an explicitly
// configured direct provider while preserving the configured persistent cache.
func (e *Engine) SetURLVerdictProvider(provider URLVerdictProvider) error {
	e.policyMu.RLock()
	file, policy := e.urlVerdictCacheFile, e.browserPolicy
	e.policyMu.RUnlock()
	cache, err := newPersistentURLVerdictCache(provider, file)
	if err != nil {
		return err
	}
	if err := cache.setPolicy(policy.URLVerdictCacheDays, policy.URLVerdictAllowStale); err != nil {
		return err
	}
	cache.setRevision(policy.URLVerdictRevision)
	e.policyMu.Lock()
	e.urlVerdicts = cache
	e.policyMu.Unlock()
	return nil
}
