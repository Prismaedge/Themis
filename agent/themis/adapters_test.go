// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func presidioFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"entity_type": "DATE_TIME", "start": 0, "end": 5, "score": 0.99},
			{"entity_type": "LOCATION", "start": 6, "end": 8, "score": 0.95},
			{"entity_type": "PERSON", "start": 9, "end": 17, "score": 0.85},
			{"entity_type": "HKID", "start": 18, "end": 28, "score": 0.95},
			{"entity_type": "EMAIL_ADDRESS", "start": 29, "end": 43, "score": 0.2},
		})
	}))
}

func severities(findings []Finding) map[string]string {
	result := make(map[string]string, len(findings))
	for _, finding := range findings {
		result[finding.RuleID] = finding.Severity
	}
	return result
}

func TestPresidioBalancedSettingsPreserveDirectIdentifiers(t *testing.T) {
	server := presidioFixture(t)
	defer server.Close()
	analyzer := &PresidioAnalyzer{AnalyzerURL: server.URL, Client: server.Client()}
	analysis, err := analyzer.Analyze(context.Background(), Flow{Text: "today's US news"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	got := severities(analysis.Findings)
	if got["DATE_TIME"] != "low" || got["LOCATION"] != "low" || got["PERSON"] != "medium" {
		t.Fatalf("contextual severities = %+v", got)
	}
	if got["HKID"] != "high" {
		t.Fatalf("direct identifier severity = %+v", got)
	}
	if len(analysis.Redactions) != 2 {
		t.Fatalf("direct identifier redactions = %+v", analysis.Redactions)
	}
}

func TestPresidioStrictSuppressAndConfidenceModes(t *testing.T) {
	server := presidioFixture(t)
	defer server.Close()
	analyzer := &PresidioAnalyzer{AnalyzerURL: server.URL, Client: server.Client()}
	if err := analyzer.Configure(PresidioSettings{ContextualMode: "strict", PersonMode: "strict", MinimumScore: 0}); err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), Flow{Text: "today's US news"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 5 || len(analysis.Redactions) != 5 {
		t.Fatalf("strict mode changed legacy behavior: %+v", analysis)
	}
	if err := analyzer.Configure(PresidioSettings{ContextualMode: "suppress", PersonMode: "suppress", MinimumScore: 0.9}); err != nil {
		t.Fatal(err)
	}
	analysis, err = analyzer.Analyze(context.Background(), Flow{Text: "today's US news"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].RuleID != "HKID" || len(analysis.Redactions) != 1 {
		t.Fatalf("suppression/confidence filtering = %+v", analysis)
	}
}

func TestPresidioConfigurationValidation(t *testing.T) {
	analyzer := &PresidioAnalyzer{}
	for _, settings := range []PresidioSettings{
		{ContextualMode: "unknown"},
		{PersonMode: "unknown"},
		{MinimumScore: -0.1},
		{MinimumScore: 1.1},
	} {
		if err := analyzer.Configure(settings); err == nil {
			t.Fatalf("invalid settings accepted: %+v", settings)
		}
	}
	if got := analyzer.CurrentSettings(); got.ContextualMode != "balanced" || got.PersonMode != "balanced" {
		t.Fatalf("defaults after rejected configuration = %+v", got)
	}
}

func TestPresidioEntityOverridesAndLegacyFallback(t *testing.T) {
	server := presidioFixture(t)
	defer server.Close()
	analyzer := &PresidioAnalyzer{AnalyzerURL: server.URL, Client: server.Client()}
	threshold := 0.8
	if err := analyzer.Configure(PresidioSettings{Entities: map[string]PresidioEntityConfig{
		"DATE_TIME":     {Mode: "suppress"},
		"PERSON":        {Mode: "strict"},
		"EMAIL_ADDRESS": {Mode: "balanced", MinimumScore: &threshold},
	}}); err != nil {
		t.Fatal(err)
	}
	analysis, err := analyzer.Analyze(context.Background(), Flow{Text: "today's US news"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	got := severities(analysis.Findings)
	if _, exists := got["DATE_TIME"]; exists {
		t.Fatal("DATE_TIME override was not applied")
	}
	if got["LOCATION"] != "low" || got["PERSON"] != "high" || got["HKID"] != "high" {
		t.Fatalf("entity override severities = %+v", got)
	}
	if _, exists := got["EMAIL_ADDRESS"]; exists {
		t.Fatal("per-entity confidence threshold was not applied")
	}
	if len(analysis.Redactions) != 2 {
		t.Fatalf("strict redactions after overrides = %+v", analysis.Redactions)
	}
}

func TestPresidioEntityConfigurationValidation(t *testing.T) {
	analyzer := &PresidioAnalyzer{}
	invalidScore := 1.5
	for _, settings := range []PresidioSettings{
		{Entities: map[string]PresidioEntityConfig{"invalid-name": {Mode: "strict"}}},
		{Entities: map[string]PresidioEntityConfig{"PERSON": {Mode: "unknown"}}},
		{Entities: map[string]PresidioEntityConfig{"PERSON": {MinimumScore: &invalidScore}}},
	} {
		if err := analyzer.Configure(settings); err == nil {
			t.Fatalf("invalid entity configuration accepted: %+v", settings)
		}
	}
}

func TestEmbeddedPresidioCatalogueIncludesCustomAndGlobalEntities(t *testing.T) {
	for _, name := range []string{"DATE_TIME", "LOCATION", "PERSON", "CREDIT_CARD", "HKID", "US_SSN", "UK_NHS", "IN_AADHAAR", "AU_TFN"} {
		if presidioEntityDefaults[name] == "" {
			t.Fatalf("entity missing from embedded catalogue: %s", name)
		}
	}
	if len(presidioEntityDefaults) < 90 {
		t.Fatalf("embedded catalogue has only %d entities", len(presidioEntityDefaults))
	}
}
