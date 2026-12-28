// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type contractRoundTripFunc func(*http.Request) (*http.Response, error)

func (function contractRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type contractCountingBody struct {
	read int
}

func (body *contractCountingBody) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = 'x'
	}
	body.read += len(buffer)
	return len(buffer), nil
}

func (body *contractCountingBody) Close() error { return nil }

func contractHTTPResponse(status int, body io.ReadCloser) *http.Response {
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("synthetic-%d", status), Header: make(http.Header), Body: body}
}

func contractHTTPClient(status int, body func() io.ReadCloser) *http.Client {
	return &http.Client{Transport: contractRoundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return contractHTTPResponse(status, body()), nil
	})}
}

func TestContractAdapterResourceAndStatusBounds(t *testing.T) {
	if maxAdapterResponse != 1<<20 {
		t.Fatalf("maximum adapter response = %d", maxAdapterResponse)
	}
	if got := adapterClient().Timeout; got != 10*time.Second {
		t.Fatalf("default adapter timeout = %v", got)
	}
	for _, test := range []struct {
		status    int
		wantValid bool
	}{
		{status: 199}, {status: 200, wantValid: true}, {status: 299, wantValid: true}, {status: 300},
	} {
		t.Run(fmt.Sprintf("status_%d", test.status), func(t *testing.T) {
			client := contractHTTPClient(test.status, func() io.ReadCloser { return io.NopCloser(strings.NewReader("{}")) })
			err := postJSON(context.Background(), client, "http://synthetic.adapter", "", map[string]string{"synthetic": "true"}, nil)
			if (err == nil) != test.wantValid {
				t.Fatalf("status %d error = %v, wantValid=%t", test.status, err, test.wantValid)
			}
		})
	}
	body := &contractCountingBody{}
	client := contractHTTPClient(http.StatusBadRequest, func() io.ReadCloser { return body })
	if err := postJSON(context.Background(), client, "http://synthetic.adapter", "", map[string]string{}, nil); err == nil {
		t.Fatal("HTTP 400 unexpectedly accepted")
	}
	if body.read != 4096 {
		t.Fatalf("error response drain = %d bytes, want 4096", body.read)
	}
}

func TestContractPresidioScoreAndEntityValidation(t *testing.T) {
	for _, test := range []struct {
		name      string
		score     float64
		wantValid bool
	}{
		{name: "nan", score: math.NaN()},
		{name: "positive infinity", score: math.Inf(1)},
		{name: "negative infinity", score: math.Inf(-1)},
		{name: "negative", score: -0.01},
		{name: "zero", score: 0, wantValid: true},
		{name: "middle", score: 0.5, wantValid: true},
		{name: "maximum", score: 1, wantValid: true},
		{name: "over maximum", score: 1.01},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validPresidioScore(test.score); got != test.wantValid {
				t.Fatalf("validPresidioScore(%v) = %t, want %t", test.score, got, test.wantValid)
			}
		})
	}
	for _, test := range []struct {
		name      string
		value     string
		wantValid bool
	}{
		{name: "empty"},
		{name: "single uppercase", value: "A", wantValid: true},
		{name: "upper and lower boundaries", value: "AZ", wantValid: true},
		{name: "digits and underscore", value: "A09_", wantValid: true},
		{name: "maximum", value: strings.Repeat("A", 64), wantValid: true},
		{name: "over maximum", value: strings.Repeat("A", 65)},
		{name: "leading digit", value: "0A"},
		{name: "leading lowercase", value: "aA"},
		{name: "before uppercase", value: "@A"},
		{name: "after uppercase", value: "[A"},
		{name: "before digits", value: "A/"},
		{name: "after digits", value: "A:"},
		{name: "invalid punctuation", value: "A-"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := validEntityName(test.value); got != test.wantValid {
				t.Fatalf("validEntityName(%q) = %t, want %t", test.value, got, test.wantValid)
			}
		})
	}
}

func TestContractPresidioSettingsAndDefaults(t *testing.T) {
	defaults := DefaultPresidioSettings()
	if defaults.MinimumScore != 0 || defaults.ContextualMode != "balanced" || defaults.PersonMode != "balanced" {
		t.Fatalf("default Presidio settings = %+v", defaults)
	}
	normalized, err := normalizePresidioSettings(PresidioSettings{})
	if err != nil {
		t.Fatal(err)
	}
	if normalized.ContextualMode != "balanced" || normalized.PersonMode != "balanced" || normalized.MinimumScore != 0 {
		t.Fatalf("normalized Presidio settings = %+v", normalized)
	}
	for _, count := range []int{256, 257} {
		t.Run(fmt.Sprintf("entities_%d", count), func(t *testing.T) {
			settings := PresidioSettings{Entities: make(map[string]PresidioEntityConfig, count)}
			for _, name := range envelopeTestValues("ENTITY", count) {
				settings.Entities[strings.ReplaceAll(name, "-", "_")] = PresidioEntityConfig{}
			}
			_, err := normalizePresidioSettings(settings)
			if (err == nil) != (count == 256) {
				t.Fatalf("entity count %d error = %v", count, err)
			}
		})
	}
	mode, score := defaults.entityConfig("UNLISTED_SYNTHETIC_ENTITY")
	if mode != "strict" || score != 0 {
		t.Fatalf("unlisted entity defaults = %q/%v", mode, score)
	}
}

func TestContractPresidioAnalyzeDefaultsAndMatchScope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		if payload["language"] != "en" {
			t.Errorf("default language = %v", payload["language"])
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `[{"entity_type":"PERSON","start":1,"end":2,"score":0.9}]`)
	}))
	defer server.Close()
	analyzer := PresidioAnalyzer{AnalyzerURL: server.URL, Client: server.Client()}
	analysis, err := analyzer.Analyze(context.Background(), Flow{Text: "synthetic"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 1 {
		t.Fatalf("finding count = %d", len(analysis.Findings))
	}
	finding := analysis.Findings[0]
	if !finding.matchScoped || finding.matchStart != 1 || finding.matchEnd != 2 {
		t.Fatalf("finding match scope = %t/%d/%d", finding.matchScoped, finding.matchStart, finding.matchEnd)
	}
}

func TestContractGuardrailTimeoutAndBlockFallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, `{"action":"block","findings":[]}`)
	}))
	defer server.Close()
	analyzer := GuardrailAnalyzer{URL: server.URL, Client: server.Client()}
	analysis, err := analyzer.Analyze(context.Background(), Flow{Text: "synthetic"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].Action != string(VerdictBlock) {
		t.Fatalf("block fallback findings = %+v", analysis.Findings)
	}

	defaultTimeout := GuardrailAnalyzer{URL: server.URL}
	if _, err := defaultTimeout.Analyze(context.Background(), Flow{Text: "synthetic"}, Attribution{}); err != nil {
		t.Fatalf("zero timeout did not use the working default client: %v", err)
	}
}

func TestContractGuardrailPositiveTimeoutUsesConfiguredDeadline(t *testing.T) {
	originalTransport := http.DefaultTransport
	called := false
	http.DefaultTransport = contractRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		deadline, exists := request.Context().Deadline()
		if !exists {
			t.Error("positive Guardrail timeout produced a request without a deadline")
		} else if remaining := time.Until(deadline); remaining > time.Second {
			t.Errorf("positive one-nanosecond timeout produced deadline %v away", remaining)
		}
		return contractHTTPResponse(http.StatusOK, io.NopCloser(strings.NewReader(`{"action":"allow","findings":[]}`))), nil
	})
	t.Cleanup(func() { http.DefaultTransport = originalTransport })
	analyzer := GuardrailAnalyzer{URL: "http://synthetic.guardrail", Timeout: time.Nanosecond}
	_, err := analyzer.Analyze(context.Background(), Flow{Text: "synthetic"}, Attribution{})
	if !called && err == nil {
		t.Fatal("positive-timeout request succeeded without an observable deadline")
	}
	if err != nil && !strings.Contains(err.Error(), "deadline exceeded") && !strings.Contains(err.Error(), "Client.Timeout exceeded") {
		t.Fatalf("unexpected positive-timeout request error: %v", err)
	}
}

func TestContractGuardrailZeroTimeoutUsesDefaultDeadline(t *testing.T) {
	originalTransport := http.DefaultTransport
	called := false
	http.DefaultTransport = contractRoundTripFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		deadline, exists := request.Context().Deadline()
		if !exists {
			t.Error("zero Guardrail timeout produced a request without the default client deadline")
		} else if remaining := time.Until(deadline); remaining < 9*time.Second || remaining > 11*time.Second {
			t.Errorf("default Guardrail deadline is %v away, want approximately 10 seconds", remaining)
		}
		return contractHTTPResponse(http.StatusOK, io.NopCloser(strings.NewReader(`{"action":"allow","findings":[]}`))), nil
	})
	t.Cleanup(func() { http.DefaultTransport = originalTransport })
	analyzer := GuardrailAnalyzer{URL: "http://synthetic.guardrail"}
	if _, err := analyzer.Analyze(context.Background(), Flow{Text: "synthetic"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("default transport was not called")
	}
}

func TestContractEvidenceSinkDefaultName(t *testing.T) {
	if got := (&HTTPEvidenceSink{}).Name(); got != "http_evidence" {
		t.Fatalf("default sink name = %q", got)
	}
	if got := (&HTTPEvidenceSink{SinkName: "synthetic"}).Name(); got != "synthetic" {
		t.Fatalf("configured sink name = %q", got)
	}
}
