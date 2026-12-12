// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/capture"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/metrics"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

type copilotCaptureSink struct {
	capture.NopObserver
	records []*capture.DLPVerdictRecord
}

func (s *copilotCaptureSink) ObserveDLPVerdict(_ context.Context, record *capture.DLPVerdictRecord) {
	s.records = append(s.records, record)
}

func newCopilotTransportTestProxy(t *testing.T, enforce bool) (*Proxy, *copilotCaptureSink, *config.Config) {
	t.Helper()
	cfg := config.Defaults()
	cfg.Internal = nil
	cfg.Enforce = new(bool)
	*cfg.Enforce = enforce
	cfg.ObserveCore = true
	cfg.RequestBodyScanning.Enabled = true
	cfg.RequestBodyScanning.Action = config.ActionWarn
	core := scanner.MustNew(cfg)
	t.Cleanup(core.Close)
	sink := &copilotCaptureSink{}
	p := &Proxy{logger: audit.NewNop(), metrics: metrics.New(), captureObs: sink, copilotUploads: newCopilotResumableTracker()}
	p.cfgPtr.Store(cfg)
	p.scannerPtr.Store(core)
	return p, sink, cfg
}

func copilotTransportContext(cfg *config.Config, core *scanner.Scanner) copilotResumableRequestContext {
	return copilotResumableRequestContext{
		endpoint: "endpoint", endpointOriginal: "endpoint", agent: agentAnonymous,
		requestID: "req-copilot-upload", transport: "connect", cfg: cfg, scanner: core,
	}
}

func TestCopilotResumableTransportLifecycle(t *testing.T) {
	p, sink, cfg := newCopilotTransportTestProxy(t, false)
	graphReq, graphResp, _ := copilotGraphResponse(t, copilotTestUploadURL)
	if err := p.observeCopilotGraphResponse("endpoint", graphReq, graphResp); err != nil {
		t.Fatal(err)
	}
	data := proxySyntheticCSV(150)
	boundary := len(data) / 3
	chunks := [][]byte{data[:boundary], data[boundary : 2*boundary], data[2*boundary:]}
	start := 0
	for index, chunk := range chunks {
		req := copilotChunkRequest(t, chunk, copilotRange(start, chunk, len(data)), copilotTestUploadURL)
		start += len(chunk)
		recorder := httptest.NewRecorder()
		handled, blocked := p.inspectCopilotResumableRequest(req.Context(), recorder, req, copilotTransportContext(cfg, p.scannerPtr.Load()))
		if !handled || blocked {
			t.Fatalf("chunk %d was not admitted: handled=%v blocked=%v status=%d", index, handled, blocked, recorder.Code)
		}
		forwarded, err := io.ReadAll(req.Body)
		if err != nil || !bytes.Equal(forwarded, chunk) {
			t.Fatalf("chunk %d body was not restored: %v", index, err)
		}
		if index < len(chunks)-1 && len(sink.records) != 0 {
			t.Fatal("intermediate chunk emitted evidence before complete inspection")
		}
	}
	if len(sink.records) != 1 {
		t.Fatalf("evidence records = %d, want 1", len(sink.records))
	}
	record := sink.records[0]
	if record.Provider != "Microsoft Copilot" || record.ScannerInput != "" || strings.Contains(record.Request.URL, "signed=") {
		t.Fatalf("unsafe or misattributed evidence: %+v", record)
	}
	if len(record.RawFindings) == 0 || record.RawFindings[0].Attachment == nil || record.RawFindings[0].Attachment.Rows != 150 || !record.RawFindings[0].Attachment.Restricted {
		t.Fatalf("complete attachment evidence missing: %+v", record.RawFindings)
	}
	final := copilotChunkRequest(t, chunks[2], copilotRange(start-len(chunks[2]), chunks[2], len(data)), copilotTestUploadURL)
	handled, blocked := p.inspectCopilotResumableRequest(context.Background(), httptest.NewRecorder(), final, copilotTransportContext(cfg, p.scannerPtr.Load()))
	if !handled || blocked || len(sink.records) != 1 {
		t.Fatalf("final retry duplicated or blocked evidence: handled=%v blocked=%v records=%d", handled, blocked, len(sink.records))
	}
}

func TestCopilotResumableTransportBlocksInvalidOrDeniedFinal(t *testing.T) {
	t.Run("gap", func(t *testing.T) {
		p, _, cfg := newCopilotTransportTestProxy(t, false)
		copilotRegister(t, p.copilotUploads)
		firstBody := []byte("abc")
		first := copilotChunkRequest(t, firstBody, "bytes 0-2/12", copilotTestUploadURL)
		handled, blocked := p.inspectCopilotResumableRequest(first.Context(), httptest.NewRecorder(), first, copilotTransportContext(cfg, p.scannerPtr.Load()))
		if !handled || blocked {
			t.Fatal("valid intermediate chunk was refused")
		}
		finalBody := []byte("def")
		final := copilotChunkRequest(t, finalBody, "bytes 9-11/12", copilotTestUploadURL)
		recorder := httptest.NewRecorder()
		handled, blocked = p.inspectCopilotResumableRequest(final.Context(), recorder, final, copilotTransportContext(cfg, p.scannerPtr.Load()))
		if !handled || !blocked || recorder.Code != http.StatusForbidden {
			t.Fatalf("incomplete final was not refused: handled=%v blocked=%v status=%d", handled, blocked, recorder.Code)
		}
	})
	t.Run("enforcement", func(t *testing.T) {
		p, _, cfg := newCopilotTransportTestProxy(t, true)
		cfg.RequestBodyScanning.Action = config.ActionBlock
		copilotRegister(t, p.copilotUploads)
		data := proxySyntheticCSV(150)
		final := copilotChunkRequest(t, data, copilotRange(0, data, len(data)), copilotTestUploadURL)
		recorder := httptest.NewRecorder()
		handled, blocked := p.inspectCopilotResumableRequest(final.Context(), recorder, final, copilotTransportContext(cfg, p.scannerPtr.Load()))
		if !handled || !blocked || recorder.Code != http.StatusForbidden {
			t.Fatalf("restricted attachment was not blocked before final commit: handled=%v blocked=%v status=%d", handled, blocked, recorder.Code)
		}
	})
}

func TestCopilotResumableInterceptRoundTrip(t *testing.T) {
	p, sink, cfg := newCopilotTransportTestProxy(t, false)
	graphReq, _, graphBody := copilotGraphResponse(t, copilotTestUploadURL)
	graphUpstream := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(graphBody)), Request: req}, nil
	})
	graphContext := &InterceptContext{
		TargetHost: "graph.microsoft.com", TargetPort: "443", Config: cfg, Scanner: p.scannerPtr.Load(),
		Logger: audit.NewNop(), Metrics: metrics.New(), ClientIP: "10.128.1.194", RequestID: "req-graph", Agent: agentAnonymous, Proxy: p,
	}
	graphRecorder := httptest.NewRecorder()
	newInterceptHandler(graphContext, graphUpstream).ServeHTTP(graphRecorder, graphReq)
	if graphRecorder.Code != http.StatusOK {
		t.Fatalf("Graph response status = %d", graphRecorder.Code)
	}
	if !p.copilotUploads.shouldInterceptHost(captureSessionKey(agentAnonymous, "10.128.1.194"), "tenant-my.sharepoint.com") {
		t.Fatal("live Graph response did not register the SharePoint binding")
	}

	data := proxySyntheticCSV(150)
	chunk := copilotChunkRequest(t, data, copilotRange(0, data, len(data)), copilotTestUploadURL)
	upstreamCalls := 0
	chunkUpstream := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		upstreamCalls++
		return &http.Response{StatusCode: http.StatusCreated, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"name":"synthetic.csv"}`)), Request: req}, nil
	})
	chunkContext := &InterceptContext{
		TargetHost: "tenant-my.sharepoint.com", TargetPort: "443", Config: cfg, Scanner: p.scannerPtr.Load(),
		Logger: audit.NewNop(), Metrics: metrics.New(), ClientIP: "10.128.1.194", RequestID: "req-final", Agent: agentAnonymous, Proxy: p,
	}
	if !p.copilotUploads.matchesRequest(captureSessionKey(agentAnonymous, "10.128.1.194"), chunk) {
		t.Fatal("final chunk no longer matches the Graph binding")
	}
	chunkRecorder := httptest.NewRecorder()
	newInterceptHandler(chunkContext, chunkUpstream).ServeHTTP(chunkRecorder, chunk)
	if chunkRecorder.Code != http.StatusCreated || upstreamCalls != 1 {
		t.Fatalf("final upload was not forwarded exactly once: status=%d upstream=%d", chunkRecorder.Code, upstreamCalls)
	}
	var evidence []*capture.DLPVerdictRecord
	for _, record := range sink.records {
		if record.Subsurface == "dlp_copilot_resumable" {
			evidence = append(evidence, record)
		}
	}
	if len(evidence) != 1 || len(evidence[0].RawFindings) == 0 || evidence[0].RawFindings[0].Attachment == nil || evidence[0].RawFindings[0].Attachment.Rows != 150 {
		t.Fatalf("live intercept attachment evidence missing: %+v", evidence)
	}
}

func TestCopilotResumableTransportLeavesUnboundSharePointAlone(t *testing.T) {
	p, _, cfg := newCopilotTransportTestProxy(t, false)
	body := []byte("ordinary SharePoint content")
	req := copilotChunkRequest(t, body, copilotRange(0, body, len(body)), copilotTestUploadURL)
	handled, blocked := p.inspectCopilotResumableRequest(req.Context(), httptest.NewRecorder(), req, copilotTransportContext(cfg, p.scannerPtr.Load()))
	if handled || blocked {
		t.Fatalf("unbound traffic entered resumable inspection: handled=%v blocked=%v", handled, blocked)
	}
	restored, err := io.ReadAll(req.Body)
	if err != nil || !bytes.Equal(restored, body) {
		t.Fatalf("unbound request body changed: %v", err)
	}
}
