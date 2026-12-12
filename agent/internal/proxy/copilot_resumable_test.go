// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const copilotTestUploadURL = "https://tenant-my.sharepoint.com/personal/example/_api/v2.0/drive/items/ABC/uploadSession?signed=secret"

func copilotGraphResponse(t *testing.T, uploadURL string) (*http.Request, *http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "https://graph.microsoft.com/v1.0/me/drive/special/copilotuploads:/synthetic.csv:/createUploadSession", nil)
	body := fmt.Sprintf(`{"uploadUrl":%q}`, uploadURL)
	resp := &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
	return req, resp, body
}

func copilotRegister(t *testing.T, tracker *copilotResumableTracker) {
	t.Helper()
	req, resp, _ := copilotGraphResponse(t, copilotTestUploadURL)
	if err := tracker.registerGraphResponse("endpoint", req, resp); err != nil {
		t.Fatal(err)
	}
}

func copilotChunkRequest(t *testing.T, body []byte, contentRange, rawURL string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, rawURL, bytes.NewReader(body))
	req.Header.Set("Content-Range", contentRange)
	req.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return req
}

func copilotRange(start int, body []byte, total int) string {
	return fmt.Sprintf("bytes %d-%d/%d", start, start+len(body)-1, total)
}

func TestCopilotResumableTrackerLifecycle(t *testing.T) {
	tracker := newCopilotResumableTracker()
	req, resp, body := copilotGraphResponse(t, copilotTestUploadURL)
	if err := tracker.registerGraphResponse("endpoint", req, resp); err != nil {
		t.Fatal(err)
	}
	restored, err := io.ReadAll(resp.Body)
	if err != nil || string(restored) != body {
		t.Fatalf("Graph response changed: %v", err)
	}
	if !tracker.shouldInterceptHost("endpoint", "tenant-my.sharepoint.com") {
		t.Fatal("bound host not admitted")
	}
	if tracker.shouldInterceptHost("other", "tenant-my.sharepoint.com") || tracker.shouldInterceptHost("endpoint", "example.com") {
		t.Fatal("binding crossed its endpoint or host scope")
	}
	chunks := [][]byte{[]byte("customer_id,full_name\n"), []byte("1,Synthetic Person\n")}
	total := len(chunks[0]) + len(chunks[1])
	first := copilotChunkRequest(t, chunks[0], copilotRange(0, chunks[0], total), copilotTestUploadURL)
	result, err := tracker.addChunk("endpoint", first, chunks[0])
	if err != nil || !result.Matched || result.Complete || result.Final {
		t.Fatalf("unexpected first chunk: %+v, %v", result, err)
	}
	if result.ContentType != "text/csv" {
		t.Fatalf("content type = %q", result.ContentType)
	}
	final := copilotChunkRequest(t, chunks[1], copilotRange(len(chunks[0]), chunks[1], total), copilotTestUploadURL)
	result, err = tracker.addChunk("endpoint", final, chunks[1])
	if err != nil || !result.Complete || !result.Final || !bytes.Equal(result.File, bytes.Join(chunks, nil)) {
		t.Fatalf("file was not reconstructed: %+v, %v", result, err)
	}
	if err := tracker.finishChunk("endpoint", final, "warn", chunks[1]); err != nil {
		t.Fatal(err)
	}
	result, err = tracker.addChunk("endpoint", final, chunks[1])
	if err != nil || !result.Duplicate || result.Action != "warn" || len(result.File) != 0 {
		t.Fatalf("completed final retry was not idempotent: %+v, %v", result, err)
	}
	tracker.mu.Lock()
	if tracker.buffered != 0 {
		t.Fatalf("completed chunks were not released: %d", tracker.buffered)
	}
	tracker.mu.Unlock()
}

func TestCopilotResumableTrackerOutOfOrderAndDuplicate(t *testing.T) {
	tracker := newCopilotResumableTracker()
	copilotRegister(t, tracker)
	chunks := [][]byte{[]byte("first,"), []byte("second,"), []byte("third")}
	total := len(chunks[0]) + len(chunks[1]) + len(chunks[2])
	startSecond := len(chunks[0])
	startFinal := startSecond + len(chunks[1])
	final := copilotChunkRequest(t, chunks[2], copilotRange(startFinal, chunks[2], total), copilotTestUploadURL)
	result, err := tracker.addChunk("endpoint", final, chunks[2])
	if err == nil || !result.Final || result.Complete {
		t.Fatalf("early final chunk was not refused: %+v, %v", result, err)
	}
	second := copilotChunkRequest(t, chunks[1], copilotRange(startSecond, chunks[1], total), copilotTestUploadURL)
	result, err = tracker.addChunk("endpoint", second, chunks[1])
	if err != nil || result.Complete {
		t.Fatalf("gap was not retained: %+v, %v", result, err)
	}
	first := copilotChunkRequest(t, chunks[0], copilotRange(0, chunks[0], total), copilotTestUploadURL)
	result, err = tracker.addChunk("endpoint", first, chunks[0])
	if err != nil || !result.Complete || result.Final || len(result.File) != 0 {
		t.Fatalf("intermediate completion must wait for final retry: %+v, %v", result, err)
	}
	tracker.mu.Lock()
	buffered := tracker.buffered
	tracker.mu.Unlock()
	if _, err := tracker.addChunk("endpoint", first, chunks[0]); err != nil {
		t.Fatal(err)
	}
	tracker.mu.Lock()
	if tracker.buffered != buffered {
		t.Fatalf("identical duplicate changed aggregate memory: before=%d after=%d", buffered, tracker.buffered)
	}
	tracker.mu.Unlock()
	result, err = tracker.addChunk("endpoint", final, chunks[2])
	if err != nil || !result.Complete || !result.Final || !bytes.Equal(result.File, bytes.Join(chunks, nil)) {
		t.Fatalf("final retry did not complete file: %+v, %v", result, err)
	}
}

func TestCopilotResumableTrackerRejectsConflictsAndGaps(t *testing.T) {
	for _, test := range []struct {
		name, firstRange, secondRange string
		firstBody, secondBody         []byte
	}{
		{name: "overlap", firstRange: "bytes 0-5/20", secondRange: "bytes 5-10/20", firstBody: []byte("123456"), secondBody: []byte("789012")},
		{name: "length mismatch", firstRange: "bytes 0-5/20", secondRange: "bytes 6-10/20", firstBody: []byte("123456"), secondBody: []byte("7890")},
		{name: "oversize", firstRange: "bytes 0-4/20", secondRange: "bytes 5-5/26214401", firstBody: []byte("12345"), secondBody: []byte("6")},
	} {
		t.Run(test.name, func(t *testing.T) {
			tracker := newCopilotResumableTracker()
			copilotRegister(t, tracker)
			first := copilotChunkRequest(t, test.firstBody, test.firstRange, copilotTestUploadURL)
			if _, err := tracker.addChunk("endpoint", first, test.firstBody); err != nil {
				t.Fatal(err)
			}
			second := copilotChunkRequest(t, test.secondBody, test.secondRange, copilotTestUploadURL)
			if _, err := tracker.addChunk("endpoint", second, test.secondBody); err == nil {
				t.Fatal("invalid chunk was accepted")
			}
		})
	}
	tracker := newCopilotResumableTracker()
	copilotRegister(t, tracker)
	firstBody := []byte("abc")
	finalBody := []byte("def")
	first := copilotChunkRequest(t, firstBody, "bytes 0-2/10", copilotTestUploadURL)
	if _, err := tracker.addChunk("endpoint", first, firstBody); err != nil {
		t.Fatal(err)
	}
	final := copilotChunkRequest(t, finalBody, "bytes 9-11/12", copilotTestUploadURL)
	if _, err := tracker.addChunk("endpoint", final, finalBody); err == nil {
		t.Fatal("final chunk with a gap was accepted")
	}
}

func TestCopilotResumableTrackerBoundsAndExpiry(t *testing.T) {
	t.Run("chunk count", func(t *testing.T) {
		tracker := newCopilotResumableTracker()
		copilotRegister(t, tracker)
		for index := 0; index < copilotUploadMaxChunks; index++ {
			body := []byte{'x'}
			req := copilotChunkRequest(t, body, copilotRange(index, body, copilotUploadMaxChunks+1), copilotTestUploadURL)
			if _, err := tracker.addChunk("endpoint", req, body); err != nil {
				t.Fatal(err)
			}
		}
		body := []byte{'y'}
		req := copilotChunkRequest(t, body, copilotRange(copilotUploadMaxChunks, body, copilotUploadMaxChunks+1), copilotTestUploadURL)
		if _, err := tracker.addChunk("endpoint", req, body); err == nil {
			t.Fatal("chunk-count bound was exceeded")
		}
	})
	t.Run("aggregate capacity", func(t *testing.T) {
		tracker := newCopilotResumableTracker()
		copilotRegister(t, tracker)
		tracker.buffered = copilotUploadMaxBufferedBytes
		body := []byte("x")
		req := copilotChunkRequest(t, body, "bytes 0-0/1", copilotTestUploadURL)
		if _, err := tracker.addChunk("endpoint", req, body); err == nil {
			t.Fatal("aggregate memory bound was exceeded")
		}
	})
	t.Run("expiry", func(t *testing.T) {
		tracker := newCopilotResumableTracker()
		copilotRegister(t, tracker)
		body := []byte("x")
		req := copilotChunkRequest(t, body, "bytes 0-0/2", copilotTestUploadURL)
		if _, err := tracker.addChunk("endpoint", req, body); err != nil {
			t.Fatal(err)
		}
		tracker.mu.Lock()
		for _, session := range tracker.sessions {
			session.lastSeen = time.Now().Add(-copilotUploadTTL - time.Second)
		}
		tracker.mu.Unlock()
		if tracker.shouldInterceptHost("endpoint", "tenant-my.sharepoint.com") {
			t.Fatal("expired binding remained active")
		}
	})
}

func TestCopilotResumableRejectsInvalidGraphBinding(t *testing.T) {
	for _, uploadURL := range []string{
		"http://tenant-my.sharepoint.com/personal/example/_api/v2.0/drive/items/ABC/uploadSession?signed=secret",
		"https://example.com/personal/example/_api/v2.0/drive/items/ABC/uploadSession?signed=secret",
		"https://tenant-my.sharepoint.com/personal/example/_api/v2.0/drive/items/ABC/content?signed=secret",
	} {
		tracker := newCopilotResumableTracker()
		req, resp, body := copilotGraphResponse(t, uploadURL)
		if err := tracker.registerGraphResponse("endpoint", req, resp); err == nil {
			t.Fatalf("invalid upload URL accepted: %s", uploadURL)
		}
		restored, err := io.ReadAll(resp.Body)
		if err != nil || string(restored) != body {
			t.Fatalf("invalid Graph response was not restored: %v", err)
		}
	}
}
