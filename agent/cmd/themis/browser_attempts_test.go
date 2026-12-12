package main

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func browserTestMessage() browserproto.Message {
	return browserproto.Message{SchemaVersion: 1, Type: "start", AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679", Provider: "gemini", Action: "submit", ArtifactKind: "prompt", ExtensionVersion: "0.1.0", MediaType: "text/plain", DeclaredSize: 4}
}

func TestAttemptRejectsGapAndDigestMismatch(t *testing.T) {
	store := newBrowserAttemptStore()
	start := browserTestMessage()
	if got := store.Apply(context.Background(), start); got.Status != "observed" {
		t.Fatalf("start=%+v", got)
	}
	chunk := start
	chunk.Type = "chunk"
	chunk.Sequence = 1
	chunk.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("Test"))
	if got := store.Apply(context.Background(), chunk); got.ReasonCode != "invalid_stream" {
		t.Fatalf("gap=%+v", got)
	}
	if got := store.Apply(context.Background(), start); got.Status != "observed" {
		t.Fatalf("restart=%+v", got)
	}
	chunk.Sequence = 0
	if got := store.Apply(context.Background(), chunk); got.Status != "observed" {
		t.Fatalf("chunk=%+v", got)
	}
	complete := start
	complete.Type = "complete"
	complete.ContentSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if got := store.Apply(context.Background(), complete); got.ReasonCode != "digest_mismatch" {
		t.Fatalf("digest=%+v", got)
	}
	if store.buffered != 0 {
		t.Fatalf("failed attempt retained %d bytes", store.buffered)
	}
}

func TestAttemptDuplicateCompletionReleasesContent(t *testing.T) {
	store := newBrowserAttemptStore()
	start := browserTestMessage()
	store.Apply(context.Background(), start)
	chunk := start
	chunk.Type = "chunk"
	chunk.Sequence = 0
	chunk.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("Test"))
	store.Apply(context.Background(), chunk)
	complete := start
	complete.Type = "complete"
	complete.ContentSHA256 = "532eaabd9574880dbf76b9b8cc00832c20a6ec113d682299550d7a6e0f345e25"
	first := store.Apply(context.Background(), complete)
	if first.Status != "observed" {
		t.Fatalf("complete=%+v", first)
	}
	if _, ok := store.TakeCompleted(start.AttemptID); !ok {
		t.Fatal("completed content unavailable")
	}
	if store.buffered != 0 {
		t.Fatalf("completed content retained %d bytes", store.buffered)
	}
	if second := store.Apply(context.Background(), complete); second != first {
		t.Fatalf("duplicate completion=%+v want %+v", second, first)
	}
}

func TestAttemptExpiryReleasesContent(t *testing.T) {
	store := newBrowserAttemptStore()
	now := time.Now()
	store.now = func() time.Time { return now }
	start := browserTestMessage()
	store.Apply(context.Background(), start)
	chunk := start
	chunk.Type = "chunk"
	chunk.Sequence = 0
	chunk.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("Test"))
	store.Apply(context.Background(), chunk)
	now = now.Add(browserAttemptTTL + time.Second)
	store.Apply(context.Background(), browserTestMessage())
	if store.buffered != 0 {
		t.Fatalf("expired content retained %d bytes", store.buffered)
	}
}
