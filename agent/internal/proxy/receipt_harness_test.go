package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/receipt"
)

func newReceiptEmitterForTest(t *testing.T, cfg receipt.EmitterConfig) *receipt.Emitter {
	t.Helper()
	emitter := receipt.NewEmitter(cfg)
	cleanupNativeAELForTest(t, emitter)
	return emitter
}

func cleanupNativeAELForTest(t *testing.T, emitter *receipt.Emitter) {
	t.Helper()
	t.Cleanup(func() {
		if err := emitter.AbortNativeAEL(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("abort native AEL: %v", err)
		}
	})
}

func cleanupReceiptShardSetForTest(t *testing.T, shards *receipt.ReceiptShardSet) {
	t.Helper()
	for _, emitter := range shards.Emitters() {
		cleanupNativeAELForTest(t, emitter)
	}
}

func cleanupProxyReceiptEmitterForTest(t *testing.T, p *Proxy) {
	t.Helper()
	t.Cleanup(func() {
		emitter := p.receiptEmitterPtr.Load()
		if err := emitter.AbortNativeAEL(); err != nil && !errors.Is(err, os.ErrClosed) {
			t.Errorf("abort current native AEL: %v", err)
		}
	})
}

func TestReceiptFilePathsFindNestedAEL(t *testing.T) {
	root := t.TempDir()
	nested := filepath.Join(root, "ael", "run", "recorders")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(nested, "pipelock.jsonl")
	if err := os.WriteFile(path, []byte("nested receipt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	paths, err := receiptFilePaths(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != path {
		t.Fatalf("receipt paths=%v want %q", paths, path)
	}
}

func TestNativeAELRecordPathDoesNotClassifyOrdinaryReceipts(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{name: "native AEL", path: filepath.Join(root, "ael", "run", "recorders", "pipelock.jsonl"), want: true},
		{name: "root receipt", path: filepath.Join(root, "receipts.jsonl")},
		{name: "nested receipt", path: filepath.Join(root, "nested", "receipts.jsonl")},
		{name: "other AEL JSONL", path: filepath.Join(root, "ael", "run", "recorders", "corrupt.jsonl")},
		{name: "receipt outside recorders", path: filepath.Join(root, "ael", "run", "other", "pipelock.jsonl")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isNativeAELRecordPath(root, tc.path); got != tc.want {
				t.Fatalf("isNativeAELRecordPath() = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestCoverageEmitterReleasesNestedAEL(t *testing.T) {
	emitter, _, _ := newCoverageEmitter(t, t.TempDir())
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatalf("open native AEL: %v", err)
	}
	// Deliberately rely on the shared helper's cleanup. On Windows an open
	// native AEL stream otherwise makes TempDir cleanup fail with a file lock.
}

func TestCoverageEmitterReleasesNestedAELAfterLegacyClose(t *testing.T) {
	emitter, rec, _ := newCoverageEmitter(t, t.TempDir())
	if err := emitter.EmitSessionOpen(); err != nil {
		t.Fatalf("open native AEL: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("close legacy recorder: %v", err)
	}
	// The shared cleanup must still release the independent native AEL stream.
}

func TestCoverageEmitterReleasesUnopenedNestedAEL(t *testing.T) {
	_, _, _ = newCoverageEmitter(t, t.TempDir())
	// NewEmitter creates the native AEL stream before EmitSessionOpen. Cleanup
	// must release that file even when no test opened the native AEL run.
}
