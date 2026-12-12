package main

import (
	"context"
	"testing"
)

func TestLegacyOfficeReaderRejectsUnsupportedFormats(t *testing.T) {
	for _, extension := range []string{".docx", ".pdf", ".txt", ".exe", ""} {
		if _, err := readLegacyOfficeText(t.Context(), []byte("synthetic"), extension); err == nil {
			t.Fatalf("unsupported extension %q accepted", extension)
		}
	}
}

func TestLegacyOfficeReaderHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := readLegacyOfficeText(ctx, []byte("synthetic"), ".doc"); err == nil {
		t.Fatal("canceled legacy inspection returned clean text")
	}
}
