// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import "testing"

func TestWindowsReceiptGroupOwnerLockExcludesSecondWriter(t *testing.T) {
	dir := t.TempDir()
	first, err := acquireGroupOwner(dir)
	if err != nil {
		t.Fatalf("acquire first group owner: %v", err)
	}
	second, err := acquireGroupOwner(dir)
	if err == nil {
		_ = second.Close()
		t.Fatal("second group owner acquired the live ownership lock")
	}
	if err := unlockEvidenceFile(first); err != nil {
		t.Fatal(err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	reacquired, err := acquireGroupOwner(dir)
	if err != nil {
		t.Fatalf("reacquire after owner close: %v", err)
	}
	if err := reacquired.Close(); err != nil {
		t.Fatal(err)
	}
}
