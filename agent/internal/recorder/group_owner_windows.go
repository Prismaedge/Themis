// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package recorder

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// tryLockReceiptGroupOwner uses a real exclusive lock only on the dedicated
// ownership marker. Unlike evidence data files, this marker is never appended
// to, so LockFileEx cannot conflict with the owner's own writes. Closing the
// handle releases the lock, including error and process-exit paths.
func tryLockReceiptGroupOwner(f *os.File) (bool, error) {
	err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{})
	if err == nil {
		return true, nil
	}
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return false, nil
	}
	return false, err
}
