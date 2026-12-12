// Copyright 2026 Pipelock contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package recorder

import "os"

func tryLockReceiptGroupOwner(f *os.File) (bool, error) {
	return tryLockEvidenceFileForExpiry(f)
}
