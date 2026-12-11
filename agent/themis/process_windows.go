//go:build windows

// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ResolveProcessName resolves a Windows process name without reading process
// memory or command lines. A PID alone is attribution evidence, not proof that
// its network traffic was mediated.
func ResolveProcessName(pid int) string {
	if pid <= 0 {
		return ""
	}
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ProcessEntry32{Size: uint32(unsafe.Sizeof(windows.ProcessEntry32{}))}
	if err := windows.Process32First(snapshot, &entry); err != nil {
		return ""
	}
	for {
		if int(entry.ProcessID) == pid {
			return syscall.UTF16ToString(entry.ExeFile[:])
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			return ""
		}
	}
}
