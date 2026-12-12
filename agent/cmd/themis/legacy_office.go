package main

import (
	"context"
	_ "embed"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

//go:embed readers/Read-LegacyOffice.ps1
var legacyOfficeReader string

func readLegacyOfficeText(ctx context.Context, data []byte, extension string) ([]byte, error) {
	var kind string
	switch extension {
	case ".doc":
		kind = "word"
	case ".xls":
		kind = "excel"
	case ".ppt":
		kind = "ppt"
	default:
		return nil, fmt.Errorf("unsupported legacy Office extension")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	directory, err := os.MkdirTemp("", "themis-legacy-office-")
	if err != nil {
		return nil, fmt.Errorf("create legacy inspection workspace")
	}
	defer os.RemoveAll(directory)
	artifactPath := filepath.Join(directory, "artifact"+extension)
	if err := os.WriteFile(artifactPath, data, 0o600); err != nil {
		return nil, fmt.Errorf("stage legacy inspection artifact")
	}
	readerPath := filepath.Join(directory, "reader.ps1")
	if err := os.WriteFile(readerPath, []byte(legacyOfficeReader), 0o600); err != nil {
		return nil, fmt.Errorf("stage legacy inspection reader")
	}
	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", readerPath, "-FilePath", artifactPath, "-Kind", kind)
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("legacy Office text extraction unavailable")
	}
	text, err := base64.StdEncoding.DecodeString(string(output))
	if err != nil || len(text) == 0 || len(text) > browserproto.MaxInspectionTextBytes || !utf8.Valid(text) {
		return nil, fmt.Errorf("legacy Office text extraction unsupported")
	}
	return text, nil
}
