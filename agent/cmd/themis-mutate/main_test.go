package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

const cliFixture = `package sample

func Check(x int) bool {
	if x >= 2 {
		return true
	}
	return false
}
`

func writeTestFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGenerateAndApplyCommands(t *testing.T) {
	directory := t.TempDir()
	sourcePath := filepath.Join(directory, "sample.go")
	manifestPath := filepath.Join(directory, "manifest.json")
	writeTestFile(t, sourcePath, []byte(cliFixture))
	if code := run([]string{"generate", "--file", sourcePath, "--output", manifestPath}); code != 0 {
		t.Fatalf("generate exit = %d", code)
	}
	if code := run([]string{"generate", "--file", sourcePath, "--output", manifestPath}); code == 0 {
		t.Fatal("existing manifest was overwritten")
	}
	var manifest struct {
		Mutations []json.RawMessage `json:"mutations"`
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Mutations) == 0 {
		t.Fatal("generated manifest is empty")
	}
	mutationPath := filepath.Join(directory, "mutation.json")
	writeTestFile(t, mutationPath, manifest.Mutations[0])
	inputPath := filepath.Join(directory, "input.go")
	outputPath := filepath.Join(directory, "mutant.go")
	writeTestFile(t, inputPath, []byte(cliFixture))
	if code := run([]string{"apply", "--file", sourcePath, "--mutation", mutationPath, "--input", inputPath, "--output", outputPath}); code != 0 {
		t.Fatalf("apply exit = %d", code)
	}
	if _, err := os.Stat(outputPath); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"apply", "--file", sourcePath, "--mutation", mutationPath, "--input", inputPath, "--output", outputPath}); code == 0 {
		t.Fatal("existing mutant was overwritten")
	}
}

func TestCommandsRejectMissingArguments(t *testing.T) {
	if code := run(nil); code == 0 {
		t.Fatal("missing command was accepted")
	}
	if code := run([]string{"generate"}); code == 0 {
		t.Fatal("incomplete generate command was accepted")
	}
	if code := run([]string{"apply"}); code == 0 {
		t.Fatal("incomplete apply command was accepted")
	}
}
