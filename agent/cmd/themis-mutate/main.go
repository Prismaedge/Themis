// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Prismaedge/Themis/agent/internal/mutate"
)

func writeNew(path string, content []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	if _, err := file.Write(content); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func generateCommand(arguments []string) error {
	flags := flag.NewFlagSet("generate", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "Go source file")
	output := flags.String("output", "", "new mutation manifest")
	operators := flags.String("operators", "", "comma-separated operators")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *file == "" || *output == "" {
		return errors.New("generate requires --file and --output without positional arguments")
	}
	source, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	var selected []mutate.Operator
	if *operators != "" {
		for _, operator := range strings.Split(*operators, ",") {
			selected = append(selected, mutate.Operator(strings.TrimSpace(operator)))
		}
	}
	mutations, err := mutate.Generate(*file, source, selected)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(struct {
		Mutations []mutate.Mutation `json:"mutations"`
	}{Mutations: mutations}, "", "  ")
	if err != nil {
		return err
	}
	return writeNew(*output, append(encoded, '\n'))
}

func applyCommand(arguments []string) error {
	flags := flag.NewFlagSet("apply", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	file := flags.String("file", "", "Go source filename recorded in the manifest")
	mutationPath := flags.String("mutation", "", "single mutation JSON")
	input := flags.String("input", "", "input Go source")
	output := flags.String("output", "", "new mutated Go source")
	if err := flags.Parse(arguments); err != nil || flags.NArg() != 0 || *file == "" || *mutationPath == "" || *input == "" || *output == "" {
		return errors.New("apply requires --file, --mutation, --input, and --output")
	}
	encoded, err := os.ReadFile(*mutationPath)
	if err != nil {
		return err
	}
	var mutation mutate.Mutation
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&mutation); err != nil {
		return err
	}
	source, err := os.ReadFile(*input)
	if err != nil {
		return err
	}
	updated, err := mutate.Apply(*file, source, mutation)
	if err != nil {
		return err
	}
	return writeNew(*output, updated)
}

func run(arguments []string) int {
	if len(arguments) == 0 {
		return 2
	}
	var err error
	switch arguments[0] {
	case "generate":
		err = generateCommand(arguments[1:])
	case "apply":
		err = applyCommand(arguments[1:])
	default:
		return 2
	}
	if err != nil {
		message := err.Error()
		if len(message) > 300 {
			message = message[:300]
		}
		fmt.Fprintln(os.Stderr, message)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:]))
}
