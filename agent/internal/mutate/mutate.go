// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package mutate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"math"
	"sort"
	"strconv"
	"strings"
)

type Operator string

const (
	NegateComparison Operator = "comparison_negation"
	NegateBoolean    Operator = "boolean_negation"
	BoundaryPlus     Operator = "boundary_increment"
	BoundaryMinus    Operator = "boundary_decrement"
	RemoveCall       Operator = "validation_call_removal"
)

type Mutation struct {
	ID           string   `json:"mutation_id"`
	File         string   `json:"file"`
	Operator     Operator `json:"operator"`
	Start        int      `json:"start_byte"`
	End          int      `json:"end_byte"`
	Before       string   `json:"before"`
	After        string   `json:"after"`
	SourceSHA256 string   `json:"source_sha256"`
}

func allOperators() []Operator {
	return []Operator{NegateComparison, NegateBoolean, BoundaryPlus, BoundaryMinus, RemoveCall}
}

func sourceHash(source []byte) string {
	digest := sha256.Sum256(source)
	return hex.EncodeToString(digest[:])
}

func mutationID(filename string, start, end int, operator Operator, before, after, hash string) string {
	identity := fmt.Sprintf("%s\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s", filename, start, end, operator, before, after, hash)
	digest := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(digest[:])[:16]
}

func Generate(filename string, source []byte, operators []Operator) ([]Mutation, error) {
	if len(operators) == 0 {
		operators = allOperators()
	}
	enabled := make(map[Operator]bool, len(operators))
	for _, operator := range operators {
		valid := false
		for _, candidate := range allOperators() {
			if operator == candidate {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("unsupported mutation operator %q", operator)
		}
		enabled[operator] = true
	}
	files := token.NewFileSet()
	hash := sourceHash(source)
	mutations := make([]Mutation, 0)
	add := func(start, end int, operator Operator, after string) {
		if start < 0 || end < start || end > len(source) {
			return
		}
		before := string(source[start:end])
		mutations = append(mutations, Mutation{
			ID: mutationID(filename, start, end, operator, before, after, hash), File: filename,
			Operator: operator, Start: start, End: end, Before: before, After: after, SourceSHA256: hash,
		})
	}
	// Parse with byte offsets so every mutation can be replayed and hash-checked.
	parsed, err := parser.ParseFile(files, filename, source, parser.AllErrors)
	if err != nil {
		return nil, err
	}
	offset := func(position token.Pos) int { return files.Position(position).Offset }
	comparison := map[token.Token]token.Token{
		token.EQL: token.NEQ, token.NEQ: token.EQL, token.LSS: token.GEQ,
		token.LEQ: token.GTR, token.GTR: token.LEQ, token.GEQ: token.LSS,
	}
	ast.Inspect(parsed, func(node ast.Node) bool {
		switch value := node.(type) {
		case *ast.BinaryExpr:
			if enabled[NegateComparison] {
				if replacement, exists := comparison[value.Op]; exists {
					start := offset(value.OpPos)
					add(start, start+len(value.Op.String()), NegateComparison, replacement.String())
				}
			}
		case *ast.Ident:
			if enabled[NegateBoolean] && (value.Name == "true" || value.Name == "false") {
				replacement := "true"
				if value.Name == "true" {
					replacement = "false"
				}
				add(offset(value.Pos()), offset(value.End()), NegateBoolean, replacement)
			}
		case *ast.BasicLit:
			if value.Kind != token.INT || !decimalInteger(value.Value) {
				break
			}
			integer, parseErr := strconv.ParseInt(value.Value, 10, 64)
			if parseErr != nil {
				break
			}
			if enabled[BoundaryPlus] && integer < math.MaxInt64 {
				add(offset(value.Pos()), offset(value.End()), BoundaryPlus, strconv.FormatInt(integer+1, 10))
			}
			if enabled[BoundaryMinus] {
				add(offset(value.Pos()), offset(value.End()), BoundaryMinus, strconv.FormatInt(integer-1, 10))
			}
		case *ast.ExprStmt:
			if enabled[RemoveCall] {
				if _, exists := value.X.(*ast.CallExpr); exists {
					add(offset(value.Pos()), offset(value.End()), RemoveCall, "")
				}
			}
		}
		return true
	})
	sort.Slice(mutations, func(left, right int) bool {
		if mutations[left].Start != mutations[right].Start {
			return mutations[left].Start < mutations[right].Start
		}
		if mutations[left].End != mutations[right].End {
			return mutations[left].End < mutations[right].End
		}
		return mutations[left].ID < mutations[right].ID
	})
	return mutations, nil
}

func decimalInteger(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune("0123456789", character) {
			return false
		}
	}
	return true
}

func Apply(filename string, source []byte, mutation Mutation) ([]byte, error) {
	if mutation.File != filename {
		return nil, errors.New("mutation file does not match input file")
	}
	if sourceHash(source) != mutation.SourceSHA256 {
		return nil, errors.New("mutation source hash does not match input")
	}
	if mutation.Start < 0 || mutation.End < mutation.Start || mutation.End > len(source) {
		return nil, errors.New("mutation range is outside the input")
	}
	if string(source[mutation.Start:mutation.End]) != mutation.Before {
		return nil, errors.New("mutation replacement range does not match input")
	}
	updated := make([]byte, 0, len(source)-len(mutation.Before)+len(mutation.After))
	updated = append(updated, source[:mutation.Start]...)
	updated = append(updated, mutation.After...)
	updated = append(updated, source[mutation.End:]...)
	formatted, err := format.Source(updated)
	if err != nil {
		return nil, err
	}
	return formatted, nil
}
