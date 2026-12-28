package mutate

import (
	"bytes"
	"reflect"
	"testing"
)

const operatorFixture = `package sample

func Check(x int, ok bool) bool {
	if x >= 2 && ok {
		return true
	}
	validate(x)
	return false
}
`

func requireMutation(t *testing.T, mutations []Mutation, operator Operator, before, after string) Mutation {
	t.Helper()
	for _, mutation := range mutations {
		if mutation.Operator == operator && mutation.Before == before && mutation.After == after {
			return mutation
		}
	}
	t.Fatalf("missing mutation %s %q -> %q", operator, before, after)
	return Mutation{}
}

func TestGenerateAndApplyOperators(t *testing.T) {
	source := []byte(operatorFixture)
	snapshot := append([]byte(nil), source...)
	mutations, err := Generate("sample.go", source, nil)
	if err != nil {
		t.Fatal(err)
	}
	requireMutation(t, mutations, NegateComparison, ">=", "<")
	requireMutation(t, mutations, NegateBoolean, "true", "false")
	requireMutation(t, mutations, NegateBoolean, "false", "true")
	requireMutation(t, mutations, BoundaryPlus, "2", "3")
	requireMutation(t, mutations, BoundaryMinus, "2", "1")
	requireMutation(t, mutations, RemoveCall, "validate(x)", "")
	for _, mutation := range mutations {
		mutated, err := Apply("sample.go", source, mutation)
		if err != nil {
			t.Fatalf("Apply(%s): %v", mutation.ID, err)
		}
		if bytes.Equal(mutated, source) {
			t.Fatalf("mutation %s did not change source", mutation.ID)
		}
	}
	if !bytes.Equal(source, snapshot) {
		t.Fatal("Generate or Apply mutated its input byte slice")
	}
	second, err := Generate("sample.go", source, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(mutations, second) {
		t.Fatal("mutation generation is not deterministic")
	}
}

func TestApplyRejectsStaleOrInvalidMutation(t *testing.T) {
	source := []byte(operatorFixture)
	mutations, err := Generate("sample.go", source, nil)
	if err != nil {
		t.Fatal(err)
	}
	mutation := mutations[0]
	if _, err := Apply("sample.go", []byte("package sample\n"), mutation); err == nil {
		t.Fatal("stale source hash was accepted")
	}
	bad := mutation
	bad.Before = "not-present"
	if _, err := Apply("sample.go", source, bad); err == nil {
		t.Fatal("mismatched replacement range was accepted")
	}
	bad = mutation
	bad.End = len(source) + 1
	if _, err := Apply("sample.go", source, bad); err == nil {
		t.Fatal("out-of-range mutation was accepted")
	}
}

func TestGenerateRejectsUnsupportedOperator(t *testing.T) {
	if _, err := Generate("sample.go", []byte(operatorFixture), []Operator{"unsupported"}); err == nil {
		t.Fatal("unsupported operator was accepted")
	}
}
