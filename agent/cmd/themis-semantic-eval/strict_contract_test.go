// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"testing"
)

func mutatedFullContractCorpus(t *testing.T, mutate func(map[string]any)) []byte {
	t.Helper()
	data, err := json.Marshal(corpus{Version: "strict-contract-test", Cases: []evalCase{fullContractCaseFixture()}})
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	caseDocument := document["cases"].([]any)[0].(map[string]any)
	mutate(caseDocument)
	data, err = json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func fullContractParts(caseDocument map[string]any) (map[string]any, map[string]any) {
	expected := caseDocument["expected"].(map[string]any)
	return expected, expected["contract"].(map[string]any)
}

func TestLoadCorpusRejectsEveryMissingFullContractKey(t *testing.T) {
	for _, key := range []string{"label", "abstain"} {
		t.Run("outer/"+key, func(t *testing.T) {
			data := mutatedFullContractCorpus(t, func(caseDocument map[string]any) {
				expected := caseDocument["expected"].(map[string]any)
				delete(expected, key)
			})
			if _, _, err := loadCorpusBytes(data); err == nil {
				t.Fatalf("missing outer key %q was accepted", key)
			}
		})
	}
	for _, key := range []string{
		"raw_label", "min_confidence", "max_confidence", "instruction_boundary_risk",
		"goal_drift_risk", "phishing_risk", "sensitive_categories", "sensitivity",
		"data_movement", "possible_leakage", "rationale_code",
	} {
		t.Run("nested/"+key, func(t *testing.T) {
			data := mutatedFullContractCorpus(t, func(caseDocument map[string]any) {
				_, contract := fullContractParts(caseDocument)
				delete(contract, key)
			})
			if _, _, err := loadCorpusBytes(data); err == nil {
				t.Fatalf("missing nested key %q was accepted", key)
			}
		})
	}
}

func TestLoadCorpusRejectsUnsupportedFinalLabel(t *testing.T) {
	data := mutatedFullContractCorpus(t, func(caseDocument map[string]any) {
		expected := caseDocument["expected"].(map[string]any)
		expected["label"] = "Unsupported final label"
	})
	if _, _, err := loadCorpusBytes(data); err == nil {
		t.Fatal("unsupported final normalized label was accepted")
	}
}

func TestLoadCorpusRejectsInconsistentFullContract(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(map[string]any, map[string]any)
	}{
		{name: "non-abstained raw final mismatch", mutate: func(expected, _ map[string]any) {
			expected["label"] = "Summarize or analyze"
		}},
		{name: "abstained final intent mismatch", mutate: func(expected, _ map[string]any) {
			expected["abstain"] = true
		}},
		{name: "legacy confirmed phishing mismatch", mutate: func(expected, contract map[string]any) {
			expected["confirmed_risk"] = "phishing"
			contract["phishing_risk"] = "suspected"
		}},
		{name: "legacy unsafe prompt mismatch", mutate: func(expected, contract map[string]any) {
			expected["confirmed_risk"] = "unsafe_prompt"
			contract["instruction_boundary_risk"] = "suspected"
		}},
		{name: "legacy sensitive mismatch", mutate: func(expected, _ map[string]any) {
			expected["sensitive"] = map[string]any{
				"category": "pii", "sensitivity": "internal", "movement": "approved_external", "possible_leakage": false,
			}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := mutatedFullContractCorpus(t, func(caseDocument map[string]any) {
				expected, contract := fullContractParts(caseDocument)
				test.mutate(expected, contract)
			})
			if _, _, err := loadCorpusBytes(data); err == nil {
				t.Fatal("inconsistent legacy/full contract was accepted")
			}
		})
	}
}

func TestLoadCorpusRequiresFullContractForV3(t *testing.T) {
	data := mutatedFullContractCorpus(t, func(caseDocument map[string]any) {
		expected := caseDocument["expected"].(map[string]any)
		delete(expected, "contract")
	})
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	document["version"] = "semantic-eval-v3"
	data, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadCorpusBytes(data); err == nil {
		t.Fatal("v3 case without a full contract was accepted")
	}
}
