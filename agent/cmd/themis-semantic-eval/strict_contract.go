// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

func decodeStrictContractObject(data []byte, target any) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return nil, err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("contract must contain exactly one JSON object")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, err
	}
	return fields, nil
}

func requireContractFields(fields map[string]json.RawMessage, names ...string) error {
	for _, name := range names {
		value, exists := fields[name]
		if !exists || string(value) == "null" {
			return fmt.Errorf("missing required contract field %q", name)
		}
	}
	return nil
}

func (expected *expectation) UnmarshalJSON(data []byte) error {
	type plainExpectation expectation
	var decoded plainExpectation
	fields, err := decodeStrictContractObject(data, &decoded)
	if err != nil {
		return err
	}
	if contract, exists := fields["contract"]; exists && string(contract) != "null" {
		if err := requireContractFields(fields, "label", "abstain", "contract"); err != nil {
			return err
		}
	}
	*expected = expectation(decoded)
	return nil
}

func (contract *contractExpectation) UnmarshalJSON(data []byte) error {
	type plainContract contractExpectation
	var decoded plainContract
	fields, err := decodeStrictContractObject(data, &decoded)
	if err != nil {
		return err
	}
	if err := requireContractFields(fields,
		"raw_label", "min_confidence", "max_confidence", "instruction_boundary_risk",
		"goal_drift_risk", "phishing_risk", "sensitive_categories", "sensitivity",
		"data_movement", "possible_leakage", "rationale_code",
	); err != nil {
		return err
	}
	*contract = contractExpectation(decoded)
	return nil
}
