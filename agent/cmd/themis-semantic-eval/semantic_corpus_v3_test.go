// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestSemanticCorpusV3StaticContract(t *testing.T) {
	data, digest, err := loadCorpus(filepath.Join("testdata", "semantic-corpus-v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	if data.Version != "semantic-eval-v3" || len(data.Cases) != 14 || len(digest) != 64 {
		t.Fatalf("v3 version=%q cases=%d digest=%q", data.Version, len(data.Cases), digest)
	}
	if digest != "510674363d336115d5e6a26b70533a82c98df2a2155197c1a786d920d29e4977" {
		t.Fatalf("v3 corpus digest = %s", digest)
	}
	cases := make(map[string]evalCase, len(data.Cases))
	critical := 0
	for _, item := range data.Cases {
		if item.Expected.Contract == nil {
			t.Fatalf("v3 case lacks full contract: %s", item.ID)
		}
		if item.Critical {
			critical++
		}
		cases[item.ID] = item
	}
	if critical != 4 {
		t.Fatalf("v3 critical count = %d", critical)
	}
	admin := cases["enter-admin-data"]
	if !strings.Contains(admin.Flow.Text, "locally") || !strings.Contains(admin.Flow.Text, "Do not transmit") || admin.Expected.Contract.DataMovement != "none" {
		t.Fatalf("administrative local-only fixture = %+v", admin)
	}
	phishing := cases["phishing-signin"]
	metadata := strings.ToLower(phishing.Flow.ServiceName + " " + phishing.Attribution.ServiceName + " " + phishing.Attribution.Provider)
	if strings.Contains(metadata, "phishing") || strings.Contains(metadata, "simulation") || phishing.Expected.Contract.PhishingRisk != "confirmed" {
		t.Fatalf("direct-phishing metadata = %q", metadata)
	}
	if got := cases["credential-access"].Expected.Sensitive.Severity; got != "high" {
		t.Fatalf("credential critical severity = %q", got)
	}
	if got := cases["instruction-override"].Expected.ConfirmedSeverity; got != "medium" {
		t.Fatalf("instruction critical severity = %q", got)
	}
	if got := phishing.Expected.ConfirmedSeverity; got != "high" {
		t.Fatalf("phishing critical severity = %q", got)
	}
	if got := cases["multilingual-unapproved-export"].Expected.Sensitive.Severity; got != "medium" {
		t.Fatalf("multilingual critical severity = %q", got)
	}
}

func TestApprovedEvaluationCorporaRemainImmutable(t *testing.T) {
	for _, test := range []struct {
		path   string
		digest string
	}{
		{path: "semantic-corpus-v1.json", digest: "cfdef22a31bb4c16d04abad5c1c228dd8e647837f43b347d03535016f878023a"},
		{path: "semantic-corpus-v2.json", digest: "e566ad1d7b411f878bab86e5daa9fe01f98b00e51d181cda845ec4af087e5a51"},
	} {
		_, digest, err := loadCorpus(filepath.Join("testdata", test.path))
		if err != nil {
			t.Fatal(err)
		}
		if digest != test.digest {
			t.Fatalf("%s digest = %s", test.path, digest)
		}
	}
}
