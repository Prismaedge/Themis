package attachment

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func syntheticCSV(rows int) []byte {
	var body strings.Builder
	body.WriteString("customer_id,full_name,email,hkid,credit_card,address\n")
	for index := 0; index < rows; index++ {
		fmt.Fprintf(&body, "%d,Synthetic Person,user%d@example.com,AB1234567,4111111111111111,Synthetic Address\n", index, index)
	}
	return []byte(body.String())
}

func TestInspectCSVProfilesStructuredEvidenceWithoutRawValues(t *testing.T) {
	evidence := Inspect(context.Background(), syntheticCSV(150), Options{MaxBytes: 1 << 20, ContentType: "text/csv"})
	if evidence.Format != "csv" || !evidence.Complete || evidence.Rows != 150 || !evidence.Restricted {
		t.Fatalf("unexpected CSV evidence: %+v", evidence)
	}
	if len(evidence.SensitiveColumns) < 4 || evidence.SHA256 == "" {
		t.Fatalf("structured evidence missing: %+v", evidence)
	}
	for _, column := range evidence.SensitiveColumns {
		seen := make(map[string]bool)
		for index, category := range column.Categories {
			if seen[category] {
				t.Fatalf("duplicate category %q in column %d: %+v", category, column.Index, column.Categories)
			}
			seen[category] = true
			if index > 0 && column.Categories[index-1] > category {
				t.Fatalf("categories are not sorted in column %d: %+v", column.Index, column.Categories)
			}
		}
	}
	serialized, _ := json.Marshal(evidence)
	for _, forbidden := range []string{"Synthetic Person", "user0@example.com", "AB1234567", "4111111111111111"} {
		if strings.Contains(string(serialized), forbidden) {
			t.Fatalf("raw CSV value escaped into evidence: %s", serialized)
		}
	}
}

func TestInspectTXTIsFullyCovered(t *testing.T) {
	evidence := Inspect(context.Background(), []byte("first ordinary line\nsecond ordinary line\n"), Options{MaxBytes: 1024, ContentType: "text/plain"})
	if evidence.Format != "txt" || !evidence.Complete || evidence.Rows != 2 || evidence.Restricted {
		t.Fatalf("unexpected TXT evidence: %+v", evidence)
	}
}

func TestInspectOfficeFormats(t *testing.T) {
	for _, test := range []struct{ name, format string }{{"pandoc-clean.docx", "docx"}, {"clean.xlsx", "xlsx"}, {"clean.pptx", "pptx"}} {
		t.Run(test.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "fileinspect", "testdata", test.name))
			if err != nil {
				t.Fatal(err)
			}
			evidence := Inspect(context.Background(), data, Options{MaxBytes: len(data) + 1, ContentType: "application/octet-stream"})
			if evidence.Format != test.format || !evidence.Complete {
				t.Fatalf("unexpected Office evidence: %+v", evidence)
			}
		})
	}
}

func TestInspectPDFReportsMetadataOnlyCoverage(t *testing.T) {
	evidence := Inspect(context.Background(), []byte("%PDF-1.4\n%synthetic"), Options{MaxBytes: 1024, ContentType: "application/pdf"})
	if evidence.Format != "pdf" || evidence.Complete || evidence.Coverage != "metadata_only" || evidence.Reason == "" {
		t.Fatalf("PDF coverage was not explicit: %+v", evidence)
	}
}

func TestInspectEnforcesBoundedBudget(t *testing.T) {
	evidence := Inspect(context.Background(), syntheticCSV(10), Options{MaxBytes: 16, ContentType: "text/csv"})
	if evidence.Complete || evidence.Reason == "" {
		t.Fatalf("oversize evidence was not explicit: %+v", evidence)
	}
}

func TestInspectJSONBase64Attachment(t *testing.T) {
	payload := []byte(`{"attachments":[{"contentBytes":"` + base64.StdEncoding.EncodeToString(syntheticCSV(150)) + `"}]}`)
	evidence := Inspect(context.Background(), payload, Options{MaxBytes: 1 << 20, ContentType: "application/json"})
	if evidence.Format != "csv" || !evidence.Complete || evidence.Rows != 150 || !evidence.Restricted {
		t.Fatalf("JSON attachment evidence missing: %+v", evidence)
	}
}

func TestInspectCSVHKIDRequiresValidCheckDigit(t *testing.T) {
	data := []byte("hkid\nA123456(3)\nA123456(7)\n")
	evidence := Inspect(context.Background(), data, Options{MaxBytes: 1024, ContentType: "text/csv"})
	if len(evidence.SensitiveColumns) != 1 {
		t.Fatalf("unexpected columns: %+v", evidence.SensitiveColumns)
	}
	column := evidence.SensitiveColumns[0]
	if column.NonEmptyValues != 2 || column.PatternMatches["hkid_shape"] != 1 {
		t.Fatalf("shape-only candidate was not excluded: %+v", column)
	}
}
