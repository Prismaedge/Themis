package attachment

import (
	"context"
	"os"
	"testing"
)

func TestJSONMetadataIsNotMisclassifiedAsCSV(t *testing.T) {
	evidence := Inspect(context.Background(), []byte(`{"file":"customer-records.csv","id":123,"type":"text"}`), Options{MaxBytes: 1024, ContentType: "application/json"})
	if evidence.Format != "txt" {
		t.Fatalf("JSON metadata was misclassified as CSV: %+v", evidence)
	}
}

func TestSyntheticArchiveRecognitionAndNestedCSV(t *testing.T) {
	data, err := os.ReadFile("C:/Users/tsupport/Documents/kimi/tasks/2026-11-20/01-12-26-5b132b19/verification/themis-synthetic-upload-test-pack.zip")
	if err != nil {
		t.Fatal(err)
	}
	evidence := Inspect(context.Background(), data, Options{MaxBytes: 25 * 1024 * 1024, ContentType: "application/x-www-form-urlencoded"})
	if evidence.Format != "zip" {
		t.Fatalf("archive was not recognized as ZIP: %+v", evidence)
	}
	if !evidence.Restricted || evidence.Rows < 150 {
		t.Fatalf("nested CSV evidence was not aggregated: %+v", evidence)
	}
}
