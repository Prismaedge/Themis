package proxy

import (
	"bytes"
	"context"
	"mime/multipart"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestMultipartSelectsCSVDataPartInsteadOfMetadata(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	metadata, err := writer.CreateFormField("metadata")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := metadata.Write([]byte(`{"file":"customer-records.csv","id":123,"type":"text"}`)); err != nil {
		t.Fatal(err)
	}
	part, err := writer.CreateFormFile("file", "customer-records.csv")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write(proxySyntheticCSV(150)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	_, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body: bytes.NewReader(body.Bytes()), Scanner: core, MaxBytes: 5 * 1024 * 1024,
		ContentType: writer.FormDataContentType(), Host: "gemini.google.com", Action: config.ActionWarn, AuditMode: true,
	})
	if result.Attachment == nil || result.Attachment.Format != "csv" || result.Attachment.Rows != 150 {
		t.Fatalf("CSV data part was not selected: %+v", result.Attachment)
	}
}
