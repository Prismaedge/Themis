package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func proxySyntheticCSV(rows int) []byte {
	var body strings.Builder
	body.WriteString("customer_id,full_name,email,hkid,credit_card,address\n")
	for index := 0; index < rows; index++ {
		fmt.Fprintf(&body, "%d,Synthetic Person,user%d@example.com,AB1234567,4111111111111111,Synthetic Address\n", index, index)
	}
	return []byte(body.String())
}

func attachmentCarrier(t *testing.T, carrier string, data []byte) (string, []byte) {
	t.Helper()
	switch carrier {
	case "raw":
		return "text/csv", data
	case "json":
		return "application/json", []byte(`{"attachments":[{"contentBytes":"` + base64.StdEncoding.EncodeToString(data) + `"}]}`)
	case "multipart":
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		part, err := writer.CreateFormFile("file", "synthetic.csv")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(data); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return writer.FormDataContentType(), body.Bytes()
	default:
		t.Fatalf("unknown carrier %q", carrier)
		return "", nil
	}
}

func TestAIProviderAttachmentCarriers(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	for _, host := range []string{"copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft", "gemini.google.com"} {
		for _, carrier := range []string{"raw", "json", "multipart"} {
			t.Run(host+"/"+carrier, func(t *testing.T) {
				contentType, body := attachmentCarrier(t, carrier, proxySyntheticCSV(150))
				returned, result := scanRequestBody(context.Background(), BodyScanRequest{
					Body: bytes.NewReader(body), Scanner: core, MaxBytes: 5 * 1024 * 1024,
					ContentType: contentType, Host: host, Action: config.ActionWarn, AuditMode: true,
				})
				if returned == nil || result.Attachment == nil || result.Attachment.Rows != 150 || !result.Attachment.Restricted {
					t.Fatalf("attachment evidence missing for %s %s: %+v", host, carrier, result.Attachment)
				}
			})
		}
	}
}

func TestProviderAttachmentBudgetSupportsLargeCSV(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	body := proxySyntheticCSV(60000)
	if len(body) <= 5*1024*1024 || len(body) > 25*1024*1024 {
		t.Fatalf("test body does not exercise the bounded provider budget: %d", len(body))
	}
	returned, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body: bytes.NewReader(body), Scanner: core, MaxBytes: 5 * 1024 * 1024,
		ContentType: "text/csv", Host: "copilot.com", Action: config.ActionWarn, AuditMode: true,
	})
	if returned == nil || result.Attachment == nil || result.Attachment.Rows != 60000 || !result.Attachment.Restricted {
		t.Fatalf("large CSV evidence missing: %+v", result.Attachment)
	}
}
