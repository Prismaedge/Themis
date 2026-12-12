package proxy

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestAIAttachmentBudgetIsProviderScopedAndBounded(t *testing.T) {
	if got := aiAttachmentBodyBudget("copilot.com", 5*1024*1024); got != 25*1024*1024 {
		t.Fatalf("Copilot budget = %d", got)
	}
	if got := aiAttachmentBodyBudget("copilot.microsoft.com", 5*1024*1024); got != 25*1024*1024 {
		t.Fatalf("legacy Copilot budget = %d", got)
	}
	if got := aiAttachmentBodyBudget("copilot.cloud.microsoft", 5*1024*1024); got != 25*1024*1024 {
		t.Fatalf("cloud Copilot budget = %d", got)
	}
	if got := aiAttachmentBodyBudget("gemini.google.com", 5*1024*1024); got != 25*1024*1024 {
		t.Fatalf("Gemini budget = %d", got)
	}
	if got := aiAttachmentBodyBudget("push.clients6.google.com", 5*1024*1024); got != 25*1024*1024 {
		t.Fatalf("Gemini upload budget = %d", got)
	}
	if got := aiAttachmentBodyBudget("example.com", 5*1024*1024); got != 5*1024*1024 {
		t.Fatalf("unrelated host budget changed = %d", got)
	}
	if got := aiAttachmentBodyBudget("copilot.com", 64*1024*1024); got != 64*1024*1024 {
		t.Fatalf("larger explicit operator budget was reduced = %d", got)
	}
}

func TestAttachmentHostOverridesOnlyArtifactProfiling(t *testing.T) {
	req := BodyScanRequest{Host: "tenant-my.sharepoint.com", AttachmentHost: "copilot.cloud.microsoft", MaxBytes: 5 * 1024 * 1024}
	if got := aiAttachmentBodyBudget(req.attachmentHost(), req.MaxBytes); got != 25*1024*1024 {
		t.Fatalf("attachment budget = %d", got)
	}
	if isAIAttachmentHost(req.Host) {
		t.Fatal("SharePoint became a generic attachment host")
	}
	if req.attachmentHost() != "copilot.cloud.microsoft" {
		t.Fatalf("attachment profile host = %q", req.attachmentHost())
	}
}

func TestCopilotCSVProducesStructuredAttachmentFindingInShadowMode(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	var body strings.Builder
	body.WriteString("customer_id,full_name,email,hkid,credit_card,address\n")
	for index := 0; index < 150; index++ {
		fmt.Fprintf(&body, "%d,Synthetic Person,user%d@example.com,AB1234567,4111111111111111,Synthetic Address\n", index, index)
	}
	returned, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body: bytes.NewReader([]byte(body.String())), Scanner: core, MaxBytes: 5 * 1024 * 1024,
		ContentType: "text/csv", Host: "copilot.com", Action: config.ActionWarn, AuditMode: true,
	})
	if returned == nil || result.Attachment == nil || result.Attachment.Rows != 150 || !result.Attachment.Restricted {
		t.Fatalf("attachment evidence missing: %+v", result.Attachment)
	}
	findings := bodyScanToFindings(result)
	found := false
	for _, finding := range findings {
		found = found || finding.Attachment != nil
	}
	if !found {
		t.Fatalf("attachment evidence did not reach capture findings: %+v", findings)
	}
	serialized := fmt.Sprintf("%+v", findings)
	if strings.Contains(serialized, "Synthetic Person") || strings.Contains(serialized, "user0@example.com") {
		t.Fatalf("raw attachment value escaped into findings: %s", serialized)
	}
}
