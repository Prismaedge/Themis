package browserproto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBrowserMessageAcceptsBoundedInspectionText(t *testing.T) {
	message := validMessage()
	message.ArtifactKind = "attachment"
	message.Action = "file_select"
	message.MediaType = "application/pdf"
	message.Type = "complete"
	message.ContentSHA256 = strings.Repeat("a", 64)
	message.FileExtension = ".pdf"
	text := []byte("synthetic PDF text")
	message.InspectionTextBase64 = base64.StdEncoding.EncodeToString(text)
	sum := sha256.Sum256(text)
	message.InspectionTextSHA256 = hex.EncodeToString(sum[:])
	if err := ValidateMessage(message); err != nil {
		t.Fatal(err)
	}
	if message.ContentSHA256 != strings.Repeat("a", 64) {
		t.Fatal("inspection text changed the original transport digest")
	}
}

func TestBrowserMessageRejectsInvalidInspectionText(t *testing.T) {
	message := validMessage()
	message.ArtifactKind = "attachment"
	message.Action = "file_select"
	message.MediaType = "application/pdf"
	message.Type = "complete"
	message.ContentSHA256 = strings.Repeat("a", 64)
	message.FileExtension = "PDF"
	message.InspectionTextBase64 = base64.StdEncoding.EncodeToString([]byte("text"))
	message.InspectionTextSHA256 = strings.Repeat("b", 64)
	if err := ValidateMessage(message); err == nil {
		t.Fatal("invalid extension accepted")
	}
	message.FileExtension = ".pdf"
	if err := ValidateMessage(message); err == nil {
		t.Fatal("mismatched inspection digest accepted")
	}
	message.InspectionTextBase64 = base64.StdEncoding.EncodeToString(make([]byte, 512*1024+1))
	message.InspectionTextSHA256 = ""
	if err := ValidateMessage(message); err == nil {
		t.Fatal("oversized inspection text accepted")
	}
}
