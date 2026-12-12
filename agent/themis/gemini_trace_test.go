package themis

import (
	"bytes"
	"log"
	"net/url"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestGeminiProcessSessionTraceOmitsSensitiveValues(t *testing.T) {
	t.Setenv("THEMIS_PROVIDER_TRACE", "1")
	var output bytes.Buffer
	writer, prefix, flags := log.Writer(), log.Prefix(), log.Flags()
	log.SetOutput(&output)
	log.SetPrefix("")
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(writer); log.SetPrefix(prefix); log.SetFlags(flags) })
	target, _ := url.Parse("https://geminiweb-pa.clients6.google.com/v1/processSession?SID=private-channel-value")
	geminiProcessSessionMessages(observedRecord{
		surface: capture.SurfaceDLP,
		request: capture.CaptureRequest{Method: "POST", URL: target.String()},
		text:    "req0___data__=private-prompt-value",
	}, target)
	trace := output.String()
	if !strings.Contains(trace, "stage=request") {
		t.Fatalf("request parser trace is missing: %q", trace)
	}
	for _, forbidden := range []string{"private-channel-value", "private-prompt-value", "SID="} {
		if strings.Contains(trace, forbidden) {
			t.Fatalf("sensitive trace content %q: %q", forbidden, trace)
		}
	}
}
