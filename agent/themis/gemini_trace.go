package themis

import (
	"crypto/sha256"
	"log"
	"os"
)

// geminiProcessTrace exposes parser stages and numeric counts only. It never
// logs query values, channel identifiers, prompt bytes, responses, or findings.
func geminiProcessTrace(record observedRecord, stage string, counts ...int) {
	geminiChannelTrace(record, stage, "", counts...)
}

func geminiChannelTrace(record observedRecord, stage, channel string, counts ...int) {
	if os.Getenv("THEMIS_PROVIDER_TRACE") != "1" {
		return
	}
	channelFingerprint := ""
	if channel != "" {
		digest := sha256.Sum256([]byte(channel))
		channelFingerprint = string(digest[:4])
	}
	log.Printf("gemini_process_trace stage=%s surface=%s method=%s input_bytes=%d channel_fp=%x counts=%v", stage, record.surface, record.request.Method, len(record.text), channelFingerprint, counts)
}

func traceFlag(value bool) int {
	if value {
		return 1
	}
	return 0
}
