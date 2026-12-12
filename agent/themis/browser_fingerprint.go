package themis

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const browserPromptDomain = "themis-browser-prompt-v1\x00"

func BrowserPromptFingerprint(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = norm.NFC.String(text)
	// Copilot's contenteditable editor can append U+200B/U+200C formatting
	// markers that the provider removes from the submitted prompt.
	text = strings.TrimRight(text, "\u200b\u200c")
	sum := sha256.Sum256([]byte(browserPromptDomain + text))
	return hex.EncodeToString(sum[:])
}
