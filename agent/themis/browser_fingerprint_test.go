package themis

import "testing"

func TestBrowserPromptFingerprint(t *testing.T) {
	got := BrowserPromptFingerprint("Themis\r\nCafe\u0301")
	want := "bacd119922f10b6b7629fd3220387ff30716caef140d546e7f51c326aa52c2a4"
	if got != want {
		t.Fatalf("fingerprint=%q want %q", got, want)
	}
	if BrowserPromptFingerprint("Themis\nCafé") != want {
		t.Fatal("canonical equivalents diverged")
	}
	if BrowserPromptFingerprint("different") == want {
		t.Fatal("different content collided")
	}
}

func TestBrowserPromptFingerprintCopilotInvisibleSuffix(t *testing.T) {
	const visible = "Evaluate this synthetic Copilot correlation fixture."
	if BrowserPromptFingerprint(visible+"\u200b\u200c") != BrowserPromptFingerprint(visible) {
		t.Fatal("Copilot's trailing zero-width formatting characters changed the prompt identity")
	}
	const interior = "Themis\u200bHub"
	if BrowserPromptFingerprint(interior) == BrowserPromptFingerprint("ThemisHub") {
		t.Fatal("interior formatting characters must not be removed")
	}
}
