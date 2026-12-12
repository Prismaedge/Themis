package numbat

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNormalizeGeminiEventCalculatesEntropyWithoutRawContent(t *testing.T) {
	raw := []byte(`{"record_type":"event","schema_version":"0.5.0","event_id":"evt-1","session_id":"sess-1","source_agent":"gemini","source_type":"hook","event_type":"file.read","timestamp":"2026-12-05T00:00:00Z","content":"` + strings.Repeat("aB3!", 128) + `"}`)
	event, ok, err := Normalize(raw, "endpoint-1")
	if err != nil || !ok {
		t.Fatalf("Normalize() ok=%v err=%v", ok, err)
	}
	if event.Decision.Attribution.Provider != "Gemini" {
		t.Fatal(event.Decision.Attribution.Provider)
	}
	if event.Decision.Sensor == nil || event.Decision.Sensor.Name != "numbat" || event.Decision.Sensor.EntropyBand == "" {
		t.Fatalf("sensor=%+v", event.Decision.Sensor)
	}
	encoded, _ := json.Marshal(event)
	if strings.Contains(string(encoded), "aB3!") {
		t.Fatal("raw Numbat content escaped")
	}
}

func TestNormalizeRejectsUnsupportedSchemaAndOversizeRecord(t *testing.T) {
	if _, _, err := Normalize([]byte(`{"schema_version":"9.0","record_type":"event"}`), "e"); err == nil {
		t.Fatal("unsupported schema accepted")
	}
	if _, _, err := Normalize(make([]byte, MaxRecordBytes+1), "e"); err == nil {
		t.Fatal("oversize record accepted")
	}
}

func TestNormalizeFindingAndProviderMappings(t *testing.T) {
	for source, provider := range map[string]string{"gemini": "Gemini", "copilot": "Microsoft Copilot", "vscode": "Microsoft Copilot", "kimi": "Kimi"} {
		raw := []byte(`{"record_type":"finding","schema_version":"0.5.0","finding_id":"fnd-1","session_id":"sess-1","source_agent":"` + source + `","source_type":"hook","rule_id":"dlp.test","severity":"high","title":"Synthetic finding","timestamp":"2026-12-05T00:00:00Z"}`)
		event, ok, err := Normalize(raw, "endpoint-1")
		if err != nil || !ok {
			t.Fatalf("%s Normalize() ok=%v err=%v", source, ok, err)
		}
		if event.Decision.Attribution.Provider != provider || len(event.Decision.Findings) != 1 {
			t.Fatalf("%s event=%+v", source, event)
		}
		if event.Decision.Findings[0].Source != "numbat" || event.Decision.Findings[0].Action != "observe" {
			t.Fatalf("finding=%+v", event.Decision.Findings[0])
		}
	}
}
