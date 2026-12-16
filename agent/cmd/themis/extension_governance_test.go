package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

const governedExtensionID = "lgcmhecfokmbihbepahpgjkjgdhkddfk"

func TestNativeExtensionDisableAndAllowProjection(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	disable := themis.ChannelPolicy{
		ID: "extension-disable", Name: "Disable Themis Browser Sensor", Channel: "browser_extension", RuleType: "extensions", EventType: "extension",
		Enabled: true, Action: "block", ActivityActions: []string{"connect"}, ExtensionIDs: []string{governedExtensionID}, ExtensionStores: []string{"local"}, ExtensionPermissions: []string{"nativeMessaging"}, MinimumAgentVersion: "0.1.22",
	}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{promptChannelPolicy("warn"), disable}, "native-extensions-v1"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THEMIS_API_TOKEN", "extension-test-token")
	handler := newBrowserObservationHandler(engine, nil).(*browserObservationHandler)
	post := func(message browserproto.Message) browserproto.Response {
		t.Helper()
		body, err := json.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/v1/browser/observations", bytes.NewReader(body))
		request.Header.Set("Authorization", "Bearer extension-test-token")
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("HTTP status=%d body=%s", recorder.Code, recorder.Body.String())
		}
		var response browserproto.Response
		if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		return response
	}
	config := browserTestMessage()
	config.Type = "config"
	config.DeclaredSize = 0
	config.ExtensionID = governedExtensionID
	response := post(config)
	if response.PromptGate == nil || !response.PromptGate.Disabled || response.PromptGate.Hold || response.PromptGate.FailClosed {
		t.Fatalf("disabled gate=%+v", response.PromptGate)
	}

	chunk := browserTestMessage()
	chunk.Type = "chunk"
	chunk.ExtensionID = governedExtensionID
	chunk.Sequence = 0
	chunk.ContentBase64 = base64.StdEncoding.EncodeToString([]byte("Test"))
	response = post(chunk)
	if response.ReasonCode != "inspection_disabled" || response.Decision != nil {
		t.Fatalf("disabled content response=%+v", response)
	}
	if handler.attempts.buffered != 0 || len(sink.events) != 0 {
		t.Fatalf("disabled content was retained or inspected: buffered=%d events=%d", handler.attempts.buffered, len(sink.events))
	}

	other := config
	other.ExtensionID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	response = post(other)
	if response.PromptGate == nil || response.PromptGate.Disabled || !response.PromptGate.Hold {
		t.Fatalf("nonmatching extension gate=%+v", response.PromptGate)
	}

	disable.Action = "off"
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{promptChannelPolicy("warn"), disable}, "native-extensions-allow-v1"); err != nil {
		t.Fatal(err)
	}
	response = post(config)
	if response.PromptGate == nil || response.PromptGate.Disabled || !response.PromptGate.Hold {
		t.Fatalf("allowed extension gate=%+v", response.PromptGate)
	}
	start := browserTestMessage()
	start.ExtensionID = governedExtensionID
	response = post(start)
	if response.Status != browserproto.StatusObserved || response.ReasonCode == "inspection_disabled" {
		t.Fatalf("allowed native attempt=%+v", response)
	}

	invalid := config
	invalid.ExtensionID = "invalid-extension-id"
	response = post(invalid)
	if response.Status != browserproto.StatusIncomplete || response.ReasonCode != "invalid_stream" {
		t.Fatalf("invalid extension identity response=%+v", response)
	}
}
