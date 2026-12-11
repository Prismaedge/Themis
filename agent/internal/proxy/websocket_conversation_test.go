// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/audit"
)

type conversationEventSink struct{ events []themis.Event }

func (*conversationEventSink) Name() string { return "test" }
func (s *conversationEventSink) Record(_ context.Context, event themis.Event) error {
	s.events = append(s.events, event)
	return nil
}

func TestWebSocketConversationFramesReachThemis(t *testing.T) {
	sink := &conversationEventSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observer := &themis.MediationObserver{Engine: engine, GatewayMode: true}
	relay := &wsRelay{proxy: &Proxy{captureObs: observer}, agent: agentAnonymous, clientIP: "10.128.1.194", requestID: "turn-1", targetURL: "wss://substrate.office.com/m365Copilot/Chathub/session?ConversationId=session-1"}
	prompt := `{"type":4,"target":"chat","arguments":[{"message":{"author":"user","text":"hello","messageType":"Chat","messageId":"user-1","requestId":"turn-1"}}]}`
	response := `{"type":2,"item":{"conversationId":"session-1","turnState":"Completed","messages":[{"author":"bot","text":"Hello! How can I help?","messageType":"Chat","messageId":"bot-1","requestId":"turn-1"}]}}`
	relay.observeWSConversationFrame(t.Context(), audit.DirectionClientToServer, []byte(prompt))
	relay.observeWSConversationFrame(t.Context(), audit.DirectionServerToClient, []byte(response))
	if len(sink.events) != 2 {
		t.Fatalf("conversation events = %d, want prompt and response", len(sink.events))
	}
	if sink.events[0].Decision.Direction != themis.DirectionOutbound || sink.events[1].Decision.Direction != themis.DirectionInbound {
		t.Fatalf("wrong message directions: %+v", sink.events)
	}
	if sink.events[0].RedactedText != "hello" || sink.events[1].RedactedText != "Hello! How can I help?" {
		t.Fatalf("unexpected redacted conversation: %+v", sink.events)
	}
	for _, event := range sink.events {
		if event.EndpointID != "10.128.1.194" || event.Decision.Attribution.Provider != "Microsoft Copilot" || event.Decision.SessionID != "session-1" {
			t.Fatalf("incorrect session attribution: %+v", event)
		}
	}
}
