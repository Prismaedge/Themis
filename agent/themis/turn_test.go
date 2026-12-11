// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"testing"
)

func TestSemanticEvidenceUsesCompletedTurnWithoutPartialChunks(t *testing.T) {
	encoded, err := semanticEvidence(Flow{
		Transport: TransportHTTP, Direction: DirectionOutbound, Host: "gemini.google.com",
		Turn: &ConversationTurn{OutboundText: "Benchmark task", InboundText: "Latest cumulative response", Complete: true, OutboundEvents: 1, InboundEvents: 20},
	}, Attribution{Provider: "Gemini"}, 8000)
	if err != nil {
		t.Fatal(err)
	}
	var evidence map[string]any
	if err := json.Unmarshal(encoded, &evidence); err != nil {
		t.Fatal(err)
	}
	if _, exists := evidence["redacted_content"]; exists {
		t.Fatal("single-message content duplicated the completed turn")
	}
	turn, ok := evidence["conversation_turn"].(map[string]any)
	if !ok || turn["outbound_text"] != "Benchmark task" || turn["inbound_text"] != "Latest cumulative response" || turn["complete"] != true || turn["inbound_events"] != float64(20) {
		t.Fatalf("conversation turn = %+v", turn)
	}
}
