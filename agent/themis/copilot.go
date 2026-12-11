// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"net/url"
	"strings"
	"time"
)

// decodeCopilotMessages extracts only real user/bot chat messages from Copilot
// SignalR frames. Progress, suggestions, network metadata, metrics and hints
// never become conversation messages.
func decodeCopilotMessages(record observedRecord) []geminiMessage {
	if record.text == "" || len(record.text) > maxGeminiPayload {
		return nil
	}
	target, err := url.Parse(record.request.URL)
	if err != nil || (target.Hostname() != "substrate.office.com" && target.Hostname() != "copilot.com") {
		return nil
	}
	var messages []geminiMessage
	seen := make(map[string]struct{})
	for _, frame := range strings.Split(record.text, "\x1e") {
		if strings.TrimSpace(frame) == "" {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(frame), &payload) != nil {
			continue
		}
		for _, pair := range copilotMessageRecords(payload) {
			author, _ := pair.message["author"].(string)
			text, _ := pair.message["text"].(string)
			messageType, _ := pair.message["messageType"].(string)
			if (author != "user" && author != "bot") || strings.TrimSpace(text) == "" || (messageType != "" && messageType != "Chat") {
				continue
			}
			session := copilotString(payload["conversationId"])
			if session == "" {
				session = copilotString(pair.parent["conversationId"])
			}
			if session == "" {
				session = target.Query().Get("ConversationId")
			}
			if session == "" {
				continue
			}
			requestID := copilotString(pair.message["requestId"])
			if requestID == "" {
				requestID = copilotString(pair.parent["requestId"])
			}
			if requestID == "" {
				requestID = copilotString(payload["requestId"])
			}
			source := copilotString(pair.message["messageId"])
			if source == "" {
				source = requestID
			}
			if source == "" {
				continue
			}
			direction := DirectionInbound
			if author == "user" {
				direction = DirectionOutbound
			}
			key := session + "\x00" + source + "\x00" + string(direction) + "\x00" + text
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			occurredAt, _ := time.Parse(time.RFC3339Nano, copilotString(pair.message["createdAt"]))
			if occurredAt.IsZero() {
				occurredAt, _ = time.Parse(time.RFC3339Nano, copilotString(pair.message["timestamp"]))
			}
			final := copilotString(pair.message["turnState"]) == "Completed" || pair.parent["isLastUpdate"] == true
			if item, ok := payload["item"].(map[string]any); ok && copilotString(item["turnState"]) == "Completed" {
				final = true
			}
			messages = append(messages, geminiMessage{sessionID: session, requestID: source, direction: direction, text: text, occurredAt: occurredAt, conversation: true, final: final})
		}
	}
	return messages
}

type copilotMessagePair struct {
	parent  map[string]any
	message map[string]any
}

func copilotMessageRecords(payload map[string]any) []copilotMessagePair {
	var output []copilotMessagePair
	if arguments, ok := payload["arguments"].([]any); ok {
		for _, value := range arguments {
			argument, ok := value.(map[string]any)
			if !ok {
				continue
			}
			if message, ok := argument["message"].(map[string]any); ok {
				output = append(output, copilotMessagePair{parent: argument, message: message})
			}
			output = append(output, copilotMessageList(argument)...)
		}
	}
	if item, ok := payload["item"].(map[string]any); ok {
		output = append(output, copilotMessageList(item)...)
	}
	return output
}

func copilotMessageList(parent map[string]any) []copilotMessagePair {
	var output []copilotMessagePair
	if messages, ok := parent["messages"].([]any); ok {
		for _, value := range messages {
			if message, ok := value.(map[string]any); ok {
				output = append(output, copilotMessagePair{parent: parent, message: message})
			}
		}
	}
	return output
}

func copilotString(value any) string {
	text, _ := value.(string)
	return text
}
