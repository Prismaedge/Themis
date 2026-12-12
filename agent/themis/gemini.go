// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/url"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

const maxGeminiPayload = 2 << 20

type geminiMessage struct {
	sessionID    string
	requestID    string
	channelID    string
	direction    Direction
	text         string
	occurredAt   time.Time
	conversation bool
	deferSession bool
	final        bool
}

// decodeGeminiMessages decodes only confirmed chat structures. It never returns
// request credentials, channel tokens, or raw transport envelopes.
func decodeGeminiMessages(record observedRecord) []geminiMessage {
	if len(record.text) == 0 || len(record.text) > maxGeminiPayload {
		return nil
	}
	parsed, err := url.Parse(record.request.URL)
	if err != nil {
		return nil
	}
	if strings.EqualFold(parsed.Hostname(), "geminiweb-pa.clients6.google.com") && parsed.Path == "/v1/processSession" {
		return geminiProcessSessionMessages(record, parsed)
	}
	if !strings.EqualFold(parsed.Hostname(), "gemini.google.com") {
		return nil
	}
	if !strings.Contains(parsed.Path, "/BardChatUi/data/batchexecute") && !strings.Contains(parsed.Path, "StreamGenerate") {
		return nil
	}
	switch record.surface {
	case capture.SurfaceDLP:
		return geminiPromptMessages(record, parsed)
	case capture.SurfaceResponse:
		return geminiResponseMessages(record, parsed)
	default:
		return nil
	}
}

func geminiPromptMessages(record observedRecord, target *url.URL) []geminiMessage {
	form, err := url.ParseQuery(record.text)
	if err != nil {
		return nil
	}
	freq := form.Get("f.req")
	if freq == "" {
		return nil
	}
	var outer []any
	if json.Unmarshal([]byte(freq), &outer) != nil {
		return nil
	}
	messages := make([]geminiMessage, 0, 1)
	for _, batchValue := range outer {
		batch, ok := batchValue.([]any)
		if !ok {
			continue
		}
		for _, callValue := range batch {
			call, ok := callValue.([]any)
			if !ok || len(call) < 2 {
				continue
			}
			rpc, _ := call[0].(string)
			// VxUbXb is the historical generation RPC. PCck7e has also been
			// observed as the current submit RPC. Empty/quota calls and calls
			// containing only r_… identifiers produce no message.
			if rpc != "VxUbXb" && rpc != "PCck7e" {
				continue
			}
			encoded, _ := call[1].(string)
			var args any
			if json.Unmarshal([]byte(encoded), &args) != nil {
				continue
			}
			prompt := geminiPrompt(args)
			if prompt == "" {
				continue
			}
			session := geminiSession(target, args)
			source := geminiFindID(args, "r_")
			if source == "" {
				source = record.requestID
			}
			messages = append(messages, geminiMessage{sessionID: session, requestID: source, direction: DirectionOutbound, text: prompt, conversation: true})
		}
	}
	return messages
}

func geminiPrompt(args any) string {
	values, ok := args.([]any)
	if !ok || len(values) == 0 {
		return ""
	}
	if prompt := validGeminiPrompt(values[0]); prompt != "" {
		return prompt
	}
	nested, ok := values[0].([]any)
	if !ok || len(nested) == 0 {
		return ""
	}
	return validGeminiPrompt(nested[0])
}

func validGeminiPrompt(value any) string {
	text, ok := value.(string)
	if !ok {
		return ""
	}
	text = strings.TrimSpace(text)
	if text == "" || len(text) > 64_000 || text == "en" || strings.HasPrefix(text, "http") ||
		strings.HasPrefix(text, "c_") || strings.HasPrefix(text, "r_") || strings.HasPrefix(text, "rc_") {
		return ""
	}
	return text
}

func geminiResponseMessages(record observedRecord, target *url.URL) []geminiMessage {
	var messages []geminiMessage
	seen := make(map[string]struct{})
	for _, line := range strings.Split(record.text, "\n") {
		start := strings.Index(line, "[")
		if start < 0 {
			continue
		}
		var payload []any
		if json.NewDecoder(strings.NewReader(line[start:])).Decode(&payload) != nil {
			continue
		}
		for _, recordValue := range payload {
			wrb, ok := recordValue.([]any)
			if !ok || len(wrb) < 3 || wrb[0] != "wrb.fr" {
				continue
			}
			rpc, _ := wrb[1].(string)
			encoded, _ := wrb[2].(string)
			var data any
			if json.Unmarshal([]byte(encoded), &data) != nil {
				continue
			}
			session := geminiSession(target, data)
			var decoded []geminiMessage
			geminiHistoryMessages(data, rpc == "hNvQHb", &decoded)
			for _, message := range decoded {
				key := message.requestID + "\x00" + string(message.direction) + "\x00" + message.text
				if _, exists := seen[key]; exists {
					continue
				}
				seen[key] = struct{}{}
				message.sessionID = session
				message.conversation = true
				messages = append(messages, message)
			}
		}
	}
	return messages
}

func geminiHistoryMessages(value any, includeUser bool, messages *[]geminiMessage) {
	values, ok := value.([]any)
	if !ok {
		return
	}
	// Loaded user turn: [["c_…", "r_…"], …, [["prompt", …], …], …]
	if includeUser && len(values) >= 3 {
		identity, identityOK := values[0].([]any)
		parts, partsOK := values[2].([]any)
		if identityOK && partsOK && len(identity) >= 2 && len(parts) > 0 {
			conversation, _ := identity[0].(string)
			source, _ := identity[1].(string)
			firstPart, _ := parts[0].([]any)
			if strings.HasPrefix(conversation, "c_") && strings.HasPrefix(source, "r_") && len(firstPart) > 0 {
				if text, ok := firstPart[0].(string); ok && strings.TrimSpace(text) != "" {
					*messages = append(*messages, geminiMessage{requestID: source, direction: DirectionOutbound, text: text})
				}
			}
		}
	}
	// Model candidate: ["rc_…", ["response", …], …]. This shape is shared by
	// loaded history and generation responses, independently of the opaque RPC ID.
	if len(values) >= 2 {
		source, _ := values[0].(string)
		parts, partsOK := values[1].([]any)
		if strings.HasPrefix(source, "rc_") && partsOK && len(parts) > 0 {
			if text, ok := parts[0].(string); ok && strings.TrimSpace(text) != "" {
				*messages = append(*messages, geminiMessage{requestID: source, direction: DirectionInbound, text: text})
			}
		}
	}
	for _, child := range values {
		if nested, ok := child.([]any); ok {
			geminiHistoryMessages(nested, includeUser, messages)
		}
	}
}

func geminiSession(target *url.URL, data any) string {
	sourcePath := target.Query().Get("source-path")
	if strings.HasPrefix(sourcePath, "/app/") {
		if id := strings.Trim(strings.TrimPrefix(sourcePath, "/app/"), "/"); id != "" {
			return "c_" + id
		}
	}
	if id := geminiFindID(data, "c_"); id != "" {
		return id
	}
	if sourcePath == "" {
		sourcePath = "/app"
	}
	return "gemini:" + sourcePath
}

func geminiFindID(value any, prefix string) string {
	switch typed := value.(type) {
	case string:
		if strings.HasPrefix(typed, prefix) && len(typed) <= 160 {
			return typed
		}
	case []any:
		for _, child := range typed {
			if id := geminiFindID(child, prefix); id != "" {
				return id
			}
		}
	}
	return ""
}

func geminiProcessSessionMessages(record observedRecord, target *url.URL) []geminiMessage {
	channel := target.Query().Get("SID")
	if channel == "" {
		geminiProcessTrace(record, "missing_sid")
		return nil
	}
	if record.surface == capture.SurfaceDLP && strings.EqualFold(record.request.Method, "POST") {
		form, err := url.ParseQuery(record.text)
		if err != nil {
			geminiProcessTrace(record, "form_error")
			return nil
		}
		prompt := ""
		for _, field := range []string{"req1___data__", "req0___data__"} {
			for _, encoded := range form[field] {
				if data, err := geminiBase64(encoded); err == nil {
					prompt = geminiProcessPrompt(data)
				}
				if prompt != "" {
					break
				}
			}
			if prompt != "" {
				break
			}
		}
		geminiChannelTrace(record, "request", channel, len(form), len(prompt))
		if prompt == "" {
			// Unknown processSession schemas are not user prompts. Never promote a
			// longest-printable transport fragment into conversation evidence.
			if form.Get("req1___data__") != "" || len(form["req0___data__"]) > 0 {
				log.Printf("Gemini processSession prompt omitted: unsupported payload schema")
			}
			return nil
		}
		return []geminiMessage{{channelID: channel, requestID: record.requestID, direction: DirectionOutbound, text: prompt, conversation: true, deferSession: true}}
	}
	if record.surface != capture.SurfaceResponse || !strings.EqualFold(record.request.Method, "GET") {
		geminiProcessTrace(record, "ignored")
		return nil
	}
	var messages []geminiMessage
	seen := make(map[string]struct{})
	chunks := geminiProcessChunks(record.text)
	sessions := 0
	for _, data := range chunks {
		for _, message := range geminiProcessResponses(data) {
			key := message.sessionID + "\x00" + message.requestID + "\x00" + message.text
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			message.channelID = channel
			message.conversation = true
			if message.sessionID != "" {
				sessions++
			}
			messages = append(messages, message)
		}
	}
	geminiChannelTrace(record, "response", channel, len(chunks), len(messages), sessions)
	return messages
}

func geminiProcessPrompt(data []byte) string {
	// Confirmed request envelope: field 2 → field 9 → field 1 (UTF-8 prompt).
	if len(data) == 0 || data[0] != 0x12 {
		return ""
	}
	_, position, ok := geminiProtoVarint(data, 1)
	if !ok || position >= len(data) {
		return ""
	}
	if data[position] == 0x08 {
		_, position, ok = geminiProtoVarint(data, position+1)
		if !ok || position >= len(data) {
			return ""
		}
	}
	if data[position] != 0x4a {
		return ""
	}
	_, position, ok = geminiProtoVarint(data, position+1)
	if !ok || position >= len(data) || data[position] != 0x0a {
		return ""
	}
	length, position, ok := geminiProtoVarint(data, position+1)
	if !ok || length == 0 || length > 64_000 || position+length > len(data) {
		return ""
	}
	return strings.ToValidUTF8(string(data[position:position+length]), "�")
}

func geminiProcessResponses(data []byte) []geminiMessage {
	session := geminiProtoID(data, []byte("\n\x12c_"), 18)
	var messages []geminiMessage
	for offset := 0; offset < len(data); {
		position := strings.Index(string(data[offset:]), "\n\x13rc_")
		if position < 0 {
			break
		}
		position += offset
		if position+21 > len(data) {
			break
		}
		source := string(data[position+2 : position+21])
		cursor := position + 21
		if cursor >= len(data) || data[cursor] != 0x12 {
			offset = position + 3
			continue
		}
		outerLength, next, ok := geminiProtoVarint(data, cursor+1)
		if !ok {
			offset = position + 3
			continue
		}
		cursor = next
		outerEnd := cursor + outerLength
		if cursor >= len(data) || data[cursor] != 0x0a {
			offset = position + 3
			continue
		}
		textLength, next, ok := geminiProtoVarint(data, cursor+1)
		if !ok {
			offset = position + 3
			continue
		}
		cursor = next
		if session != "" && textLength > 0 && cursor+textLength <= len(data) && cursor+textLength <= outerEnd {
			messages = append(messages, geminiMessage{sessionID: session, requestID: source, direction: DirectionInbound, text: strings.ToValidUTF8(string(data[cursor:cursor+textLength]), "�")})
		}
		offset = position + 3
	}
	return messages
}

func geminiProtoID(data []byte, marker []byte, length int) string {
	position := strings.Index(string(data), string(marker))
	if position < 0 || position+len(marker)+length > len(data) {
		return ""
	}
	start := position + 2 // Include the c_/r_ prefix after the protobuf field key.
	return string(data[start : start+length])
}

func geminiProtoVarint(data []byte, position int) (int, int, bool) {
	value := 0
	for shift := uint(0); shift <= 63 && position < len(data); shift += 7 {
		current := data[position]
		position++
		value |= int(current&0x7f) << shift
		if current < 0x80 {
			return value, position, true
		}
	}
	return 0, position, false
}

func geminiProcessChunks(text string) [][]byte {
	var output [][]byte
	for position := 0; position < len(text); {
		offset := strings.Index(text[position:], "[[")
		if offset < 0 {
			break
		}
		start := position + offset
		var payload []any
		decoder := json.NewDecoder(strings.NewReader(text[start:]))
		if err := decoder.Decode(&payload); err != nil {
			position = start + 2
			continue
		}
		position = start + int(decoder.InputOffset())
		for _, item := range payload {
			values, ok := item.([]any)
			if !ok || len(values) < 2 {
				continue
			}
			encodedValues, ok := values[1].([]any)
			if !ok {
				continue
			}
			for _, value := range encodedValues {
				encoded, _ := value.(string)
				if encoded == "" || encoded == "noop" {
					continue
				}
				if decoded, err := geminiBase64(encoded); err == nil {
					output = append(output, decoded)
				}
			}
		}
	}
	return output
}

func geminiBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err == nil {
		return decoded, nil
	}
	return base64.URLEncoding.DecodeString(value)
}
