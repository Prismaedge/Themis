// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	copilotUploadMaxSessions       = 32
	copilotUploadMaxChunks         = 1024
	copilotUploadMaxBufferedBytes  = 512 * 1024 * 1024
	copilotUploadTTL               = 15 * time.Minute
	copilotGraphMaxResponseBytes   = 64 * 1024
	copilotUploadSessionPathSuffix = "/uploadSession"
)

var copilotContentRangePattern = regexp.MustCompile(`^bytes ([0-9]+)-([0-9]+)/([0-9]+)$`)

type copilotResumableTracker struct {
	mu       sync.Mutex
	sessions map[string]*copilotResumableSession
	buffered int
}

type copilotResumableSession struct {
	key         string
	host        string
	contentType string
	total       int
	chunks      map[int][]byte
	received    int
	lastSeen    time.Time
	scanning    bool
	scanned     bool
	action      string
	finalHash   [32]byte
}

type copilotChunkResult struct {
	Matched     bool
	ContentType string
	Final       bool
	Complete    bool
	Duplicate   bool
	Action      string
	File        []byte
}

func newCopilotResumableTracker() *copilotResumableTracker {
	return &copilotResumableTracker{sessions: make(map[string]*copilotResumableSession)}
}

func isCopilotGraphUploadRequest(req *http.Request) bool {
	if req == nil || req.Method != http.MethodPost || !strings.EqualFold(req.URL.Hostname(), "graph.microsoft.com") {
		return false
	}
	path := strings.ToLower(req.URL.Path)
	return strings.Contains(path, "/copilotuploads:") && strings.HasSuffix(path, ":/createuploadsession")
}

func normalizeCopilotUploadURL(raw string) (key, host string, ok bool) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.User != nil {
		return "", "", false
	}
	host = strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if !strings.HasSuffix(host, ".sharepoint.com") || (parsed.Port() != "" && parsed.Port() != "443") || !strings.HasSuffix(parsed.Path, copilotUploadSessionPathSuffix) {
		return "", "", false
	}
	normalized := &url.URL{Scheme: "https", Host: host, Path: parsed.Path}
	return normalized.String(), host, true
}

func copilotUploadContentType(req *http.Request) string {
	requestPath := strings.ToLower(req.URL.Path)
	_, name, ok := strings.Cut(requestPath, "/copilotuploads:")
	if !ok {
		return "application/octet-stream"
	}
	name, _, _ = strings.Cut(name, ":/")
	if contentType := mime.TypeByExtension(path.Ext(name)); contentType != "" {
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err == nil {
			return mediaType
		}
	}
	return "application/octet-stream"
}

func (t *copilotResumableTracker) registerGraphResponse(endpoint string, req *http.Request, resp *http.Response) error {
	if !isCopilotGraphUploadRequest(req) || resp == nil || resp.StatusCode != http.StatusOK {
		return nil
	}
	if resp.Body == nil {
		return errors.New("Copilot upload-session response is empty")
	}
	original := resp.Body
	data, err := io.ReadAll(io.LimitReader(original, copilotGraphMaxResponseBytes+1))
	if err != nil {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{Reader: io.MultiReader(bytes.NewReader(data), original), Closer: original}
		return errors.New("Copilot upload-session response could not be read")
	}
	if len(data) > copilotGraphMaxResponseBytes {
		resp.Body = struct {
			io.Reader
			io.Closer
		}{Reader: io.MultiReader(bytes.NewReader(data), original), Closer: original}
		return errors.New("Copilot upload-session response exceeds the inspection bound")
	}
	_ = original.Close()
	resp.Body = io.NopCloser(bytes.NewReader(data))
	var envelope struct {
		UploadURL string `json:"uploadUrl"`
	}
	if err := json.Unmarshal(data, &envelope); err != nil || envelope.UploadURL == "" {
		return errors.New("Copilot upload-session response has no usable upload URL")
	}
	key, host, ok := normalizeCopilotUploadURL(envelope.UploadURL)
	if !ok {
		return errors.New("Copilot upload-session URL is outside the allowed SharePoint scope")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cleanupLocked(time.Now())
	if existing := t.sessions[endpoint+"\x00"+key]; existing != nil {
		existing.lastSeen = time.Now()
		return nil
	}
	if len(t.sessions) >= copilotUploadMaxSessions {
		return errors.New("Copilot upload-session capacity reached")
	}
	t.sessions[endpoint+"\x00"+key] = &copilotResumableSession{
		key: key, host: host, contentType: copilotUploadContentType(req), chunks: make(map[int][]byte), lastSeen: time.Now(),
	}
	return nil
}

func (t *copilotResumableTracker) cleanupLocked(now time.Time) {
	for key, session := range t.sessions {
		if now.Sub(session.lastSeen) <= copilotUploadTTL {
			continue
		}
		t.buffered -= session.received
		delete(t.sessions, key)
	}
	if t.buffered < 0 {
		t.buffered = 0
	}
}

func (t *copilotResumableTracker) shouldInterceptHost(endpoint, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cleanupLocked(time.Now())
	for key, session := range t.sessions {
		if session.host == host && strings.HasPrefix(key, endpoint+"\x00") {
			return true
		}
	}
	return false
}

func parseCopilotContentRange(value string, bodyBytes int) (start, end, total int, err error) {
	matches := copilotContentRangePattern.FindStringSubmatch(strings.TrimSpace(value))
	if matches == nil {
		return 0, 0, 0, errors.New("invalid Copilot chunk Content-Range")
	}
	values := make([]int64, 3)
	for index := range values {
		parsed, parseErr := strconv.ParseInt(matches[index+1], 10, 64)
		if parseErr != nil {
			return 0, 0, 0, errors.New("invalid Copilot chunk Content-Range")
		}
		values[index] = parsed
	}
	start64, end64, total64 := values[0], values[1], values[2]
	if start64 < 0 || end64 < start64 || total64 <= 0 || total64 > aiAttachmentMaxBodyBytes || end64 >= total64 || end64-start64+1 != int64(bodyBytes) {
		return 0, 0, 0, errors.New("Copilot chunk range and body length disagree")
	}
	return int(start64), int(end64), int(total64), nil
}

func (t *copilotResumableTracker) matchesRequest(endpoint string, req *http.Request) bool {
	if req == nil || req.Method != http.MethodPut || req.Header.Get("Content-Range") == "" {
		return false
	}
	key, _, ok := normalizeCopilotUploadURL(req.URL.String())
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cleanupLocked(time.Now())
	return t.sessions[endpoint+"\x00"+key] != nil
}

func (t *copilotResumableTracker) addChunk(endpoint string, req *http.Request, body []byte) (copilotChunkResult, error) {
	result := copilotChunkResult{}
	if req == nil || req.Method != http.MethodPut || req.Header.Get("Content-Range") == "" {
		return result, nil
	}
	key, _, ok := normalizeCopilotUploadURL(req.URL.String())
	if !ok {
		return result, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.cleanupLocked(time.Now())
	mapKey := endpoint + "\x00" + key
	session := t.sessions[mapKey]
	if session == nil {
		return result, nil
	}
	session.lastSeen = time.Now()
	result.Matched = true
	result.ContentType = session.contentType
	start, end, total, err := parseCopilotContentRange(req.Header.Get("Content-Range"), len(body))
	if err != nil {
		return result, err
	}
	result.Final = end+1 == total
	if req.ContentLength >= 0 && req.ContentLength != int64(len(body)) {
		return result, errors.New("Copilot chunk Content-Length and body length disagree")
	}
	if session.scanned {
		if !result.Final || total != session.total || sha256.Sum256(body) != session.finalHash {
			return result, errors.New("Copilot upload changed after inspection completed")
		}
		result.Complete = true
		result.Duplicate = true
		result.Action = session.action
		return result, nil
	}
	if session.scanning {
		return result, errors.New("Copilot final chunk inspection is already in progress")
	}
	if session.total != 0 && session.total != total {
		return result, errors.New("Copilot upload total size changed within one session")
	}
	if existing, ok := session.chunks[start]; ok {
		if !bytes.Equal(existing, body) {
			return result, errors.New("Copilot chunk conflicts with an earlier range")
		}
	} else {
		if len(session.chunks) >= copilotUploadMaxChunks {
			return result, errors.New("Copilot upload chunk capacity reached")
		}
		for existingStart, existing := range session.chunks {
			if start <= existingStart+len(existing)-1 && existingStart <= end {
				return result, errors.New("Copilot chunk overlaps an earlier range")
			}
		}
		if t.buffered+len(body) > copilotUploadMaxBufferedBytes {
			return result, errors.New("Copilot aggregate upload buffer capacity reached")
		}
		session.chunks[start] = bytes.Clone(body)
		session.received += len(body)
		t.buffered += len(body)
	}
	session.total = total
	starts := make([]int, 0, len(session.chunks))
	for chunkStart := range session.chunks {
		starts = append(starts, chunkStart)
	}
	sort.Ints(starts)
	offset := 0
	for _, chunkStart := range starts {
		if chunkStart != offset {
			break
		}
		offset += len(session.chunks[chunkStart])
	}
	result.Complete = offset == total
	if result.Final && !result.Complete {
		return result, errors.New("Copilot final chunk arrived before complete byte coverage")
	}
	if result.Final && result.Complete {
		result.File = make([]byte, 0, total)
		for _, chunkStart := range starts {
			result.File = append(result.File, session.chunks[chunkStart]...)
		}
		session.scanning = true
	}
	return result, nil
}

func (t *copilotResumableTracker) finishChunk(endpoint string, req *http.Request, action string, body []byte) error {
	key, _, ok := normalizeCopilotUploadURL(req.URL.String())
	if !ok {
		return errors.New("invalid completed Copilot upload URL")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	session := t.sessions[endpoint+"\x00"+key]
	if session == nil || !session.scanning {
		return errors.New("Copilot upload inspection was not active")
	}
	if len(body) == 0 {
		return fmt.Errorf("final Copilot chunk identity is empty")
	}
	session.finalHash = sha256.Sum256(body)
	session.action = action
	session.scanned = true
	session.scanning = false
	session.lastSeen = time.Now()
	t.buffered -= session.received
	session.received = 0
	session.chunks = nil
	if t.buffered < 0 {
		t.buffered = 0
	}
	return nil
}
