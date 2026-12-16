// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/google/uuid"
)

const (
	semanticMaxTextBytes   = 256 * 1024
	semanticMaxPending     = 4
	semanticMaxSpoolBytes  = 64 * 1024 * 1024
	semanticKeyVersion     = 1
	semanticRequestVersion = "themis.semantic_analysis_request.v1"
)

type semanticKeyRecord struct {
	Version   int    `json:"version"`
	KeyBase64 string `json:"key_base64"`
	key       []byte
	keyID     string
}

type semanticEncryption struct {
	KeyID      string `json:"key_id"`
	WrappedDEK string `json:"wrapped_dek"`
	WrapIV     string `json:"wrap_iv"`
	WrapTag    string `json:"wrap_tag"`
	ContentIV  string `json:"content_iv"`
	ContentTag string `json:"content_tag"`
	Ciphertext string `json:"ciphertext"`
}

type semanticJob struct {
	Request          themis.SemanticAnalysisRequest `json:"request"`
	RequestDigest    string                         `json:"request_digest"`
	Encryption       *semanticEncryption            `json:"encryption,omitempty"`
	Status           string                         `json:"status"`
	Attempts         int                            `json:"attempts"`
	NotBefore        time.Time                      `json:"not_before"`
	RetentionExpires time.Time                      `json:"retention_expires_at"`
	CreatedAt        time.Time                      `json:"created_at"`
	UpdatedAt        time.Time                      `json:"updated_at"`
}

type semanticUploadFunc func(context.Context, themis.SemanticAnalysisRequest) (int, error)

type semanticSpool struct {
	dir          string
	keyPath      string
	key          *semanticKeyRecord
	upload       semanticUploadFunc
	retryDelays  []time.Duration
	enabled      func() bool
	maxPending   int
	maxSpoolSize int64
	now          func() time.Time
	mu           sync.Mutex
}

func semanticDefaultPaths() (string, string) {
	root := os.Getenv("ProgramData")
	if root == "" {
		root, _ = os.UserConfigDir()
	}
	spoolDir := strings.TrimSpace(os.Getenv("THEMIS_SEMANTIC_QUEUE_DIR"))
	if spoolDir == "" {
		base := strings.TrimSpace(os.Getenv("THEMIS_QUEUE_DIR"))
		if base == "" {
			base = filepath.Join(root, "Themis", "queue")
		}
		spoolDir = filepath.Join(base, "semantic-analysis")
	}
	keyPath := strings.TrimSpace(os.Getenv("THEMIS_SEMANTIC_KEK_FILE"))
	if keyPath == "" {
		keyPath = filepath.Join(root, "Themis", "keys", "semantic-analysis-kek-v1.json")
	}
	return spoolDir, keyPath
}

func loadSemanticKey(filename string) (*semanticKeyRecord, error) {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filename)
	if os.IsNotExist(err) {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, err
		}
		encoded, _ := json.Marshal(semanticKeyRecord{Version: semanticKeyVersion, KeyBase64: base64.StdEncoding.EncodeToString(secret)})
		if err := os.WriteFile(filename, encoded, 0o600); err != nil {
			return nil, err
		}
		data = encoded
	} else if err != nil {
		return nil, err
	}
	if err := os.Chmod(filename, 0o600); err != nil {
		return nil, err
	}
	var record semanticKeyRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, fmt.Errorf("invalid semantic key file")
	}
	record.key, err = base64.StdEncoding.DecodeString(record.KeyBase64)
	if err != nil || record.Version != semanticKeyVersion || len(record.key) != 32 {
		return nil, fmt.Errorf("invalid semantic key")
	}
	digest := sha256.Sum256(record.key)
	record.keyID = "semantic-kek-" + hex.EncodeToString(digest[:])[:16]
	return &record, nil
}

func semanticAAD(endpointID, analysisID string) []byte {
	return []byte("themis-semantic-content-v1\n" + endpointID + "\n" + analysisID)
}

func sealSemanticContent(request themis.SemanticAnalysisRequest, key *semanticKeyRecord) (*semanticEncryption, error) {
	plaintext, err := json.Marshal(request.Content)
	if err != nil {
		return nil, err
	}
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	wrapBlock, _ := aes.NewCipher(key.key)
	wrapGCM, _ := cipher.NewGCM(wrapBlock)
	wrapIV := make([]byte, wrapGCM.NonceSize())
	if _, err := rand.Read(wrapIV); err != nil {
		return nil, err
	}
	aad := semanticAAD(request.EndpointID, request.AnalysisID)
	wrapped := wrapGCM.Seal(nil, wrapIV, dek, aad)
	contentBlock, _ := aes.NewCipher(dek)
	contentGCM, _ := cipher.NewGCM(contentBlock)
	contentIV := make([]byte, contentGCM.NonceSize())
	if _, err := rand.Read(contentIV); err != nil {
		return nil, err
	}
	ciphertext := contentGCM.Seal(nil, contentIV, plaintext, aad)
	for index := range plaintext {
		plaintext[index] = 0
	}
	return &semanticEncryption{
		KeyID:      key.keyID,
		WrappedDEK: base64.StdEncoding.EncodeToString(wrapped[:len(wrapped)-16]),
		WrapIV:     base64.StdEncoding.EncodeToString(wrapIV), WrapTag: base64.StdEncoding.EncodeToString(wrapped[len(wrapped)-16:]),
		ContentIV: base64.StdEncoding.EncodeToString(contentIV), ContentTag: base64.StdEncoding.EncodeToString(ciphertext[len(ciphertext)-16:]),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext[:len(ciphertext)-16]),
	}, nil
}

func openSemanticContent(request themis.SemanticAnalysisRequest, encrypted *semanticEncryption, key *semanticKeyRecord) (themis.SemanticContent, error) {
	if encrypted == nil || encrypted.KeyID != key.keyID {
		return themis.SemanticContent{}, fmt.Errorf("semantic content is unavailable")
	}
	decode := func(value string) []byte {
		decoded, _ := base64.StdEncoding.DecodeString(value)
		return decoded
	}
	aad := semanticAAD(request.EndpointID, request.AnalysisID)
	wrapBlock, _ := aes.NewCipher(key.key)
	wrapGCM, _ := cipher.NewGCM(wrapBlock)
	wrapped := append(decode(encrypted.WrappedDEK), decode(encrypted.WrapTag)...)
	dek, err := wrapGCM.Open(nil, decode(encrypted.WrapIV), wrapped, aad)
	if err != nil {
		return themis.SemanticContent{}, fmt.Errorf("semantic key unwrap failed")
	}
	contentBlock, _ := aes.NewCipher(dek)
	contentGCM, _ := cipher.NewGCM(contentBlock)
	ciphertext := append(decode(encrypted.Ciphertext), decode(encrypted.ContentTag)...)
	plaintext, err := contentGCM.Open(nil, decode(encrypted.ContentIV), ciphertext, aad)
	if err != nil {
		return themis.SemanticContent{}, fmt.Errorf("semantic content decryption failed")
	}
	var content themis.SemanticContent
	if err := json.Unmarshal(plaintext, &content); err != nil {
		return themis.SemanticContent{}, fmt.Errorf("invalid semantic content")
	}
	for index := range plaintext {
		plaintext[index] = 0
	}
	return content, nil
}

func newSemanticSpool(endpointID, endpointUser, managementURL string) (*semanticSpool, error) {
	spoolDir, keyPath := semanticDefaultPaths()
	client, err := managementHTTPClient(managementEndpointURL(managementURL, "/api/semantic-analysis/requests"), 30*time.Second)
	if err != nil {
		return nil, err
	}
	upload := func(ctx context.Context, request themis.SemanticAnalysisRequest) (int, error) {
		body, err := json.Marshal(request)
		if err != nil {
			return 0, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, managementEndpointURL(managementURL, "/api/semantic-analysis/requests"), bytes.NewReader(body))
		if err != nil {
			return 0, err
		}
		req.Header.Set("Content-Type", "application/json")
		response, err := client.Do(req)
		if err != nil {
			agentLog.Error("semantic_upload_failed", "Semantic analysis upload failed", map[string]any{"component": "semantic_spool", "reason": err.Error()})
			return 0, err
		}
		defer response.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			agentLog.Error("semantic_upload_rejected", "Semantic analysis upload was rejected", map[string]any{"component": "semantic_spool", "status": response.StatusCode})
		}
		return response.StatusCode, nil
	}
	return newSemanticSpoolWithUploader(spoolDir, keyPath, upload)
}

func newSemanticSpoolWithUploader(spoolDir, keyPath string, upload semanticUploadFunc) (*semanticSpool, error) {
	if upload == nil {
		return nil, fmt.Errorf("semantic uploader is required")
	}
	key, err := loadSemanticKey(keyPath)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		return nil, err
	}
	spool := &semanticSpool{
		dir: spoolDir, keyPath: keyPath, key: key, upload: upload,
		retryDelays: []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute},
		maxPending:  semanticMaxPending, maxSpoolSize: semanticMaxSpoolBytes, now: time.Now,
	}
	files, err := filepath.Glob(filepath.Join(spoolDir, "*.json"))
	if err != nil {
		return nil, err
	}
	for _, filename := range files {
		job, err := spool.readJob(filename)
		if err != nil {
			return nil, err
		}
		if job.Status == "processing" {
			job.Status = "queued"
			job.NotBefore = spool.now().UTC()
			if err := spool.writeJob(filename, job); err != nil {
				return nil, err
			}
		}
	}
	return spool, nil
}

func validateSemanticRequest(request themis.SemanticAnalysisRequest) error {
	if request.SchemaVersion != semanticRequestVersion {
		return fmt.Errorf("unsupported semantic schema")
	}
	if _, err := uuid.Parse(request.AnalysisID); err != nil {
		return fmt.Errorf("invalid analysis ID")
	}
	if request.EndpointID == "" || len(request.EndpointID) > 128 || request.Provider != "gemini" && request.Provider != "microsoft_copilot" {
		return fmt.Errorf("invalid semantic endpoint or provider")
	}
	if request.Sensor.Health != "available" || request.Sensor.PolicyStatus != "current" {
		return fmt.Errorf("semantic sensor is not ready")
	}
	if request.Conversation.ConversationID == "" || request.Conversation.TurnID == "" || !request.Conversation.Complete {
		return fmt.Errorf("incomplete semantic conversation")
	}
	content := request.Content
	if content.Mode != "redacted" || content.RawContentApproved {
		return fmt.Errorf("raw semantic analysis is disabled")
	}
	if !content.Redaction.ScanCompleted {
		return fmt.Errorf("semantic redaction is not complete")
	}
	switch content.Redaction.Status {
	case "not_applied", "pipelock", "presidio", "pipelock+presidio":
	default:
		return fmt.Errorf("invalid semantic redaction status")
	}
	if content.Text == "" || !utf8.ValidString(content.Text) || len(content.Text) > semanticMaxTextBytes || len(content.OutboundText) > semanticMaxTextBytes || len(content.InboundText) > semanticMaxTextBytes {
		return fmt.Errorf("invalid semantic content size")
	}
	digest := sha256.Sum256([]byte(content.Text))
	if content.TextSHA256 != hex.EncodeToString(digest[:]) {
		return fmt.Errorf("semantic content digest mismatch")
	}
	if content.RetentionSeconds < 0 || content.RetentionSeconds > 3600 || len(content.Attachments) > 8 {
		return fmt.Errorf("invalid semantic retention or attachments")
	}
	if request.Analysis.EvaluationMode != "shadow" || request.Analysis.TimeoutSeconds < 5 || request.Analysis.TimeoutSeconds > 300 {
		return fmt.Errorf("invalid semantic analysis mode")
	}
	if len(request.Analysis.Engines) == 0 || len(request.Analysis.Engines) > 2 {
		return fmt.Errorf("invalid semantic analyzers")
	}
	for _, engine := range request.Analysis.Engines {
		if engine != "presidio" && engine != "ai_guardrail" {
			return fmt.Errorf("invalid semantic analyzer")
		}
	}
	return nil
}

func semanticRequestDigest(request themis.SemanticAnalysisRequest) string {
	data, _ := json.Marshal(request)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

func (s *semanticSpool) filename(analysisID string) string {
	return filepath.Join(s.dir, analysisID+".json")
}

func (s *semanticSpool) readJob(filename string) (*semanticJob, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	var job semanticJob
	if err := json.Unmarshal(data, &job); err != nil {
		return nil, fmt.Errorf("invalid semantic spool record")
	}
	if _, err := uuid.Parse(job.Request.AnalysisID); err != nil || filepath.Base(filename) != job.Request.AnalysisID+".json" {
		return nil, fmt.Errorf("invalid semantic spool identity")
	}
	return &job, nil
}

func (s *semanticSpool) writeJob(filename string, job *semanticJob) error {
	job.UpdatedAt = s.now().UTC()
	data, err := json.Marshal(job)
	if err != nil {
		return err
	}
	temporary, err := os.CreateTemp(s.dir, ".semantic-job-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, filename)
}

func (s *semanticSpool) Submit(request themis.SemanticAnalysisRequest) error {
	if s.enabled != nil && !s.enabled() {
		return fmt.Errorf("semantic analysis is disabled")
	}
	if err := validateSemanticRequest(request); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	filename := s.filename(request.AnalysisID)
	if _, err := os.Stat(filename); err == nil {
		existing, err := s.readJob(filename)
		if err != nil {
			return err
		}
		if existing.RequestDigest != semanticRequestDigest(request) {
			return fmt.Errorf("analysis ID is already used with different content")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return err
	}
	if len(files) >= s.maxPending {
		return fmt.Errorf("semantic endpoint queue is full")
	}
	var total int64
	for _, filename := range files {
		info, err := os.Stat(filename)
		if err == nil {
			total += info.Size()
		}
	}
	if total >= s.maxSpoolSize {
		return fmt.Errorf("semantic endpoint spool is full")
	}
	now := s.now().UTC()
	encrypted, err := sealSemanticContent(request, s.key)
	if err != nil {
		return err
	}
	digest := semanticRequestDigest(request)
	request.Content = themis.SemanticContent{Mode: "redacted", RetentionSeconds: request.Content.RetentionSeconds}
	job := &semanticJob{
		Request: request, RequestDigest: digest, Encryption: encrypted, Status: "queued",
		NotBefore: now, RetentionExpires: now.Add(time.Duration(request.Content.RetentionSeconds) * time.Second), CreatedAt: now, UpdatedAt: now,
	}
	return s.writeJob(filename, job)
}

func (s *semanticSpool) ProcessNext(ctx context.Context) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return false, err
	}
	sort.Strings(files)
	now := s.now().UTC()
	for _, filename := range files {
		job, err := s.readJob(filename)
		if err != nil {
			return false, err
		}
		if job.Status != "queued" || job.NotBefore.After(now) {
			continue
		}
		if !job.RetentionExpires.After(now) {
			return true, os.Remove(filename)
		}
		if s.enabled != nil && !s.enabled() {
			continue
		}
		job.Status = "processing"
		job.Attempts++
		if err := s.writeJob(filename, job); err != nil {
			return true, err
		}
		content, err := openSemanticContent(job.Request, job.Encryption, s.key)
		if err != nil {
			return true, os.Remove(filename)
		}
		job.Request.Content = content
		status, uploadErr := s.upload(ctx, job.Request)
		accepted := status == http.StatusOK || status == http.StatusAccepted
		if uploadErr == nil && accepted {
			return true, os.Remove(filename)
		}
		if uploadErr == nil && status >= 400 && status < 500 && status != http.StatusTooManyRequests {
			return true, os.Remove(filename)
		}
		if job.Attempts > len(s.retryDelays) {
			return true, os.Remove(filename)
		}
		job.Status = "queued"
		job.NotBefore = now.Add(s.retryDelays[job.Attempts-1])
		job.Request.Content = themis.SemanticContent{Mode: "redacted", RetentionSeconds: content.RetentionSeconds}
		if err := s.writeJob(filename, job); err != nil {
			return true, err
		}
		return true, nil
	}
	return false, nil
}

func (s *semanticSpool) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.ProcessNext(ctx)
			}
		}
	}()
}

func (s *semanticSpool) Summary() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.json"))
	return map[string]int{"pending": len(files)}
}
