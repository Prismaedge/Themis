// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"runtime"
	"sync"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

const (
	csvDLPChunkBytes         = 256 * 1024
	csvDLPFallbackChunkBytes = 64 * 1024
	csvDLPOverlapBytes       = 4096
	largeAttachmentTextBytes = 1 << 20
)

// chunkCSVText keeps the schema on every chunk and overlaps row-aligned chunks
// so an identifier or instruction phrase cannot be lost at a chunk boundary.
func chunkCSVText(data []byte, maxChunk int) []string {
	if maxChunk <= 0 {
		maxChunk = csvDLPChunkBytes
	}
	headerEnd := bytes.IndexByte(data, '\n') + 1
	if headerEnd <= 0 || headerEnd > len(data) {
		headerEnd = len(data)
	}
	header := string(data[:headerEnd])
	var chunks []string
	for start := headerEnd; start < len(data); {
		end := start + maxChunk
		if end >= len(data) {
			end = len(data)
		} else if next := bytes.IndexByte(data[end:], '\n'); next >= 0 {
			end += next + 1
		} else {
			end = len(data)
		}
		overlapStart := start
		if start > headerEnd {
			overlapStart = max(headerEnd, start-csvDLPOverlapBytes)
		}
		chunks = append(chunks, header+string(data[overlapStart:end]))
		start = end
	}
	if len(chunks) == 0 && len(data) > 0 {
		return []string{header}
	}
	return chunks
}

// expandLargeBodyDLPViews splits only large text values. Raw JSON views retain
// their original contract and are not split as if they were row-oriented text.
func expandLargeBodyDLPViews(views []bodyDLPViews) []bodyDLPViews {
	return expandLargeBodyDLPViewsWithChunk(views, csvDLPChunkBytes)
}

func expandLargeBodyDLPViewsWithChunk(views []bodyDLPViews, maxChunk int) []bodyDLPViews {
	var expanded []bodyDLPViews
	for _, view := range views {
		if view.rawDocument != "" {
			expanded = append(expanded, bodyDLPViews{rawDocument: view.rawDocument})
		}
		if view.rawJSON != "" {
			expanded = append(expanded, bodyDLPViews{rawJSON: view.rawJSON})
		}
		for _, text := range view.texts {
			if len(text) <= maxChunk {
				expanded = append(expanded, bodyDLPViews{texts: []string{text}})
				continue
			}
			for _, chunk := range chunkCSVText([]byte(text), maxChunk) {
				expanded = append(expanded, bodyDLPViews{texts: []string{chunk}})
			}
		}
	}
	return expanded
}

func scanLargeCSVForDLPWithAudience(ctx context.Context, sc *scanner.Scanner, data []byte, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	return scanLargeBodyDLPViews(ctx, sc, []bodyDLPViews{{texts: []string{string(data)}}}, target, suppress, disabled, allowEmbeddedSigV4, onDropped, audienceSurface, onAudienceAllow)
}

// rescanBodyDLPViewAtFallback retries only a text view whose decoder exhausted
// its work budget. Raw JSON and raw-document views retain their original scan
// contracts. A remaining limit is returned to the caller, which fails closed.
func rescanBodyDLPViewAtFallback(ctx context.Context, sc *scanner.Scanner, view bodyDLPViews, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	fallbackViews := expandLargeBodyDLPViewsWithChunk([]bodyDLPViews{view}, csvDLPFallbackChunkBytes)
	var matches []scanner.TextDLPMatch
	for _, fallbackView := range fallbackViews {
		if ctx.Err() != nil {
			break
		}
		matches = append(matches, scanBodyTextViewsForDLPWithAudience(ctx, sc, fallbackView, target, suppress, disabled, allowEmbeddedSigV4, onDropped, audienceSurface, onAudienceAllow)...)
	}
	return uniqueBodyDLPMatches(matches)
}

func scanLargeBodyDLPViews(ctx context.Context, sc *scanner.Scanner, views []bodyDLPViews, target string, suppress []config.SuppressEntry, disabled map[string]struct{}, allowEmbeddedSigV4 bool, onDropped func(scanner.TextDLPMatch, string), audienceSurface string, onAudienceAllow func(scanner.CredentialAudienceAllow)) []scanner.TextDLPMatch {
	views = expandLargeBodyDLPViews(views)
	workers := min(8, runtime.GOMAXPROCS(0))
	if workers < 1 {
		workers = 1
	}
	var callbackMu sync.Mutex
	safeDropped := func(match scanner.TextDLPMatch, reason string) {
		if onDropped == nil {
			return
		}
		callbackMu.Lock()
		onDropped(match, reason)
		callbackMu.Unlock()
	}
	safeAllow := func(allow scanner.CredentialAudienceAllow) {
		if onAudienceAllow == nil {
			return
		}
		callbackMu.Lock()
		onAudienceAllow(allow)
		callbackMu.Unlock()
	}
	results := make(chan []scanner.TextDLPMatch, len(views))
	semaphore := make(chan struct{}, workers)
	var workersWG sync.WaitGroup
	for _, view := range views {
		if ctx.Err() != nil {
			break
		}
		semaphore <- struct{}{}
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			defer func() { <-semaphore }()
			result := scanBodyTextViewsForDLPWithAudience(ctx, sc, view, target, suppress, disabled, allowEmbeddedSigV4, safeDropped, audienceSurface, safeAllow)
			if len(view.texts) > 0 && scanner.HasInspectionLimit(result) && ctx.Err() == nil {
				fallback := rescanBodyDLPViewAtFallback(ctx, sc, view, target, suppress, disabled, allowEmbeddedSigV4, safeDropped, audienceSurface, safeAllow)
				if scanner.HasInspectionLimit(fallback) || ctx.Err() != nil {
					results <- result
					return
				}
				// A complete smaller-chunk pass supersedes only the old refusal.
				// Keep all content findings from both passes and deduplicate them.
				completed := make([]scanner.TextDLPMatch, 0, len(result)+len(fallback))
				for _, match := range result {
					if !match.IsInspectionLimit() {
						completed = append(completed, match)
					}
				}
				result = uniqueBodyDLPMatches(append(completed, fallback...))
			}
			results <- result
		}()
	}
	workersWG.Wait()
	close(results)
	var matches []scanner.TextDLPMatch
	for result := range results {
		matches = append(matches, result...)
	}
	return uniqueBodyDLPMatches(matches)
}

// scanLargeBodyInjection applies the existing outbound detector to bounded,
// row-aligned chunks in parallel. The 4 KiB overlap preserves phrases crossing
// a chunk boundary; the unmodified joined content still feeds external checker
// composition after this local pass.
func scanLargeBodyInjection(ctx context.Context, sc *scanner.Scanner, texts []string) ([]scanner.ResponseMatch, string) {
	var chunks []string
	for _, text := range texts {
		if len(text) <= largeAttachmentTextBytes {
			chunks = append(chunks, text)
			continue
		}
		chunks = append(chunks, chunkCSVText([]byte(text), csvDLPChunkBytes)...)
	}
	workers := min(8, runtime.GOMAXPROCS(0))
	if workers < 1 {
		workers = 1
	}
	type chunkResult struct {
		matches []scanner.ResponseMatch
		err     string
	}
	results := make(chan chunkResult, len(chunks))
	semaphore := make(chan struct{}, workers)
	var workersWG sync.WaitGroup
	for _, chunk := range chunks {
		if ctx.Err() != nil {
			break
		}
		semaphore <- struct{}{}
		workersWG.Add(1)
		go func() {
			defer workersWG.Done()
			defer func() { <-semaphore }()
			result := sc.ScanResponseOutbound(ctx, chunk)
			if result.Failed() {
				results <- chunkResult{err: result.ScanError}
				return
			}
			results <- chunkResult{matches: result.Matches}
		}()
	}
	workersWG.Wait()
	close(results)
	var matches []scanner.ResponseMatch
	for result := range results {
		if result.err != "" {
			return nil, result.err
		}
		matches = append(matches, result.matches...)
	}
	if err := ctx.Err(); err != nil {
		return nil, err.Error()
	}
	return matches, ""
}
