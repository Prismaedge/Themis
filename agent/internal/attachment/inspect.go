// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package attachment produces privacy-safe metadata about uploaded artifacts.
// Raw attachment text and matched values never enter the evidence contract.
package attachment

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/Prismaedge/Themis/agent/internal/extract"
	"github.com/Prismaedge/Themis/agent/internal/fileinspect"
	"github.com/Prismaedge/Themis/agent/internal/hkid"
)

type Options struct {
	MaxBytes    int
	ContentType string
}

type ColumnEvidence struct {
	Index          int            `json:"column_index"`
	Categories     []string       `json:"categories,omitempty"`
	NonEmptyValues int            `json:"nonempty_values"`
	PatternMatches map[string]int `json:"pattern_matches,omitempty"`
}

type Evidence struct {
	Format           string           `json:"format"`
	Complete         bool             `json:"complete"`
	Coverage         string           `json:"coverage"`
	Reason           string           `json:"reason,omitempty"`
	SizeBytes        int              `json:"size_bytes"`
	SHA256           string           `json:"sha256"`
	Rows             int              `json:"rows,omitempty"`
	Restricted       bool             `json:"restricted"`
	SensitiveColumns []ColumnEvidence `json:"sensitive_columns,omitempty"`
}

var headerPatterns = map[string]*regexp.Regexp{
	"customer_identifier":   regexp.MustCompile(`(?i)customer|client|account.*id|employee.*id`),
	"person_name":           regexp.MustCompile(`(?i)name|surname|given`),
	"email_address":         regexp.MustCompile(`(?i)email|e_mail`),
	"phone_number":          regexp.MustCompile(`(?i)phone|mobile|contact|tel`),
	"government_identifier": regexp.MustCompile(`(?i)hkid|passport|national|ssn|social|driver|licen[cs]e|identity|id_number`),
	"date_of_birth":         regexp.MustCompile(`(?i)dob|birth`),
	"postal_address":        regexp.MustCompile(`(?i)address|location|city|street|postal|zip`),
	"employment":            regexp.MustCompile(`(?i)company|employer|organization|job|occupation|position|department`),
	"financial":             regexp.MustCompile(`(?i)salary|income|balance|bank|card|iban|payment|financial|account`),
	"health":                regexp.MustCompile(`(?i)health|medical|diagnos|patient|insurance`),
}

var valuePatterns = map[string]*regexp.Regexp{
	"email_address": regexp.MustCompile(`(?i)^[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}$`),
	"date_shape":    regexp.MustCompile(`^(?:\d{4}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}[-/]\d{1,2}[-/]\d{4})$`),
	"ipv4_address":  regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`),
}

var phoneShapePattern = regexp.MustCompile(`^[+\d().\-\s]+$`)

var patternCategories = map[string]string{
	"email_address":     "email_address",
	"hkid_shape":        "government_identifier",
	"luhn_valid_number": "financial",
	"phone_shape":       "phone_number",
	"ipv4_address":      "network_identifier",
	"date_shape":        "date_of_birth",
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mediaType(value string) string {
	parsed, _, err := mime.ParseMediaType(value)
	if err != nil {
		return strings.ToLower(strings.TrimSpace(strings.Split(value, ";")[0]))
	}
	return parsed
}

func officeFormat(texts []string, fallback string) string {
	joined := strings.Join(texts, "\n")
	switch {
	case strings.Contains(joined, "word/"):
		return "docx"
	case strings.Contains(joined, "xl/"):
		return "xlsx"
	case strings.Contains(joined, "ppt/"):
		return "pptx"
	case strings.Contains(joined, "META-INF/manifest.xml"):
		return "odf"
	default:
		return strings.ToLower(strings.ReplaceAll(fallback, "/", "_"))
	}
}

func looksCSV(data []byte, contentType string) bool {
	if mediaType(contentType) == "text/csv" {
		return true
	}
	if mediaType(contentType) == "application/json" || strings.HasSuffix(mediaType(contentType), "+json") || !utf8.Valid(data) {
		return false
	}
	text := strings.TrimSpace(string(data))
	if text == "" || strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return false
	}
	reader := csv.NewReader(strings.NewReader(text))
	header, err := reader.Read()
	if err != nil || len(header) < 2 {
		return false
	}
	record, err := reader.Read()
	if err != nil || len(record) != len(header) {
		return false
	}
	for _, field := range header {
		if strings.TrimSpace(field) == "" {
			return false
		}
	}
	return true
}

func decodeJSONArtifact(data []byte, contentType string) ([]byte, bool) {
	media := mediaType(contentType)
	if media != "application/json" && !strings.HasSuffix(media, "+json") {
		return nil, false
	}
	var envelope struct {
		Attachments []struct {
			ContentBytes string `json:"contentBytes"`
		} `json:"attachments"`
	}
	if json.Unmarshal(data, &envelope) != nil || len(envelope.Attachments) == 0 || envelope.Attachments[0].ContentBytes == "" {
		return nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(envelope.Attachments[0].ContentBytes)
	if err != nil {
		return nil, false
	}
	return decoded, true
}

func Inspect(ctx context.Context, data []byte, options Options) Evidence {
	evidence := Evidence{SizeBytes: len(data), SHA256: digest(data), Complete: true, Coverage: "full"}
	if options.MaxBytes <= 0 || len(data) > options.MaxBytes {
		evidence.Complete = false
		evidence.Coverage = "metadata_only"
		evidence.Reason = "attachment exceeds inspection budget"
		return evidence
	}
	if decoded, ok := decodeJSONArtifact(data, options.ContentType); ok {
		data = decoded
		options.ContentType = "application/octet-stream"
		evidence.SizeBytes = len(data)
		evidence.SHA256 = digest(data)
	}
	if kind := fileinspect.Kind(data); kind != "" {
		expandedBudget := options.MaxBytes * 4
		if expandedBudget < 1<<20 {
			expandedBudget = 1 << 20
		}
		if expandedBudget > 64<<20 {
			expandedBudget = 64 << 20
		}
		result := fileinspect.Inspect(ctx, data, fileinspect.Limits{MaxBytes: expandedBudget, MaxDepth: extract.MaxExtractDepth})
		if result.Type == "ZIP" {
			evidence.Format = "zip"
		} else {
			evidence.Format = officeFormat(result.Texts, result.Type)
		}
		evidence.Complete = result.Complete
		if !result.Complete {
			evidence.Coverage = "partial"
			evidence.Reason = result.Reason
		}
		profileNestedCSVs(ctx, data, &evidence, expandedBudget)
		return evidence
	}
	if bytes.HasPrefix(data, []byte("%PDF-")) {
		evidence.Format = "pdf"
		evidence.Complete = false
		evidence.Coverage = "metadata_only"
		evidence.Reason = "PDF text extraction is not available in this release"
		return evidence
	}
	if looksCSV(data, options.ContentType) {
		evidence.Format = "csv"
		return profileCSV(ctx, data, evidence)
	}
	if utf8.Valid(data) {
		evidence.Format = "txt"
		text := strings.TrimSpace(string(data))
		if text != "" {
			evidence.Rows = len(strings.Split(text, "\n"))
		}
		return evidence
	}
	evidence.Format = "binary"
	evidence.Complete = false
	evidence.Coverage = "metadata_only"
	evidence.Reason = "attachment format has no text reader"
	return evidence
}

type csvColumn struct {
	categories map[string]bool
	nonempty   int
	patterns   map[string]int
}

func luhn(value string) bool {
	total := 0
	parity := len(value) % 2
	for index, char := range value {
		if char < '0' || char > '9' {
			return false
		}
		digit := int(char - '0')
		if index%2 == parity {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		total += digit
	}
	return total%10 == 0
}

func profileCSV(ctx context.Context, data []byte, evidence Evidence) Evidence {
	reader := csv.NewReader(bytes.NewReader(data))
	header, err := reader.Read()
	if err != nil {
		evidence.Complete = false
		evidence.Coverage = "metadata_only"
		evidence.Reason = "CSV header is unreadable"
		return evidence
	}
	reader.FieldsPerRecord = len(header)
	columns := make([]csvColumn, len(header))
	for index, value := range header {
		columns[index].categories = make(map[string]bool)
		columns[index].patterns = make(map[string]int)
		for name, pattern := range headerPatterns {
			if pattern.MatchString(value) {
				columns[index].categories[name] = true
			}
		}
	}
	categorySet := make(map[string]bool)
	for {
		if ctx != nil && ctx.Err() != nil {
			evidence.Complete = false
			evidence.Coverage = "partial"
			evidence.Reason = "attachment inspection was canceled"
			break
		}
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			evidence.Complete = false
			evidence.Coverage = "partial"
			evidence.Reason = "CSV row structure is unreadable"
			break
		}
		evidence.Rows++
		for index, value := range record {
			if index >= len(columns) {
				continue
			}
			value = strings.TrimSpace(value)
			if value == "" {
				continue
			}
			column := &columns[index]
			column.nonempty++
			for name, pattern := range valuePatterns {
				if pattern.MatchString(value) {
					column.patterns[name]++
				}
			}
			if hkid.Valid(value) {
				// Keep the established evidence field name while requiring the
				// checksum; shape-only HKID candidates are not retained as matches.
				column.patterns["hkid_shape"]++
			}
			digits := strings.Map(func(r rune) rune {
				if r >= '0' && r <= '9' {
					return r
				}
				return -1
			}, value)
			if len(digits) >= 13 && len(digits) <= 19 && luhn(digits) {
				column.patterns["luhn_valid_number"]++
			}
			if len(value) >= 8 && len(digits) >= 8 && phoneShapePattern.MatchString(value) {
				column.patterns["phone_shape"]++
			}
		}
	}
	for index, column := range columns {
		if len(column.categories) == 0 && len(column.patterns) == 0 {
			continue
		}
		retained := ColumnEvidence{Index: index + 1, NonEmptyValues: column.nonempty}
		for category := range column.categories {
			retained.Categories = append(retained.Categories, category)
			categorySet[category] = true
		}
		for pattern, count := range column.patterns {
			if count > 0 {
				if category := patternCategories[pattern]; category != "" {
					retained.Categories = append(retained.Categories, category)
					categorySet[category] = true
				}
				if retained.PatternMatches == nil {
					retained.PatternMatches = make(map[string]int)
				}
				retained.PatternMatches[pattern] = count
			}
		}
		slices.Sort(retained.Categories)
		retained.Categories = slices.Compact(retained.Categories)
		evidence.SensitiveColumns = append(evidence.SensitiveColumns, retained)
	}
	evidence.Restricted = evidence.Rows >= 100 && len(categorySet) >= 3
	return evidence
}

func profileNestedCSVs(ctx context.Context, data []byte, evidence *Evidence, budget int) {
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		evidence.Complete = false
		evidence.Coverage = "partial"
		evidence.Reason = "nested CSV reader is unavailable"
		return
	}
	remaining := budget
	for _, file := range archive.File {
		if file.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(file.Name), ".csv") {
			continue
		}
		if file.UncompressedSize64 > uint64(remaining) {
			evidence.Complete = false
			evidence.Coverage = "partial"
			evidence.Reason = "nested CSV exceeds inspection budget"
			break
		}
		reader, err := file.Open()
		if err != nil {
			evidence.Complete = false
			evidence.Coverage = "partial"
			evidence.Reason = "nested CSV member cannot be opened"
			continue
		}
		content, err := io.ReadAll(io.LimitReader(reader, int64(remaining)+1))
		_ = reader.Close()
		if err != nil || len(content) > remaining {
			evidence.Complete = false
			evidence.Coverage = "partial"
			evidence.Reason = "nested CSV member is incomplete"
			break
		}
		remaining -= len(content)
		nested := profileCSV(ctx, content, Evidence{Complete: true, Coverage: "full"})
		evidence.Rows += nested.Rows
		evidence.SensitiveColumns = append(evidence.SensitiveColumns, nested.SensitiveColumns...)
		evidence.Restricted = evidence.Restricted || nested.Restricted
		if !nested.Complete {
			evidence.Complete = false
			evidence.Coverage = "partial"
			if nested.Reason != "" {
				evidence.Reason = nested.Reason
			}
		}
	}
	categories := make(map[string]bool)
	for _, column := range evidence.SensitiveColumns {
		for _, category := range column.Categories {
			categories[category] = true
		}
	}
	if evidence.Rows >= 100 && len(categories) >= 3 {
		evidence.Restricted = true
	}
}
