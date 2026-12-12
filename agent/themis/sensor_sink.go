package themis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

// EngineActivitySink adapts normalized sensor activity to the existing unified
// inspection and evidence boundary. Artifact bytes are never retained after Emit.
type EngineActivitySink struct {
	Engine *Engine
}

func (s EngineActivitySink) Emit(ctx context.Context, activity Activity, artifact ArtifactStream) error {
	if s.Engine == nil {
		return fmt.Errorf("activity engine is unavailable")
	}
	normalized, err := activity.Normalized()
	if err != nil {
		return err
	}
	if artifact == nil {
		_, err = s.Engine.InspectActivity(ctx, normalized, "")
		return err
	}
	metadata := artifact.Metadata()
	metadata.FileExtension = strings.ToLower(strings.TrimSpace(metadata.FileExtension))
	metadata.ContentSHA256 = strings.ToLower(strings.TrimSpace(metadata.ContentSHA256))
	if metadata.DeclaredSize < 0 || metadata.DeclaredSize > 25<<20 {
		_ = artifact.Close()
		return fmt.Errorf("artifact exceeds the sensor inspection budget")
	}
	if normalized.Artifact == nil {
		normalized.Artifact = &metadata
	} else if *normalized.Artifact != metadata {
		_ = artifact.Close()
		return fmt.Errorf("artifact metadata does not match the activity")
	}
	data, readErr := io.ReadAll(io.LimitReader(artifact, metadata.DeclaredSize+1))
	closeErr := artifact.Close()
	if readErr != nil || closeErr != nil {
		return fmt.Errorf("artifact inspection stream failed")
	}
	if int64(len(data)) != metadata.DeclaredSize {
		return fmt.Errorf("artifact inspection is incomplete")
	}
	if metadata.ContentSHA256 != "" {
		digest := sha256.Sum256(data)
		if hex.EncodeToString(digest[:]) != metadata.ContentSHA256 {
			return fmt.Errorf("artifact transport digest mismatch")
		}
	}
	_, err = s.Engine.InspectActivity(ctx, normalized, string(data))
	return err
}
