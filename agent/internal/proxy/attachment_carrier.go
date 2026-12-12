// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
)

// selectAttachmentPart chooses the first supported document rather than the
// first multipart field, which is often JSON or text metadata. Unsupported
// binary parts are considered only after document and text candidates.
func selectAttachmentPart(ctx context.Context, parts [][]byte, options attachment.Options) []byte {
	for _, part := range parts {
		evidence := attachment.Inspect(ctx, part, options)
		if evidence.Format != "txt" && evidence.Format != "binary" {
			return part
		}
	}
	for _, part := range parts {
		if evidence := attachment.Inspect(ctx, part, options); evidence.Format == "binary" {
			return part
		}
	}
	if len(parts) > 0 {
		return parts[0]
	}
	return nil
}
