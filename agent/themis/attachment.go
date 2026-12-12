// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"sort"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
)

func attachmentDataCategories(evidence *attachment.Evidence) []string {
	categories := make(map[string]bool)
	for _, column := range evidence.SensitiveColumns {
		for _, category := range column.Categories {
			switch category {
			case "customer_identifier":
				categories["customer_data"] = true
				categories["pii"] = true
			case "employment":
				categories["employee_data"] = true
			case "financial":
				categories["financial_data"] = true
			case "health":
				categories["phi"] = true
			default:
				categories["pii"] = true
			}
		}
	}
	result := make([]string, 0, len(categories))
	for category := range categories {
		result = append(result, category)
	}
	sort.Strings(result)
	return result
}
