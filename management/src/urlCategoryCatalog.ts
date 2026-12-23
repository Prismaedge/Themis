import catalog from '../server/url_category_catalog.json' with { type: 'json' }

export type UrlCategory = { id: string; label: string; group: string; description: string }

export const urlCategoryGroups = ['Security & reputation', 'Content & regulated', 'Web applications', 'General destinations', 'Infrastructure & unclassified', 'Custom / provider-specific'] as const

export const urlCategoryCatalog: UrlCategory[] = catalog

export function categoriesForSelection(selected: string[]) {
  const known = new Set(urlCategoryCatalog.map((item) => item.id))
  const custom = [...new Set(selected.map((item) => item.toLowerCase()).filter((item) => item && !known.has(item)))].map((id) => ({
    id, label: id, group: 'Custom / provider-specific', description: 'Existing custom value retained for this policy. Configure equivalent provider support before enforcement.',
  }))
  return [...urlCategoryCatalog, ...custom]
}
