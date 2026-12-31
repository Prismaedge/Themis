import type { BehaviorResponse, Bootstrap, BrowserObjectInput, BrowserObjectKind, BrowserObjects, BrowserSensorSettings, BrowserSensorSettingsUpdate, ChannelPolicy, ConnectionProfile, ExtensionGovernance, GuardrailModelConfig, GuardrailSettings, IdentityAccess, IdentityObjectInput, IdentityObjectKind, IncidentPage, Policy, PresidioSettings, Session, UrlVerdictSettings, UrlVerdictProviderConfig, UrlVerdictSourceStatus, ReviewedUrlAudit, ReviewedUrlEntry, ReviewedUrlList, AITrainingFeedbackAudit, AITrainingFeedbackEntry, AITrainingFeedbackList, UrlCandidateList, UrlClassificationJobList, UrlClassificationSuggestion, UrlClassificationRuntimeStatus } from './types'

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch(path, { ...options, headers: { 'Content-Type': 'application/json', ...options?.headers } })
  if (!response.ok) {
    const body = await response.json().catch(() => ({ error: `HTTP ${response.status}` }))
    const failure = new Error(body.error || `HTTP ${response.status}`) as Error & { details?: unknown }
    failure.details = body
    throw failure
  }
  return response.json()
}

async function download(path: string): Promise<{ blob: Blob; filename: string }> {
  const response = await fetch(path)
  if (!response.ok) {
    const body = await response.json().catch(() => ({ error: `HTTP ${response.status}` }))
    throw new Error(body.error || `HTTP ${response.status}`)
  }
  const disposition = response.headers.get('Content-Disposition') || ''
  const matched = /filename="?([^";]+)"?/i.exec(disposition)?.[1]
  const filename = (matched || 'themis-url-feedback.ndjson').replace(/[^A-Za-z0-9._-]/g, '_')
  return { blob: await response.blob(), filename }
}

export type BehaviorFilters = { provider?: string; endpoint_id?: string; intent?: string; classification?: string; destination?: string; severity?: string }

export const api = {
  bootstrap: () => request<Bootstrap>('/api/bootstrap'),
  sessionDetail: (id: string, endpointID: string) => request<Session>(`/api/sessions/${encodeURIComponent(id)}?endpoint_id=${encodeURIComponent(endpointID)}`),
  behavior: (filters: BehaviorFilters = {}) => {
    const parameters = new URLSearchParams()
    for (const [key, value] of Object.entries(filters)) if (value && value !== 'all') parameters.set(key, value)
    const query = parameters.toString()
    return request<BehaviorResponse>(`/api/behavior${query ? `?${query}` : ''}`)
  },
  presidioCatalog: () => request<{ name: string; label: string; default_mode: 'balanced' | 'strict' }[]>('/api/presidio/catalog'),
  updatePresidioSettings: (patch: Partial<Pick<PresidioSettings, 'contextual_mode' | 'person_mode' | 'minimum_score' | 'entities'>>) => request<PresidioSettings>('/api/presidio/settings', { method: 'PATCH', body: JSON.stringify(patch) }),
  updateGuardrailSettings: (patch: Partial<GuardrailModelConfig>) => request<GuardrailSettings>('/api/guardrail/settings', { method: 'PATCH', body: JSON.stringify(patch) }),
  updateBrowserSensorSettings: (patch: BrowserSensorSettingsUpdate) => request<BrowserSensorSettings>('/api/browser-sensor/settings', { method: 'PATCH', body: JSON.stringify(patch) }),
  updatePolicy: (id: string, patch: Partial<Pick<Policy, 'enabled' | 'action'>>) => request<Policy>(`/api/policies/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  createChannelPolicy: (input: Partial<Omit<ChannelPolicy, 'id' | 'updated_at'>> & { name: string; channel: string }) => request<ChannelPolicy>('/api/channel-policies', { method: 'POST', body: JSON.stringify(input) }),
  updateChannelPolicy: (id: string, patch: Partial<Pick<ChannelPolicy, 'name' | 'channel' | 'rule_type' | 'event_type' | 'event_types' | 'enabled' | 'action' | 'activity_actions' | 'entity_categories' | 'minimum_match_count' | 'minimum_agent_version' | 'endpoint_users' | 'endpoint_groups' | 'endpoint_group_ids' | 'managed_application_ids' | 'extension_ids' | 'extension_stores' | 'extension_permissions' | 'providers' | 'destinations' | 'file_extensions' | 'risk_categories' | 'internal_asset_ids' | 'data_type_ids' | 'file_profile_id' | 'comments' | 'warning_text' | 'policy_url' | 'override_allowed' | 'override_reason_required'>>) => request<ChannelPolicy>(`/api/channel-policies/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  cloneChannelPolicy: (id: string, position: 'above' | 'below') => request<ChannelPolicy>(`/api/channel-policies/${id}/clone`, { method: 'POST', body: JSON.stringify({ position }) }),
  moveChannelPolicy: (id: string, direction: 'up' | 'down', targetID = '') => request<ChannelPolicy[]>(`/api/channel-policies/${id}/move`, { method: 'POST', body: JSON.stringify({ direction, target_id: targetID }) }),
  deleteChannelPolicy: (id: string) => request<{ deleted: boolean; id: string }>(`/api/channel-policies/${id}`, { method: 'DELETE' }),
  browserObjects: () => request<BrowserObjects>('/api/browser-objects'),
  saveBrowserObject: (kind: BrowserObjectKind, input: BrowserObjectInput, id = '') => request<BrowserObjects['internal_assets'][number] | BrowserObjects['file_profiles'][number] | BrowserObjects['data_types'][number]>(`/api/browser-objects/${kind}${id ? `/${id}` : ''}`, { method: id ? 'PATCH' : 'POST', body: JSON.stringify(input) }),
  deleteBrowserObject: (kind: BrowserObjectKind, id: string) => request<{ deleted: boolean; id: string }>(`/api/browser-objects/${kind}/${id}`, { method: 'DELETE' }),
  identity: () => request<IdentityAccess>('/api/identity'),
  extensionStatus: () => request<ExtensionGovernance>('/api/extensions/status'),
  saveIdentityObject: (kind: IdentityObjectKind, input: IdentityObjectInput, id = '') => request<IdentityAccess['users'][number] | IdentityAccess['groups'][number] | IdentityAccess['managed_applications'][number]>(`/api/identity/${kind}${id ? `/${id}` : ''}`, { method: id ? 'PATCH' : 'POST', body: JSON.stringify(input) }),
  deleteIdentityObject: (kind: IdentityObjectKind, id: string) => request<{ deleted: boolean; id: string }>(`/api/identity/${kind}/${id}`, { method: 'DELETE' }),
  saveManagedApplicationConfig: (id: string, identifiers: string[]) => request<IdentityAccess['managed_applications'][number]>(`/api/managed-applications/config/${id}`, { method: 'PATCH', body: JSON.stringify({ organization_identifiers: identifiers }) }),
  updateConnectionProfile: (id: string, patch: Partial<Pick<ConnectionProfile, 'enabled' | 'inspection_mode' | 'inspection_domains' | 'inspection_urls' | 'bypass_domains' | 'bypass_urls'>>) => request<ConnectionProfile>(`/api/connection-profiles/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  incidents: ({ status = 'open', page = 1, pageSize = 50, query = '' }: { status?: string; page?: number; pageSize?: number; query?: string } = {}) => {
    const parameters = new URLSearchParams({ status, page: String(page), page_size: String(pageSize), query })
    return request<IncidentPage>(`/api/incidents?${parameters.toString()}`)
  },
  resolveIncident: (id: string) => request(`/api/incidents/${id}/resolve`, { method: 'POST', body: '{}' }),
  updateUrlVerdictSettings: (patch: Partial<Pick<UrlVerdictSettings, 'relay_enabled' | 'provider_url' | 'cache_days' | 'allow_stale' | 'evidence_max_html_bytes'>>) => request<UrlVerdictSettings>('/api/url-verdict/settings', { method: 'PATCH', body: JSON.stringify(patch) }),
  urlVerdictProviderStatus: () => request<{ sources: UrlVerdictSourceStatus[] }>('/api/url-verdict/provider/status'),
  urlVerdictProviderConfig: () => request<UrlVerdictProviderConfig>('/api/url-verdict/provider/config'),
  updateUrlVerdictProviderConfig: (config: UrlVerdictProviderConfig) => request<UrlVerdictProviderConfig>('/api/url-verdict/provider/config', { method: 'PUT', body: JSON.stringify(config) }),
  reviewedUrls: () => request<ReviewedUrlList>('/api/reviewed-url-classifications'),
  createReviewedUrl: (input: { url: string; categories: string[]; comment: string; allow_internal?: boolean }) => request<ReviewedUrlEntry>('/api/reviewed-url-classifications', { method: 'POST', body: JSON.stringify(input) }),
  importReviewedUrls: (content: string, allow_internal = false) => request<{ imported: number; status: 'pending' }>('/api/reviewed-url-classifications/import', { method: 'POST', body: JSON.stringify({ content, allow_internal }) }),
  updateReviewedUrl: (id: string, input: { action: 'edit' | 'approve' | 'reject' | 'revoke'; categories?: string[]; comment?: string }) => request<ReviewedUrlEntry>(`/api/reviewed-url-classifications/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(input) }),
  reconcileReviewedUrls: () => request<{ revision: number; entry_count: number; provider_version: string }>('/api/reviewed-url-classifications/reconcile', { method: 'POST', body: '{}' }),
  reviewedUrlAudit: () => request<{ audit: ReviewedUrlAudit[] }>('/api/reviewed-url-classifications/audit'),
  urlCandidates: () => request<UrlCandidateList>('/api/url-classification/candidates'),
  urlClassificationJobs: () => request<UrlClassificationJobList>('/api/url-classification/jobs'),
  urlClassificationStatus: () => request<UrlClassificationRuntimeStatus>('/api/url-classification/status'),
  reviewUrlSuggestion: (id: string, input: { action: 'approve' | 'reject'; corrected_categories?: string[]; rationale?: string }) => request<UrlClassificationSuggestion>(`/api/url-classification/suggestions/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(input) }),
  aiTrainingFeedback: () => request<AITrainingFeedbackList>('/api/ai-training-feedback'),
  createAITrainingFeedback: (input: { source_entry_id: string; corrected_categories: string[]; rationale: string }) => request<AITrainingFeedbackEntry>('/api/ai-training-feedback', { method: 'POST', body: JSON.stringify(input) }),
  updateAITrainingFeedback: (id: string, action: 'approve' | 'reject' | 'revoke') => request<AITrainingFeedbackEntry>(`/api/ai-training-feedback/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ action }) }),
  aiTrainingFeedbackAudit: () => request<{ audit: AITrainingFeedbackAudit[] }>('/api/ai-training-feedback/audit'),
  exportAITrainingFeedback: () => download('/api/ai-training-feedback/export'),
}
