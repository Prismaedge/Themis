import type { BrowserObjects, ChannelPolicy, IdentityAccess, ManagedApplication } from './types'

export type Capability = 'access' | 'browsing' | 'dlp'
export type DestinationMode = 'any' | 'genai' | 'managed' | 'specific'
export type EventOption = { channel: string; event_type: string; activity: string; label: string; description: string }

export const eventOptions: Record<Capability, EventOption[]> = {
  access: [{ channel: 'web_access', event_type: 'access', activity: 'connect', label: 'Access', description: 'Mediated website access' }],
  browsing: [
    { channel: 'password_reuse', event_type: 'password_reuse', activity: 'submit', label: 'Password Reuse', description: 'Corporate password-field submission' },
    { channel: 'phishing_protection', event_type: 'phishing_event', activity: 'connect', label: 'Phishing Event', description: 'Verified reputation verdicts' },
  ],
  dlp: [
    { channel: 'browser_prompt', event_type: 'prompt', activity: 'submit', label: 'Prompt', description: 'Final GenAI prompt submission' },
    { channel: 'browser_upload', event_type: 'file_upload', activity: 'upload', label: 'File Upload', description: 'Files selected or dropped into GenAI' },
    { channel: 'browser_download', event_type: 'file_download', activity: 'download', label: 'File Download', description: 'Mediated browser file downloads' },
    { channel: 'browser_prompt', event_type: 'paste', activity: 'paste', label: 'Paste', description: 'Text pasted into a managed web application' },
    { channel: 'browser_prompt', event_type: 'copy', activity: 'copy', label: 'Copy', description: 'Text copied from a managed web application' },
  ],
}

export type Draft = {
  name: string; channel: string; rule_type: ChannelPolicy['rule_type']; event_type: string; event_types: string[]; enabled: boolean; action: ChannelPolicy['action']
  source: 'all' | 'selected'; endpoint_users: string; endpoint_groups: string; endpoint_group_ids: string[]; destination_mode: DestinationMode
  legacy_providers: string[]; destinations: string; internal_asset_ids: string[]; data_type_ids: string[]; entity_categories: string
  file_extensions: string[]; file_profile_id: string; risk_categories: string; comments: string; warning_text: string
  managed_application_ids: string[]; minimum_match_count: number; override_reason_required: boolean; logging_enabled: boolean
  protected_destinations: string; exclusions: string; protected_asset_ids: string[]; excluded_asset_ids: string[]
  safe_search: boolean; search_reputation: boolean; incognito_mode: 'none' | 'enable' | 'disable'
  access_upload_action: '' | 'allow' | 'audit' | 'block'; access_download_action: '' | 'allow' | 'audit' | 'block'
}

export const listText = (value: string) => value.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean)
const listValue = (value: string[]) => value.join('\n')
const providerKey = (value: string) => value.toLowerCase().replace(/[^a-z0-9]/g, '')

export function applicationForProvider(applications: ManagedApplication[], provider: string) {
  const key = providerKey(provider)
  return applications.find((application) => providerKey(application.id) === key || providerKey(application.name) === key)
}

export function managedApplicationIDs(policy: Pick<ChannelPolicy, 'managed_application_ids' | 'providers'>, identity: IdentityAccess) {
  const ids = new Set(policy.managed_application_ids.filter((id) => identity.managed_applications.some((application) => application.id === id)))
  for (const provider of policy.providers) {
    const application = applicationForProvider(identity.managed_applications, provider)
    if (application) ids.add(application.id)
  }
  return [...ids]
}

export function eventOptionFor(capability: Capability, draft: Pick<Draft, 'channel' | 'event_type'>) {
  return eventOptions[capability].find((item) => item.channel === draft.channel && item.event_type === draft.event_type)
    || eventOptions[capability].find((item) => item.channel === draft.channel)
    || eventOptions[capability][0]
}

export function selectedEventOptions(capability: Capability, draft: Pick<Draft, 'channel' | 'event_type' | 'event_types'>) {
  const selected = draft.event_types || [draft.event_type]
  return eventOptions[capability].filter((item) => selected.includes(item.event_type))
}

export function withEventTypes(draft: Draft, capability: Capability, selected: string[]): Draft {
  const options = eventOptions[capability].filter((item) => selected.includes(item.event_type))
  const primary = options[0]
  return {
    ...draft,
    event_types: options.map((item) => item.event_type),
    channel: primary?.channel || draft.channel,
    event_type: primary?.event_type || draft.event_type,
  }
}

export function defaultDraft(capability: Capability): Draft {
  const option = eventOptions[capability][0]
  return {
    name: '', channel: option.channel, rule_type: capability === 'dlp' ? 'genai' : capability, event_type: option.event_type, event_types: [option.event_type],
    enabled: true, action: capability === 'dlp' ? 'block' : 'audit', source: 'all', endpoint_users: '', endpoint_groups: '',
    destination_mode: capability === 'dlp' ? 'genai' : 'any', legacy_providers: [], destinations: '', internal_asset_ids: [], data_type_ids: [],
    entity_categories: '', file_extensions: [], file_profile_id: '', risk_categories: '', comments: '',
    warning_text: 'Sensitive content may be leaving the approved boundary.', endpoint_group_ids: [], managed_application_ids: [],
    minimum_match_count: 1, override_reason_required: true, logging_enabled: true,
    protected_destinations: '', exclusions: '', protected_asset_ids: [], excluded_asset_ids: [],
    safe_search: false, search_reputation: false, incognito_mode: 'none', access_upload_action: '', access_download_action: '',
  }
}

export function draftFor(policy: ChannelPolicy, identity: IdentityAccess): Draft {
  const applicationIDs = managedApplicationIDs(policy, identity)
  return {
    name: policy.name, channel: policy.channel, rule_type: policy.rule_type, event_type: policy.event_type, event_types: policy.event_types?.length ? policy.event_types : [policy.event_type], enabled: policy.enabled,
    action: policy.action, source: policy.endpoint_users.length || policy.endpoint_groups.length || policy.endpoint_group_ids.length ? 'selected' : 'all',
    endpoint_users: listValue(policy.endpoint_users), endpoint_groups: listValue(policy.endpoint_groups),
    destination_mode: applicationIDs.length || policy.providers.length ? 'managed' : policy.internal_asset_ids.length || policy.destinations.length ? 'specific' : 'any',
    legacy_providers: policy.providers, destinations: listValue(policy.destinations), internal_asset_ids: policy.internal_asset_ids,
    data_type_ids: policy.data_type_ids, entity_categories: listValue(policy.entity_categories), file_extensions: policy.file_extensions,
    file_profile_id: policy.file_profile_id, risk_categories: listValue(policy.risk_categories), comments: policy.comments,
    warning_text: policy.warning_text || 'Sensitive content may be leaving the approved boundary.', endpoint_group_ids: policy.endpoint_group_ids, managed_application_ids: applicationIDs,
    minimum_match_count: policy.minimum_match_count || 1, override_reason_required: policy.override_reason_required, logging_enabled: policy.logging_enabled !== false,
    protected_destinations: listValue(policy.protected_destinations || []), exclusions: listValue(policy.exclusions || []), protected_asset_ids: policy.protected_asset_ids || [], excluded_asset_ids: policy.excluded_asset_ids || [],
    safe_search: policy.safe_search === true, search_reputation: policy.search_reputation === true, incognito_mode: policy.incognito_mode || 'none',
    access_upload_action: policy.access_upload_action || '', access_download_action: policy.access_download_action || '',
  }
}

export function policyInput(draft: Draft, capability: Capability, identity: IdentityAccess, objects: BrowserObjects) {
  const selectedOptions = selectedEventOptions(capability, draft)
  const option = selectedOptions[0] || eventOptionFor(capability, draft)
  const configuredApplicationIDs = identity.managed_applications.filter((application) => application.type === 'configured' && (application.application_kind || 'genai') === 'genai').map((application) => application.id)
  const managedApplicationIds = draft.destination_mode === 'genai' ? configuredApplicationIDs : draft.destination_mode === 'managed' ? draft.managed_application_ids : []
  const selectedCategories = new Set(objects.data_types.filter((item) => draft.data_type_ids.includes(item.id)).flatMap((item) => item.match_categories))
  const additionalCategories = capability === 'dlp' ? listText(draft.entity_categories).filter((category) => !selectedCategories.has(category)) : []
  const fileExtensions = draft.file_profile_id ? [] : draft.file_extensions
  const accessFileEvents = capability === 'access' ? [...draft.access_upload_action ? ['file_upload'] : [], ...draft.access_download_action ? ['file_download'] : []] : []
  const fileScoped = (capability === 'dlp' && selectedOptions.some((item) => ['file_upload', 'file_download'].includes(item.event_type))) || accessFileEvents.length > 0
  const scopedFileExtensions = fileScoped ? fileExtensions : []
  const fileProfileID = fileScoped ? draft.file_profile_id : ''
  const expandedAdapterIDs = new Set(['gmail', 'outlook', 'facebook', 'onedrive', 'google_drive'])
  const requiresExpandedProtocol = selectedOptions.some((item) => item.event_type === 'copy') || managedApplicationIds.some((id) => expandedAdapterIDs.has(id))
  return {
    name: draft.name.trim(), channel: option.channel, rule_type: draft.rule_type, event_type: option.event_type, event_types: [...selectedOptions.map((item) => item.event_type), ...accessFileEvents],
    enabled: draft.enabled, action: draft.action, activity_actions: [option.activity],
    endpoint_users: draft.source === 'selected' ? listText(draft.endpoint_users) : [], endpoint_groups: draft.source === 'selected' ? listText(draft.endpoint_groups) : [],
    endpoint_group_ids: draft.source === 'selected' ? draft.endpoint_group_ids : [], managed_application_ids: managedApplicationIds,
    providers: draft.destination_mode === 'specific' ? draft.legacy_providers : [], destinations: draft.destination_mode === 'specific' ? listText(draft.destinations) : [], internal_asset_ids: draft.destination_mode === 'specific' ? draft.internal_asset_ids : [],
    data_type_ids: capability === 'dlp' ? draft.data_type_ids : [], entity_categories: additionalCategories,
    file_extensions: scopedFileExtensions, file_profile_id: fileProfileID, risk_categories: listText(draft.risk_categories),
    comments: draft.comments.trim(), warning_text: draft.warning_text.trim(), override_allowed: true, override_reason_required: draft.override_reason_required, logging_enabled: draft.logging_enabled,
    minimum_match_count: capability === 'dlp' ? draft.minimum_match_count : 1,
    minimum_agent_version: requiresExpandedProtocol || capability === 'browsing' || capability === 'access' || Boolean(fileProfileID) ? '0.1.26' : selectedOptions.some((item) => item.event_type === 'paste') ? '0.1.25' : draft.minimum_match_count > 1 ? '0.1.24' : ['web_access', 'browser_download', 'password_reuse', 'phishing_protection'].includes(option.channel) || scopedFileExtensions.length || fileProfileID ? '0.1.22' : '0.1.18',
    protected_destinations: capability === 'browsing' ? listText(draft.protected_destinations) : [], exclusions: capability === 'browsing' ? listText(draft.exclusions) : [],
    protected_asset_ids: capability === 'browsing' ? draft.protected_asset_ids : [], excluded_asset_ids: capability === 'browsing' ? draft.excluded_asset_ids : [],
    safe_search: capability === 'browsing' ? draft.safe_search : null, search_reputation: capability === 'browsing' ? draft.search_reputation : null, incognito_mode: capability === 'browsing' ? draft.incognito_mode : 'none',
    access_upload_action: capability === 'access' ? draft.access_upload_action : '', access_download_action: capability === 'access' ? draft.access_download_action : '',
  }
}
