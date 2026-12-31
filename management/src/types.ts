export type Verdict = 'allow' | 'block' | 'redact'
export type View = 'overview' | 'incidents' | 'settings-general' | 'settings-applications' | 'settings-identity' | 'extensions' | 'browser-access' | 'browser-browsing' | 'browser-dlp' | 'browser-events' | 'browser-internal-assets' | 'browser-file-profiles' | 'browser-data-types' | 'ai-url-review' | 'endpoints' | 'sessions' | 'behavior' | 'integrations' | 'shadow-ai'

export interface AttackMapping { framework: 'mitre_attack'; technique_id: string; technique_name?: string; mapping_origin: string; mapping_confidence?: number; attack_version?: string }
export interface IntentAssessment { label: string; origin: 'declared' | 'inferred'; confidence: number; basis?: string; model_version?: string; abstained?: boolean; evaluated_at?: string }
export interface AttachmentColumnEvidence { column_index: number; categories?: string[]; nonempty_values: number; pattern_matches?: Record<string, number> }
export interface AttachmentEvidence { format: string; complete: boolean; coverage: string; reason?: string; size_bytes: number; sha256: string; rows?: number; restricted: boolean; sensitive_columns?: AttachmentColumnEvidence[] }
export interface Finding { source: string; kind: string; rule_id?: string; severity: string; action: string; description: string; confidence?: number; data_categories?: string[]; match_count?: number; sensitivity?: string; movement_context?: string; confidence_basis?: string; policy_version?: string; attack_mappings?: AttackMapping[]; attachment?: AttachmentEvidence }
export interface BrowserEvidence {
  attempt_id: string; artifact_id: string; provider: string; action: string; artifact_kind: 'prompt' | 'attachment'
  extension_version: string; content_sha256?: string; media_type?: string; size_bytes: number
  coverage: string; reason_code: string; correlation_state: 'pending' | 'matched' | 'unmatched' | 'ambiguous' | 'superseded'
  matched_event_id?: string; matched_attempt_id?: string; captured_at: string; completed_at: string
}

export interface Decision {
  id: string; session_id: string; verdict: Verdict; transport: string; direction: string; created_at: string
  host?: string; destination_categories?: string[]; tool_method?: string; intent?: IntentAssessment; content_fingerprint?: string; browser_evidence?: BrowserEvidence
  attribution: { provider: string; channel: string; evidence: string; confidence: number; shadow_ai: boolean; service_name?: string; identity_source?: string }
  findings: Finding[]; coverage: { mediated: boolean; content_inspected: boolean }
  sensor?: { name: string; version?: string; record_type: string; event_type?: string; browser_family?: string; browser_version?: string; entropy_band?: 'high' | 'medium' | 'low' | 'insufficient'; content_bytes?: number }
}
export interface EventProducer { type: 'agent' | 'browser_sensor' | 'gateway' | 'firewall' | 'management' | 'reviewer'; id: string; version: string; contract_version: string }
export interface EndpointContext { hostname?: string; os?: { name?: string; version?: string }; agent_version?: string; user?: string; identity_source?: string }
export interface BrowserContext { family?: string; version?: string; extension_id?: string; extension_version?: string; observation_id?: string }
export interface ContentContext { status: 'not_requested' | 'inspected' | 'partial' | 'unsupported' | 'disabled' | 'failed'; language?: string; truncated?: boolean; content_sha256?: string; turn_complete?: boolean; redaction?: { status: 'not_applied' | 'pipelock' | 'presidio' | 'pipelock+presidio'; categories: string[] } }
export interface AnalysisReference { requested: boolean; status: 'not_requested' | 'pending' | 'completed' | 'partial' | 'failed' | 'timeout' | 'cancelled' | 'abstained' | 'stale' | 'superseded'; analysis_ids?: string[]; latest_evaluated_at?: string; error_class?: 'timeout' | 'unavailable' | 'invalid_response' | 'over_budget' | 'cancelled' }
export interface FieldAvailability { state: 'present' | 'observed_none' | 'not_applicable' | 'not_collected' | 'not_inspected' | 'disabled_by_policy' | 'redacted' | 'pending' | 'unavailable' | 'abstained' | 'stale' | 'conflict' | 'legacy_unavailable'; reason?: string; source?: string; observed_at?: string; analysis_id?: string }
export interface EventCorrelation { trace_id?: string; span_id?: string; request_id?: string; session_id?: string; conversation_id?: string; turn_id?: string; attempt_id?: string; artifact_id?: string; analysis_id?: string; publication_revision?: number }
export interface EventRetention { metadata_expires_at?: string; evidence_expires_at?: string; content_deleted_at?: string; policy_class?: string }
export interface UrlLabelEnrichment {
  schema_version: 'themis.url_label_enrichment.v1'
  status: 'pending' | 'classified' | 'unknown' | 'unavailable' | 'not_applicable'
  categories: string[]
  provider?: string
  provider_version?: string
  source: 'management_async_enrichment'
  requested_at: string
  observed_at?: string
  completed_at?: string
  expires_at?: string
  attempts: number
  error_class: string
}
export interface ThemisEvent { event_id: string; endpoint_id: string; endpoint_user?: string; occurred_at: string; decision: Decision; redacted_text?: string; schema_version?: string; ingested_at?: string; producer?: EventProducer; endpoint_context?: EndpointContext; browser_context?: BrowserContext; content_context?: ContentContext; analysis?: AnalysisReference; field_meta_version?: 1; field_meta?: Record<string, FieldAvailability>; correlation?: EventCorrelation; retention?: EventRetention; url_label?: UrlLabelEnrichment }
export interface Incident { id: string; event_id: string; title: string; provider: string; endpoint_id: string; severity: string; status: string; occurred_at: string; session_id: string; kind: string; attack_techniques: string[]; resolved_at?: string }
export interface IncidentPage { items: Incident[]; total: number; page: number; page_size: number; total_pages: number; status: string; query: string }
export interface Policy { id: string; name: string; category: string; enabled: boolean; action: string; scope: string; description: string; updated_at: string }
export interface ChannelPolicy {
  id: string; priority: number; name: string; channel: string; rule_type: 'genai' | 'browse' | 'access' | 'browsing' | 'extensions'; event_type: string; event_types?: string[]; signed_policy_ids?: string[]; enabled: boolean; action: 'audit' | 'warn' | 'block' | 'prevent' | 'off'
  activity_actions: string[]; entity_categories: string[]; minimum_match_count: number; endpoint_users: string[]; endpoint_groups: string[]; providers: string[]; destinations: string[]; file_extensions: string[]; risk_categories: string[]
  internal_asset_ids: string[]; data_type_ids: string[]; file_profile_id: string; comments: string
  endpoint_group_ids: string[]; managed_application_ids: string[]; extension_ids: string[]; extension_stores: string[]; extension_permissions: string[]
  warning_text: string; policy_url: string; override_allowed: boolean; override_reason_required: boolean
  minimum_agent_version: string; logging_enabled: boolean; updated_at: string
  protected_destinations: string[]; exclusions: string[]; protected_asset_ids: string[]; excluded_asset_ids: string[]
  safe_search: boolean | null; search_reputation: boolean | null; incognito_mode: 'none' | 'enable' | 'disable'
  access_upload_action: '' | 'allow' | 'audit' | 'block'; access_download_action: '' | 'allow' | 'audit' | 'block'
  file_size_limit_bytes: number; upload_size_exceeded: string; download_size_exceeded: string; upload_inspection_error: string; download_inspection_error: string
}
export interface InternalAsset { id: string; name: string; entries: string[]; include_subdomains: boolean; comments: string; created_at: string; updated_at: string }
export interface FileProfile { id: string; name: string; description: string; file_extensions: string[]; unsupported_files: 'allow' | 'block'; maximum_file_size_mb: number; size_exceeded_upload: 'allow' | 'block'; size_exceeded_download: 'allow' | 'block'; inspection_error_upload: 'allow' | 'block'; inspection_error_download: 'allow' | 'block'; comments: string; created_at: string; updated_at: string }
export interface DataTypeObject { id: string; name: string; category: string; match_categories: string[]; detection: string; description: string; geography: string; subcategory: string; default_mode: string; source_id: string; custom: boolean; comments: string; created_at: string; updated_at: string }
export interface BrowserObjects { internal_assets: InternalAsset[]; file_profiles: FileProfile[]; data_types: DataTypeObject[] }
export interface IdentityUser { id: string; name: string; subject: string; email: string; phone: string; enabled: boolean; comments: string; created_at: string; updated_at: string }
export interface IdentityGroup { id: string; name: string; description: string; member_ids: string[]; comments: string; created_at: string; updated_at: string }
export interface ManagedApplication { id: string; name: string; type: 'configured' | 'custom'; application_kind?: 'genai' | 'web' | 'cloud' | 'social'; organization_identifiers: string[]; main_url: string; related_urls: string[]; comments: string; created_at: string; updated_at: string }
export interface IdentityAccess { users: IdentityUser[]; groups: IdentityGroup[]; managed_applications: ManagedApplication[] }
export interface ExtensionPackage { id: string; version: string; sha256: string; minimum_agent_version: string; crx_url: string; manifest_url: string; public_key_url: string; install_modes: string[] }
export interface ExtensionGovernance {
  package: ExtensionPackage
  summary: { endpoints_observed: number; observations: number; versions: { version: string; count: number }[] }
  endpoints: { endpoint_id: string; endpoint_user: string; observations: number; extension_versions: string[]; last_observation: string; reason_code: string }[]
  rules: ChannelPolicy[]
}
export type BrowserObjectKind = 'internal-assets' | 'file-profiles' | 'data-types'
export interface BrowserObjectInput {
  name: string; entries?: string[]; include_subdomains?: boolean; description?: string; file_extensions?: string[]; unsupported_files?: 'allow' | 'block'
  maximum_file_size_mb?: number; size_exceeded_upload?: 'allow' | 'block'; size_exceeded_download?: 'allow' | 'block'; inspection_error_upload?: 'allow' | 'block'; inspection_error_download?: 'allow' | 'block'
  category?: string; match_categories?: string[]; comments?: string; source_id?: string
}
export type IdentityObjectKind = 'users' | 'groups' | 'managed-applications'
export interface IdentityObjectInput {
  name: string; subject?: string; email?: string; phone?: string; enabled?: boolean; description?: string; member_ids?: string[]
  type?: 'configured' | 'custom'; organization_identifiers?: string[]; main_url?: string; related_urls?: string[]; comments?: string
}
export interface ConnectionProfile { id: string; provider: string; application_kind?: 'genai' | 'web' | 'cloud' | 'social'; enabled: boolean; inspection_mode: 'discovery' | 'conversation'; inspection_domains: string[]; inspection_urls: string[]; bypass_domains: string[]; bypass_urls: string[]; updated_at: string }
export type PresidioMode = 'balanced' | 'strict' | 'suppress'
export interface PresidioEntityConfig { mode?: PresidioMode; minimum_score?: number }
export interface PresidioSettings { contextual_mode: PresidioMode; person_mode: PresidioMode; minimum_score: number; entities: Record<string, PresidioEntityConfig>; updated_at: string }
export interface GuardrailModelConfig { temperature: number; seed: number; num_predict: number; num_context: number; threads: number; timeout_seconds: number; keep_alive_seconds: number; max_runes: number; finding_confidence: number; thinking: boolean }
export interface GuardrailSettings extends GuardrailModelConfig { updated_at: string }
export interface BrowserSensorSettings { inspection_failure_mode: 'fail_open' | 'fail_closed'; navigation_enforcement_enabled: boolean; navigation_enforcement_endpoint_ids: string[]; download_enforcement_enabled: boolean; updated_at: string }
export type BrowserSensorSettingsUpdate = Pick<BrowserSensorSettings, 'inspection_failure_mode'> & Partial<Pick<BrowserSensorSettings, 'navigation_enforcement_enabled' | 'navigation_enforcement_endpoint_ids' | 'download_enforcement_enabled'>>
export interface UrlVerdictSettings { relay_enabled: boolean; provider_url: string; cache_days: number; allow_stale: boolean; evidence_max_html_bytes: number; updated_at: string }
export interface UrlVerdictFeedConfig { enabled: boolean; url: string; checksum_url?: string; expected_sha256?: string; interval_hours: number }
export interface UrlVerdictProviderConfig { update_enabled: boolean; ut1: UrlVerdictFeedConfig; phishing_domains: UrlVerdictFeedConfig; phishing_links: UrlVerdictFeedConfig }
export interface UrlVerdictSourceStatus { name: string; version: string; license: string; entry_count: number; updated_at: string }
export type ReviewedUrlStatus = 'pending' | 'approved' | 'rejected' | 'revoked'
export interface ReviewedUrlEntry { id: string; host: string; url_scope: 'host'; categories: string[]; comment: string; source: 'manual' | 'csv_import' | 'approved_ai'; suggestion_id?: string; status: ReviewedUrlStatus; created_at: string; updated_at: string; revision: number }
export interface ReviewedUrlPublication { published_revision: number; status: 'never' | 'published' | 'failed'; error_class: string; updated_at: string }
export interface ReviewedUrlList { revision: number; updated_at: string; entries: ReviewedUrlEntry[]; publication: ReviewedUrlPublication }
export interface ReviewedUrlAudit { id: string; entry_id: string; host: string; action: string; actor: string; from_status: string; to_status: string; revision: number; occurred_at: string }
export type AITrainingFeedbackStatus = 'pending' | 'approved' | 'rejected' | 'revoked'
export interface AITrainingFeedbackEntry { id: string; schema_version: number; taxonomy_version: string; source_entry_id: string; source_revision: number; host: string; previous_categories: string[]; corrected_categories: string[]; feedback_kind: 'correction' | 'confirmation'; rationale: string; status: AITrainingFeedbackStatus; actor: string; created_at: string; updated_at: string; created_revision: number; decision_revision: number; decision_actor: string; decided_at: string }
export interface AITrainingFeedbackList { schema_version: number; revision: number; dataset_revision: number; entries: AITrainingFeedbackEntry[] }
export interface AITrainingFeedbackAudit { id: string; feedback_id: string; host: string; action: string; actor: string; from_status: string; to_status: string; revision: number; dataset_revision: number; occurred_at: string }
export interface UrlCandidate {
  candidate_id: string; host: string; registrable_domain: string
  state: 'pending' | 'fetching' | 'analyzing' | 'suggested' | 'abstained' | 'failed' | 'cancelled' | 'approved' | 'rejected' | 'resolved' | 'expired'
  first_seen_at: string; last_seen_at: string; last_verified_unknown_at: string; occurrence_count: number; endpoint_count: number
  provider_version: string; attempts: number; analysis_revision: number; last_error_class: string
}
export interface UrlProductIdentity {
  schema_version: 'themis.url_product_identity.v1'; product_name: string
  product_type: 'ai_assistant' | 'ai_platform' | 'developer_platform' | 'search_portal' | 'finance_platform' | 'news_media' | 'web_infrastructure' | 'business_productivity' | 'other' | 'unknown'
  ai_role: 'core_product' | 'integrated_feature' | 'mentioned_only' | 'none' | 'unknown'
  confidence: number; confidence_basis: string; evidence_summary: string[]
  final_url: string; content_language: string; content_truncated: boolean; evidence_content_sha256: string; extraction_version: string
  skill_id: string; skill_version: string; model_version: string
}
export type UrlClassificationJobState = 'pending' | 'fetching' | 'analyzing' | 'suggested' | 'abstained' | 'failed' | 'cancelled' | 'approved' | 'rejected'
export interface UrlClassificationJob {
  job_id: string; candidate_id: string; host: string; state: UrlClassificationJobState; fetch_state: string; model_state: string
  attempts: number; analysis_revision: number; error_class: string; cancellation_reason?: string; suggestion_id: string; created_at: string; updated_at: string
  identity_state?: 'pending' | 'identifying' | 'completed' | 'unknown' | 'failed'; product_identity?: UrlProductIdentity
}
export interface UrlClassificationSuggestion {
  suggestion_id: string; job_id: string; candidate_id: string; host: string; categories: string[]; primary_category: string
  decision: 'suggest' | 'abstain'; confidence: number; confidence_basis: string; analysis_mode: 'webpage_content' | 'metadata_only'; fetch_status: string
  final_url: string; content_language: string; content_truncated: boolean; evidence_content_sha256: string; extraction_version: string
  taxonomy_version: string; skill_id: string; skill_version: string; model_version: string; adapter_version: string
  status: 'suggested' | 'abstained' | 'approved' | 'rejected'; reviewer: string; rationale: string; reviewed_entry_id: string; reviewed_at: string; created_at: string
  publication_status?: 'not_published' | 'pending' | 'published' | 'failed'
  product_identity?: UrlProductIdentity; abstention_reason?: string
}
export interface UrlCandidateList { revision: number; entries: UrlCandidate[] }
export interface UrlClassificationJobList { revision: number; entries: UrlClassificationJob[]; suggestions: UrlClassificationSuggestion[] }
export interface UrlClassificationRuntimeJobs {
  pending: number; fetching: number; analyzing: number; suggested: number; abstained: number; failed: number; cancelled: number; approved: number; rejected: number
  active: number; queued: number; workers: number; max_pending: number; last_error_class: string
}
export interface UrlClassificationRuntimeStatus {
  collection: { enabled: boolean; allowlisted_endpoints: number }
  worker: { enabled: boolean }
  evidence: { enabled: boolean; status: 'disabled' | 'ready' | 'unavailable' }
  model: { configured: boolean; model_version: string; endpoint_protocol: string }
  jobs: UrlClassificationRuntimeJobs
}
export interface Endpoint { id: string; hostname: string; user: string; os: string; version: string; status: string; coverage: string; last_seen: string; policy: string; trust?: string; policy_status?: string; compliance?: string; last_heartbeat?: string; sic_key_fingerprint?: string; ip_addresses?: string[] }
export interface BehaviorRisk { endpoint_id: string; endpoint_user: string; provider: string; score: number; risk: 'low' | 'medium' | 'high'; reasons: string[]; events: number; blocked: number; redactions: number; sessions: number; last_seen: string }
export interface ShadowAIRecord {
  id: string; provider: string; service_name: string; endpoint_id: string; endpoint_user: string; channels: string[]; transports: string[]; evidence: string[]; sessions: number; confidence: number; events: number; first_seen: string; last_seen: string; identification: 'verified' | 'identified' | 'mcp_detected'
}
export type IntentOrigin = 'declared' | 'inferred' | 'unknown'
export type BehaviorSeverity = 'other' | 'low' | 'medium' | 'high' | 'critical'
export interface SessionReference { id: string; endpoint_id: string; endpoint_user: string; provider: string; last_seen: string; intent_origin: IntentOrigin; intent_confidence: number }
export interface SessionBehavior {
  intent: { label: string; origin: IntentOrigin; confidence: number; basis: string }
  sources: string[]; destinations: string[]
  classifications: { id: string; label: string; event_count: number; severity: BehaviorSeverity; detectors: string[] }[]
  policy_versions: string[]; content: 'redacted'; coverage: 'observed_messages_only' | 'observed_messages_and_attachments' | 'attachment_only' | 'browser_observation_only'
}
export interface Session {
  id: string; provider: string; service_name: string; endpoint_id: string; endpoint_user: string
  started_at: string; last_seen: string; duration_seconds: number; status: 'active' | 'closed'
  message_count: number; finding_count: number; confidence: number
  transports: string[]; channels: string[]; evidence: string[]; verdicts: Verdict[]
  messages?: { id: string; source_id: string; direction: string; occurred_at: string; verdict: Verdict; transport: string; content: string }[]
  findings: (Finding & { id: string })[]
  analysis_warnings?: (Finding & { id: string })[]
  browser_observations?: BrowserEvidence[]
  behavior: SessionBehavior
}
export interface BehaviorFlow {
  id: string; intent: string; intent_origin: IntentOrigin; intent_confidence: number
  classification: string; destination: string; severity: BehaviorSeverity
  session_count: number; event_count: number; last_seen: string
  providers: string[]; endpoints: string[]; users: string[]; session_refs: SessionReference[]; session_refs_truncated: boolean
}
export interface BehaviorResponse {
  summary: { sessions: number; sensitive_sessions: number; unknown_intent_sessions: number; shadow_ai_sessions: number; flagged_sessions: number }
  flows: BehaviorFlow[]; total_flows: number; flows_limited: boolean
  options: { providers: string[]; endpoints: string[]; intents: string[]; classifications: string[]; destinations: string[] }
  privacy: { content: string; evidence: string; intent: string }; counting: string
}
export interface Bootstrap {
  gateway: { proxy_url: string; ca_download: string; inspection: string }
  sessions: Session[]
  presidio_settings: PresidioSettings
  guardrail_settings: GuardrailSettings
  browser_sensor_settings: BrowserSensorSettings
  url_verdict_settings: UrlVerdictSettings
  updated_at: string
  metrics: { mediated_flows: number; throughput_per_hour: number; open_incidents: number; blocked: number; shadow_ai: number; protected_endpoints: number; redactions: number; numbat: { events: number; findings: number; dlp_findings: number; entropy: { high: number; medium: number; low: number }; agents: string[] }; series: { label: string; total: number; blocked: number }[] }
  events: ThemisEvent[]; incident_page: IncidentPage; policies: Policy[]; channel_policies: ChannelPolicy[]; browser_objects: BrowserObjects; identity_access: IdentityAccess; extension_governance: ExtensionGovernance; connection_profiles: ConnectionProfile[]; endpoints: Endpoint[]; behavior: BehaviorRisk[]; shadow_ai_inventory: ShadowAIRecord[]
  integrations: { name: string; status: string; detail: string }[]
}
