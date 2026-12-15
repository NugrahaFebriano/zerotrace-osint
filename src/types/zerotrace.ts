export type FindingBadge =
  | "PDF"
  | "XLSX"
  | "DOCX"
  | "CSV"
  | "WEB"
  | "COMMIT"
  | "BREACH"
  | "PASSWORD"
  | "DOMAIN";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type VectorKind =
  | "dork_document"
  | "dork_repository"
  | "dork_handle"
  | "email_breach"
  | "password_hash"
  | "username_footprint"
  | "git_commit_email"
  | "domain_surface";

export interface RawFindingInput {
  id: string;
  vector: VectorKind;
  badge: FindingBadge;
  title: string;
  source_url: string;
  snippet: string;
  source_label: string;
  published_date?: string | null;
  metadata_tags: string[];
}

export interface ScrubbedFinding {
  id: string;
  vector: VectorKind;
  badge: FindingBadge;
  severity: Severity;
  title_redacted: string;
  snippet_redacted: string;
  llm_safe_summary: string;
  source_url: string;
  source_domain: string;
  source_label: string;
  published_date: string | null;
  redaction_count: number;
  metadata_tags: string[];
}

export interface VectorScores {
  dork_exposure: number;
  breach_severity: number;
  identity_correlation: number;
  domain_surface: number;
}

export interface RedactionStats {
  national_ids_masked: number;
  phones_masked: number;
  emails_masked: number;
  secrets_masked: number;
  subject_names_tokenized: number;
}

export interface GraphNode {
  id: string;
  label: string;
  llm_label: string;
  kind: string;
  risk_level: Severity;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relation: string;
  risk_weight: number;
}

export interface RemediationItem {
  id: string;
  priority: Severity;
  title: string;
  category: string;
  score_reduction: number;
  target_url: string | null;
  completed: boolean;
}

export interface EnclaveEvaluation {
  exposure_score: number;
  raw_unmitigated_score: number;
  security_grade: string;
  vector_scores: VectorScores;
  redaction_stats: RedactionStats;
  doxxing_chain_detected: boolean;
  findings: ScrubbedFinding[];
  graph_nodes: GraphNode[];
  graph_edges: GraphEdge[];
  remediations: RemediationItem[];
  llm_sanitized_brief: string;
  claims_digest_hex: string;
}

export interface T3EnclaveReceipt {
  enclave_mode: "t3n_hardware_tee_wasm32_wasip2" | "local_wasm_enclave_pre_key";
  live_t3n_connected: boolean;
  environment: string;
  tenant_did: string;
  caller_did: string;
  caller_did_commitment: string;
  contract_canonical_name: string;
  contract_id: number;
  wasm_sha256: string;
  seq_no: number;
  timestamp_secs: number;
  claims_digest_sha256: string;
  t3_credits_available?: string;
  t3_recent_tx_count?: number;
}

export interface AiAnalystReport {
  provider: string;
  zero_pii_verified: boolean;
  executive_summary: string;
  attack_chain_narrative: string;
  immediate_actions: string[];
  sanitized_prompt_preview: string;
}

export interface VectorStatusSummary {
  dorking: {
    executed: boolean;
    provider: "serper" | "brave" | "unconfigured" | "skipped_unverified";
    queries_run: number;
    hits: number;
    note?: string;
  };
  breach: {
    executed: boolean;
    provider: "xposedornot";
    breaches_found: number;
    password_checked: boolean;
    password_pwned_count: number | null;
  };
  footprint: {
    executed: boolean;
    platforms_checked: string[];
    profiles_matched: number;
    git_emails_exposed: number;
  };
  domain: {
    executed: boolean;
    subdomains_ct_count: number;
    spf_present: boolean | null;
    dmarc_present: boolean | null;
  };
}

export interface ScanAuditResponse {
  evaluation: EnclaveEvaluation;
  receipt: T3EnclaveReceipt;
  ai_analysis: AiAnalystReport;
  vector_status: VectorStatusSummary;
}

export interface WatchdogConfigState {
  enabled: boolean;
  interval_hours: number;
  alert_threshold: number;
  telegram_configured: boolean;
  telegram_chat_id?: string;
  selectors_commitment_hash: string;
  completed_remediation_ids: string[];
  last_exposure_score: number;
  updated_at_secs: number;
  map_namespace: string;
}

export interface PublicMetricsResponse {
  live_t3n_connected: boolean;
  environment: string;
  tenant_did: string;
  contract_canonical_name: string;
  wasm_binary_sha256: string;
  wasm_binary_size_bytes: number;
  t3_credit_telemetry: {
    available_tokens: string;
    reserved_tokens: string;
    last_settled_seq_no: number;
    recent_charges_count: number;
  } | null;
  metrics: {
    unique_dids_audited: number;
    total_wasm_executions: number;
    total_exposures_detected: number;
    total_pii_tokens_scrubbed: number;
    active_encrypted_watchdogs: number;
    anti_doxxing_blocks: number;
    social_shares_generated: number;
    last_execution_seq_no: number;
    last_updated_secs: number;
  };
}
