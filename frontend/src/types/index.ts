export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';
export type Confidence = 'confirmed' | 'likely' | 'uncertain' | 'low' | 'moderate' | 'high';

export interface IntegrationStatus {
  available: boolean;
  binary?: string | null;
  version?: string | null;
  error?: string | null;
  enforcement_active?: boolean;
  enforcement_mode?: string;
  explanation?: string;
  policy_lint?: string;
  policy_lint_output?: string;
  policy_present?: boolean;
}

export interface CollectorSummary {
  name: string;
  status: string;
  events_created?: number;
  details?: Record<string, unknown>;
  errors?: string[];
}

export interface LastCollection {
  at?: string;
  status?: string;
  trigger?: string;
  duration_ms?: number;
  events_created?: number;
  anomalies_created?: number;
  correlations_created?: number;
  collectors?: CollectorSummary[];
  errors?: string[];
}

export interface SystemInfo {
  host: { hostname: string; platform?: string | null; boot_time?: string | null };
  counts: {
    events_total: number;
    events_last_24h: number;
    files_present: number;
    files_missing: number;
    open_anomalies: number;
    active_investigations: number;
    services_monitored: number;
  };
  events_last_24h_by_category: Record<string, number>;
  events_last_24h_by_severity: Record<string, number>;
  resources: { cpu_percent: number | null; memory_percent: number | null; disk_percent: number | null; load_1m: number | null; captured_at?: string | null };
  network: { listening_ports: number[]; established_connections: number | null; captured_at?: string | null; metadata_only: boolean };
  monitoring: {
    directories: string[];
    log_files: string[];
    services: string[];
    process_services: string[];
    collection_interval_seconds: number;
    baseline: { id: string; name: string; created_at: string; file_count: number } | null;
  };
  last_collection: LastCollection | null;
  latest_event_at?: string | null;
  services: { service_name: string; status: string; pid: number | null; source: string; updated_at: string }[];
  notice?: string;
}

export interface EventItem {
  id: string;
  timestamp: string;
  detected_at: string;
  category: string;
  event_type: string;
  severity: Severity;
  source: string;
  resource_type: string;
  resource: string;
  title: string;
  description: string;
  payload: Record<string, any>;
  evidence_hash: string;
  investigation_id?: string | null;
  status: string;
  service_context?: string | null;
}

export interface EventDetail extends EventItem {
  integrity: { stored_hash: string; recomputed_hash: string; hash_matches: boolean; note: string };
  correlations: Correlation[];
  anomaly?: string | null;
  file_change?: { id: number; change_type: string; previous_snapshot_id: number | null; current_snapshot_id: number | null; diff_excerpt?: string | null } | null;
}

export interface Correlation {
  id: string;
  summary: string;
  explanation: string;
  relation_type: string;
  confidence: string;
  window_seconds: number;
  created_at: string;
  members: { event_id: string; timestamp?: string; category?: string; event_type?: string; resource?: string; title?: string; relation: string; rationale: string }[];
}

export interface OverviewData {
  system: SystemInfo;
  openclaw: IntegrationStatus;
  openshell: IntegrationStatus;
  hourly_events: { hour: string; total: number; file: number; service: number; log: number; security: number; process: number; network: number }[];
  category_counts_24h: Record<string, number>;
  severity_counts_24h: Record<string, number>;
  recent_changes: { id: number; file_path: string; change_type: string; detected_at: string; summary: string; event_id: string | null; severity: Severity }[];
  open_anomalies: Anomaly[];
  recent_investigations: InvestigationSummary[];
  recent_security_events: EventItem[];
  reports_total: number;
  coverage: { directories: { path: string; files_present: number }[]; services: string[]; log_sources: string[]; process_services: string[] };
  collector_health: { status: string; at?: string | null; duration_ms?: number | null; errors: string[]; collectors: { name: string; status?: string; events_created?: number }[] };
  generated_at: string;
}

export interface Anomaly {
  id: string;
  event_id: string | null;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  evidence: Record<string, any>;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface InvestigationSummary {
  id: string;
  question: string;
  requested_mode: string;
  engine: string;
  status: string;
  time_start?: string | null;
  time_end?: string | null;
  scope?: Record<string, any>;
  progress?: { step: string; status: string; detail: string; at?: string | null }[];
  summary?: string | null;
  confidence?: string | null;
  evidence_count?: number;
  error?: string | null;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
}

export interface Finding {
  id: number;
  finding_type: string;
  title: string;
  description: string;
  confidence: string;
  severity: Severity;
  evidence_event_ids: string[];
  evidence_refs: { type?: string; id?: string; label?: string; [key: string]: any }[];
  created_at: string;
}

export interface EvidenceRef {
  id: number;
  ref_type: string;
  ref_id: string;
  label: string;
  description: string;
  sha256?: string | null;
  observed_at?: string | null;
}

export interface ReportMeta {
  id: string;
  investigation_id: string;
  format: string;
  filename: string;
  content_hash: string;
  metadata: Record<string, any>;
  created_at: string;
  content?: string | null;
}

export interface InvestigationReport {
  summary: string;
  question: string;
  time_range: { start: string | null; end: string | null };
  evidence_sources: { type: string; reference: string; description: string }[];
  confirmed_changes: { finding_type: string; title: string; description: string; confidence: string; severity: Severity; event_ids: string[]; evidence_refs: any[] }[];
  timeline: { timestamp: string; event_id: string; category: string; event_type: string; resource: string; title: string; description: string; source: string; severity: Severity; evidence_hash: string; investigation_status?: string }[];
  correlations: Correlation[];
  potential_explanations: { explanation: string; confidence: string; supporting_event_ids: string[]; reasoning?: string; is_hypothesis?: boolean; source?: string }[];
  confidence: { level: string; rationale: string };
  missing_evidence: string[];
  recommended_next_steps: string[];
  unresolved_questions: string[];
  disclaimer: string;
  provenance?: Record<string, any>;
}

export interface InvestigationDetail extends InvestigationSummary {
  report: InvestigationReport | null;
  findings: Finding[];
  evidence_refs: EvidenceRef[];
  reports: ReportMeta[];
}

export interface FileItem {
  file_path: string;
  status: string;
  snapshot: Snapshot | null;
  first_seen: string;
  last_seen: string;
  change_count: number;
  last_change_at: string | null;
}

export interface Snapshot {
  id: number;
  file_path: string;
  sha256: string;
  size: number;
  mode: string;
  uid: number;
  gid: number;
  mtime: string;
  mtime_ns: number;
  captured_at: string;
  metadata: Record<string, any>;
  is_baseline: boolean;
}

export interface FileHistory {
  file_path: string;
  current_state: { status: string; snapshot_id: number | null; first_seen?: string | null; last_seen?: string | null };
  snapshots: Snapshot[];
  changes: { id: number; change_type: string; event_id: string | null; detected_at: string; modified_at: string | null; summary: string; previous_snapshot_id: number | null; current_snapshot_id: number | null; diff_excerpt: string | null }[];
  baselines: { baseline_id: string; name: string; created_at: string; snapshot_id: number }[];
}

export interface FileComparison {
  file_path: string;
  from_snapshot: Snapshot;
  to_snapshot: Snapshot;
  hash_changed: boolean;
  size_changed: boolean;
  mode_changed: boolean;
  owner_changed: boolean;
  any_change: boolean;
  diff_excerpt: string | null;
  current_state: { status: string; snapshot_id: number | null; last_seen?: string | null };
  notice: string;
}

export interface ServiceItem {
  service_name: string;
  status: string;
  pid: number | null;
  source: string;
  details: Record<string, any>;
  updated_at: string;
  events_24h: number;
  last_event_at: string | null;
  observation_count: number;
  mapped_paths: string[];
}

export interface ServiceHistory {
  service_name: string;
  current: { status: string; pid: number | null; source: string; updated_at: string; details: Record<string, any> } | null;
  observations: { status: string; pid: number | null; source: string; captured_at: string; details: Record<string, any> }[];
  events: EventItem[];
  mapped_paths: string[];
}

export interface SecurityOverview {
  summary: { anomalies_total: number; open: number; by_severity: Record<string, number>; by_status: Record<string, number> };
  anomalies: Anomaly[];
  policy: {
    evidence_roots: string[];
    enforcement: { mode: string; label: string; description: string; limits: string };
    openshell: IntegrationStatus;
    protected_basename_patterns: string[];
    agent_tools: string[];
    write_delete_remediation_tools: string[];
  };
  security_chain: { valid: boolean; records: number; broken_at: number | null; head_hash: string | null };
  security_events: { id: number; timestamp: string; event_type: string; actor: string; tool?: string | null; resource?: string | null; decision: string; reason: string; details: Record<string, any>; previous_hash: string; record_hash: string }[];
  audit_logs: { id: number; timestamp: string; actor: string; action: string; resource?: string | null; status: string; ip_address?: string | null; details: Record<string, any> }[];
  suggested_probe_path: string;
  generated_at: string;
}

export interface BoundaryProbeResult {
  requested_path: string;
  tool: string;
  enforcement: string;
  openshell_enforced: boolean;
  note: string;
  decision: 'allowed' | 'denied';
  allowed: boolean;
  reason: string;
  explanation?: string;
  recorded: boolean;
  result_summary?: Record<string, any>;
  record?: { record_hash: string; decision: string; timestamp: string; reason: string } | null;
}

export interface SettingsBundle {
  settings: Record<string, any>;
  meta: {
    editable_fields: string[];
    allowed_roots: string[];
    secret_management: string;
    environment_controls: string;
    retention_note: string;
    integrations: { openclaw: IntegrationStatus; openshell: IntegrationStatus };
  };
}

export interface BaselineInfo {
  id: string;
  name: string;
  note: string;
  created_by: string;
  created_at: string;
  active: boolean;
  file_count: number;
}

export interface Paginated<T> {
  items: T[];
  total: number;
  page?: number;
  page_size?: number;
  pages?: number;
}
