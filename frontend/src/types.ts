export interface User {
  id: string;
  email: string;
  full_name: string;
  role: "user" | "admin";
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface AuthResponse {
  user: User;
  csrf_token: string;
  idle_timeout_minutes?: number;
}

export interface SessionKeepAliveResponse {
  status: string;
  idle_timeout_minutes: number;
  last_seen_at: string;
  expires_at: string;
}

export interface SessionSummary {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  revoked_at: string | null;
  ip_address: string | null;
  user_agent: string | null;
  is_current: boolean;
}

export type DocumentPermission = "OWNER" | "VIEW" | "DOWNLOAD";

export interface DocumentSummary {
  id: string;
  owner_id: string;
  owner_email: string | null;
  title: string | null;
  description: string | null;
  original_filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  preview_status: string;
  page_count: number | null;
  created_at: string;
  is_owner: boolean;
  permission: DocumentPermission;
  active_share_count: number | null;
  share_id: string | null;
  share_expires_at: string | null;
}

export interface DocumentViewManifest {
  document: DocumentSummary;
  page_urls: string[];
}

export interface ShareRecord {
  id: string;
  document_id: string;
  document_filename: string | null;
  document_title: string | null;
  shared_with_user_id: string;
  shared_with_email: string;
  shared_with_name: string;
  permission: "VIEW" | "DOWNLOAD";
  granted_by: string;
  granted_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  is_active: boolean;
}

export interface AuditLogEntry {
  seq: number;
  occurred_at: string;
  request_id: string | null;
  actor_user_id: string | null;
  actor_email: string | null;
  actor_name: string | null;
  actor_role: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  resource_label: string | null;
  outcome: string;
  reason_code: string | null;
  ip_address: string | null;
  details: string | null;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditVerification {
  valid: boolean;
  total_entries: number;
  last_seq: number | null;
  last_entry_hash: string | null;
  broken_at_seq: number | null;
  reason: string | null;
}
