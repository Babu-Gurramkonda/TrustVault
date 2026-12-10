import type {
  AuditLogEntry,
  AuditVerification,
  AuthResponse,
  DocumentSummary,
  DocumentViewManifest,
  SessionKeepAliveResponse,
  SessionSummary,
  ShareRecord,
  User,
} from "../types";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let memoryCsrfToken = "";
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string) {
  memoryCsrfToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null) {
  unauthorizedHandler = handler;
}

function shouldTriggerUnauthorizedLogout(path: string): boolean {
  return (
    !path.startsWith("/api/auth/login") &&
    !path.startsWith("/api/auth/register") &&
    !path.startsWith("/api/auth/me") &&
    !path.startsWith("/api/auth/logout")
  );
}

function getCookie(name: string): string {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : "";
}

function getCsrfToken(): string {
  return getCookie("tv_csrf") || memoryCsrfToken;
}

function extractApiErrorMessage(rawText: string, status: number): string {
  let message = `Request failed (${status})`;
  try {
    const payload = JSON.parse(rawText);
    if (typeof payload?.detail === "string") {
      message = payload.detail;
    } else if (Array.isArray(payload?.detail) && payload.detail[0]?.msg) {
      message = payload.detail[0].msg;
    }
  } catch {
    // keep fallback message
  }
  return message;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method || "GET").toUpperCase();
  const headers = new Headers(init.headers);

  if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const csrf = getCsrfToken();
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
  }

  const res = await fetch(path, {
    ...init,
    credentials: "include",
    headers,
  });

  if (!res.ok) {
    if (res.status === 401 && shouldTriggerUnauthorizedLogout(path)) {
      unauthorizedHandler?.();
    }
    const rawText = await res.text();
    throw new ApiError(res.status, extractApiErrorMessage(rawText, res.status));
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export interface AuditLogQueryParams {
  action?: string;
  outcome?: string;
  document_id?: string;
  filename?: string;
  user?: string;
  start_date?: string;
  end_date?: string;
  limit?: number;
  offset?: number;
}

function buildAuditQueryString(params?: AuditLogQueryParams): string {
  const qs = new URLSearchParams();
  if (params?.action) qs.set("action", params.action);
  if (params?.outcome) qs.set("outcome", params.outcome);
  if (params?.document_id) qs.set("document_id", params.document_id);
  if (params?.filename) qs.set("filename", params.filename);
  if (params?.user) qs.set("user", params.user);
  if (params?.start_date) qs.set("start_date", params.start_date);
  if (params?.end_date) qs.set("end_date", params.end_date);
  if (params?.limit !== undefined) qs.set("limit", String(params.limit));
  if (params?.offset !== undefined) qs.set("offset", String(params.offset));
  const raw = qs.toString();
  return raw ? `?${raw}` : "";
}

export const api = {
  // Auth
  register: async (email: string, full_name: string, password: string) => {
    const data = await request<AuthResponse>("/api/auth/register", {
      method: "POST",
      body: JSON.stringify({ email, full_name, password }),
    });
    setCsrfToken(data.csrf_token);
    return data;
  },
  login: async (email: string, password: string) => {
    const data = await request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    setCsrfToken(data.csrf_token);
    return data;
  },
  logout: async (reason: "manual" | "inactivity" = "manual") => {
    const suffix = reason === "inactivity" ? "?reason=inactivity" : "";
    await request<{ status: string }>(`/api/auth/logout${suffix}`, { method: "POST" });
    setCsrfToken("");
  },
  me: async (options?: { touch?: boolean }) => {
    const suffix = options?.touch === false ? "?touch=false" : "";
    const data = await request<AuthResponse>(`/api/auth/me${suffix}`);
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    return data;
  },
  keepalive: () =>
    request<SessionKeepAliveResponse>("/api/auth/keepalive", { method: "POST" }),
  forgotPassword: (email: string) =>
    request<{ message: string }>("/api/auth/forgot-password", {
      method: "POST",
      body: JSON.stringify({ email }),
    }),
  resetPassword: (token: string, new_password: string) =>
    request<{ message: string }>("/api/auth/reset-password", {
      method: "POST",
      body: JSON.stringify({ token, new_password }),
    }),

  // Profile & Security
  updateProfile: (full_name: string) =>
    request<User>("/api/profile", {
      method: "PATCH",
      body: JSON.stringify({ full_name }),
    }),
  listSessions: () => request<SessionSummary[]>("/api/security/sessions"),
  revokeSession: (sessionId: string) =>
    request<{ status: string }>(`/api/security/sessions/${sessionId}/revoke`, { method: "POST" }),
  changePassword: async (current_password: string, new_password: string) => {
    const data = await request<AuthResponse>("/api/security/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    });
    setCsrfToken(data.csrf_token);
    return data;
  },

  // Documents
  uploadDocument: (file: File, title?: string, description?: string) => {
    const form = new FormData();
    form.append("file", file);
    if (title?.trim()) form.append("title", title.trim());
    if (description?.trim()) form.append("description", description.trim());
    return request<DocumentSummary>("/api/documents", {
      method: "POST",
      body: form,
    });
  },
  uploadDocumentWithProgress: (
    file: File,
    options?: {
      title?: string;
      description?: string;
      onProgress?: (percent: number) => void;
    }
  ): Promise<DocumentSummary> => {
    return new Promise((resolve, reject) => {
      const form = new FormData();
      form.append("file", file);
      if (options?.title?.trim()) form.append("title", options.title.trim());
      if (options?.description?.trim()) form.append("description", options.description.trim());

      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/documents");
      xhr.withCredentials = true;

      const csrf = getCsrfToken();
      if (csrf) {
        xhr.setRequestHeader("X-CSRF-Token", csrf);
      }

      xhr.upload.onprogress = (evt) => {
        if (evt.lengthComputable && options?.onProgress) {
          const pct = Math.min(100, Math.max(0, Math.round((evt.loaded / evt.total) * 100)));
          options.onProgress(pct);
        }
      };

      xhr.onload = () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            options?.onProgress?.(100);
            resolve(JSON.parse(xhr.responseText) as DocumentSummary);
          } catch {
            reject(new ApiError(xhr.status, "Invalid response from upload endpoint"));
          }
        } else {
          if (xhr.status === 401) {
            unauthorizedHandler?.();
          }
          reject(new ApiError(xhr.status, extractApiErrorMessage(xhr.responseText, xhr.status)));
        }
      };

      xhr.onerror = () => {
        reject(new ApiError(0, "Network error while uploading file"));
      };

      xhr.send(form);
    });
  },
  listOwned: () => request<DocumentSummary[]>("/api/documents/owned"),
  listSharedWithMe: () => request<DocumentSummary[]>("/api/documents/shared-with-me"),
  listSharedByMe: () => request<DocumentSummary[]>("/api/documents/shared-by-me"),
  getDocument: (id: string) => request<DocumentSummary>(`/api/documents/${id}`),
  updateDocument: (id: string, title: string | null, description: string | null) =>
    request<DocumentSummary>(`/api/documents/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ title, description }),
    }),
  deleteDocument: (id: string) =>
    request<{ status: string }>(`/api/documents/${id}`, { method: "DELETE" }),
  getViewManifest: (id: string) =>
    request<DocumentViewManifest>(`/api/documents/${id}/view`),

  // Sharing
  listShares: (docId: string) => request<ShareRecord[]>(`/api/documents/${docId}/shares`),
  createShare: (
    docId: string,
    payload: { email: string; permission: "VIEW" | "DOWNLOAD"; expires_at?: string | null }
  ) =>
    request<ShareRecord>(`/api/documents/${docId}/shares`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  revokeShare: (docId: string, shareId: string) =>
    request<ShareRecord>(`/api/documents/${docId}/shares/${shareId}/revoke`, { method: "POST" }),

  // Audit
  listAuditLogs: (params?: AuditLogQueryParams) =>
    request<AuditLogEntry[]>(`/api/audit${buildAuditQueryString(params)}`),
  listAuditLogsPaged: async (
    params?: AuditLogQueryParams
  ): Promise<{ items: AuditLogEntry[]; total: number }> => {
    const res = await fetch(`/api/audit${buildAuditQueryString(params)}`, {
      credentials: "include",
    });
    if (!res.ok) {
      const rawText = await res.text();
      throw new ApiError(res.status, extractApiErrorMessage(rawText, res.status));
    }
    const items = (await res.json()) as AuditLogEntry[];
    const totalHeader = res.headers.get("X-Total-Count");
    const total = totalHeader !== null ? Number(totalHeader) : items.length;
    return { items, total: Number.isFinite(total) ? total : items.length };
  },
  verifyAuditChain: () => request<AuditVerification>("/api/audit/verify"),
};

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDate(iso: string): string {
  return new Date(iso).toLocaleString();
}
