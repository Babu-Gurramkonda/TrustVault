import type {
  AuditLogEntry,
  AuditVerification,
  AuthResponse,
  DocumentSummary,
  DocumentViewManifest,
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

export function setCsrfToken(token: string) {
  memoryCsrfToken = token;
}

function getCookie(name: string): string {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const match = document.cookie.match(new RegExp(`(?:^|; )${escaped}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : "";
}

function getCsrfToken(): string {
  return getCookie("tv_csrf") || memoryCsrfToken;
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
    let message = `Request failed (${res.status})`;
    try {
      const payload = await res.json();
      if (typeof payload?.detail === "string") {
        message = payload.detail;
      } else if (Array.isArray(payload?.detail) && payload.detail[0]?.msg) {
        message = payload.detail[0].msg;
      }
    } catch {
      // keep fallback message
    }
    throw new ApiError(res.status, message);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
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
  logout: async () => {
    await request<{ status: string }>("/api/auth/logout", { method: "POST" });
    setCsrfToken("");
  },
  me: async () => {
    const data = await request<AuthResponse>("/api/auth/me");
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    return data;
  },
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
  listAuditLogs: (params?: { action?: string; outcome?: string; document_id?: string }) => {
    const qs = new URLSearchParams();
    if (params?.action) qs.set("action", params.action);
    if (params?.outcome) qs.set("outcome", params.outcome);
    if (params?.document_id) qs.set("document_id", params.document_id);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<AuditLogEntry[]>(`/api/audit${suffix}`);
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
