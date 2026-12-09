import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck, X } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { AuditLogEntry, AuditVerification } from "../types";
import "./AuditLogsPage.css";

const PAGE_SIZE = 25;

function formatDetailsSummary(rawDetails: string | null): string | null {
  if (!rawDetails) return null;
  try {
    const parsed = JSON.parse(rawDetails) as Record<string, unknown>;
    const parts = Object.entries(parsed)
      .filter(([, v]) => v !== null && v !== undefined && v !== "")
      .map(([k, v]) => `${k}: ${String(v)}`);
    return parts.length > 0 ? parts.join(" · ") : null;
  } catch {
    return rawDetails;
  }
}

export function AuditLogsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(0);

  const [filenameFilter, setFilenameFilter] = useState("");
  const [userFilter, setUserFilter] = useState("");
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [selectedDocId, setSelectedDocId] = useState("");
  const [selectedDocLabel, setSelectedDocLabel] = useState("");

  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const startIso = startDate ? new Date(`${startDate}T00:00:00`).toISOString() : undefined;
      const endIso = endDate ? new Date(`${endDate}T23:59:59.999`).toISOString() : undefined;
      if (startIso && endIso && startIso > endIso) {
        setError("Start date must be on or before end date.");
        setLogs([]);
        setTotalCount(0);
        setLoading(false);
        return;
      }

      const res = await api.listAuditLogsPaged({
        filename: filenameFilter.trim() || undefined,
        user: userFilter.trim() || undefined,
        start_date: startIso,
        end_date: endIso,
        action: actionFilter || undefined,
        outcome: outcomeFilter || undefined,
        document_id: selectedDocId || undefined,
        limit: PAGE_SIZE,
        offset: page * PAGE_SIZE,
      });
      setLogs(res.items);
      setTotalCount(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }, [actionFilter, endDate, filenameFilter, outcomeFilter, page, selectedDocId, startDate, userFilter]);

  const runVerify = useCallback(async () => {
    if (!isAdmin) return;
    setVerifying(true);
    setError("");
    try {
      setVerification(await api.verifyAuditChain());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Chain verification failed");
    } finally {
      setVerifying(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  useEffect(() => {
    if (isAdmin) {
      void runVerify();
    } else {
      setVerification(null);
    }
  }, [isAdmin, runVerify]);

  const hasActiveFilters = Boolean(
    filenameFilter.trim() ||
      userFilter.trim() ||
      startDate ||
      endDate ||
      actionFilter ||
      outcomeFilter ||
      selectedDocId
  );

  const handleClearFilters = () => {
    setFilenameFilter("");
    setUserFilter("");
    setStartDate("");
    setEndDate("");
    setActionFilter("");
    setOutcomeFilter("");
    setSelectedDocId("");
    setSelectedDocLabel("");
    setPage(0);
  };

  const totalPages = Math.max(1, Math.ceil(totalCount / PAGE_SIZE));
  const startEntry = totalCount === 0 ? 0 : page * PAGE_SIZE + 1;
  const endEntry = Math.min(totalCount, page * PAGE_SIZE + logs.length);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tamper-Evident Audit Logs</h1>
        </div>
        {isAdmin && (
          <button type="button" className="btn btn-primary" onClick={runVerify} disabled={verifying}>
            <RefreshCw size={15} /> {verifying ? "Verifying..." : "Verify Hash Chain"}
          </button>
        )}
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {isAdmin && verification && (
        <div className={`alert ${verification.valid ? "alert-success" : "alert-error"}`}>
          <div className="alert-body">
            {verification.valid ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
            <div>
              <strong>{verification.valid ? "Hash Chain Verified" : "Integrity Violation Detected"}</strong> —{" "}
              {verification.valid
                ? `${verification.total_entries} entries verified without gaps or tampering (head #${verification.last_seq ?? 0}).`
                : `${verification.reason} (broken at seq #${verification.broken_at_seq})`}
            </div>
          </div>
        </div>
      )}

      <div className="card" style={{ marginBottom: "1rem" }}>
        <div className="audit-filter-grid">
          <div>
            <label htmlFor="audit-filename-filter">Search by file name</label>
            <input
              id="audit-filename-filter"
              type="text"
              value={filenameFilter}
              onChange={(e) => {
                setFilenameFilter(e.target.value);
                setPage(0);
              }}
              placeholder="e.g., contract or .pdf"
            />
          </div>

          <div>
            <label htmlFor="audit-user-filter">Search by user (name, email, or ID)</label>
            <input
              id="audit-user-filter"
              type="text"
              value={userFilter}
              onChange={(e) => {
                setUserFilter(e.target.value);
                setPage(0);
              }}
              placeholder="e.g., Jane or user@company.com"
            />
          </div>

          <div>
            <label htmlFor="audit-start-date">From date</label>
            <input
              id="audit-start-date"
              type="date"
              value={startDate}
              onChange={(e) => {
                setStartDate(e.target.value);
                setPage(0);
              }}
            />
          </div>

          <div>
            <label htmlFor="audit-end-date">To date</label>
            <input
              id="audit-end-date"
              type="date"
              value={endDate}
              onChange={(e) => {
                setEndDate(e.target.value);
                setPage(0);
              }}
            />
          </div>

          <div>
            <label htmlFor="audit-action-filter">Action type</label>
            <select
              id="audit-action-filter"
              value={actionFilter}
              onChange={(e) => {
                setActionFilter(e.target.value);
                setPage(0);
              }}
            >
              <option value="">All actions</option>
              <option value="LOGIN_SUCCEEDED">LOGIN_SUCCEEDED</option>
              <option value="LOGIN_FAILED">LOGIN_FAILED</option>
              <option value="LOGOUT">LOGOUT</option>
              <option value="USER_REGISTERED">USER_REGISTERED</option>
              <option value="PROFILE_UPDATED">PROFILE_UPDATED</option>
              <option value="PASSWORD_CHANGED">PASSWORD_CHANGED</option>
              <option value="PASSWORD_RESET_REQUESTED">PASSWORD_RESET_REQUESTED</option>
              <option value="PASSWORD_RESET_COMPLETED">PASSWORD_RESET_COMPLETED</option>
              <option value="PASSWORD_RESET_FAILED">PASSWORD_RESET_FAILED</option>
              <option value="SESSION_REVOKED">SESSION_REVOKED</option>
              <option value="ADMIN_CREATED">ADMIN_CREATED</option>
              <option value="USER_PROMOTED">USER_PROMOTED</option>
              <option value="DOCUMENT_UPLOADED">DOCUMENT_UPLOADED</option>
              <option value="DOCUMENT_UPDATED">DOCUMENT_UPDATED</option>
              <option value="DOCUMENT_SHARED">DOCUMENT_SHARED</option>
              <option value="DOCUMENT_SHARE_REVOKED">DOCUMENT_SHARE_REVOKED</option>
              <option value="DOCUMENT_VIEWED">DOCUMENT_VIEWED</option>
              <option value="DOCUMENT_PAGE_VIEWED">DOCUMENT_PAGE_VIEWED</option>
              <option value="DOCUMENT_DOWNLOADED">DOCUMENT_DOWNLOADED</option>
              <option value="DOCUMENT_DOWNLOAD_DENIED">DOCUMENT_DOWNLOAD_DENIED</option>
              <option value="DOCUMENT_ACCESS_DENIED">DOCUMENT_ACCESS_DENIED</option>
              <option value="DOCUMENT_DELETED">DOCUMENT_DELETED</option>
            </select>
          </div>

          <div>
            <label htmlFor="audit-outcome-filter">Outcome</label>
            <select
              id="audit-outcome-filter"
              value={outcomeFilter}
              onChange={(e) => {
                setOutcomeFilter(e.target.value);
                setPage(0);
              }}
            >
              <option value="">All outcomes</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failure">failure</option>
            </select>
          </div>
        </div>

        <div className="audit-filter-actions">
          <div style={{ display: "flex", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
            {selectedDocId && (
              <span className="badge badge-blue">
                File history: {selectedDocLabel || selectedDocId.slice(0, 8)}
                <button
                  type="button"
                  onClick={() => {
                    setSelectedDocId("");
                    setSelectedDocLabel("");
                    setPage(0);
                  }}
                  style={{
                    background: "transparent",
                    border: "none",
                    color: "inherit",
                    cursor: "pointer",
                    display: "inline-flex",
                    padding: 0,
                  }}
                  aria-label="Clear selected document history"
                >
                  <X size={12} />
                </button>
              </span>
            )}
          </div>

          {hasActiveFilters && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={handleClearFilters}>
              Clear Filters
            </button>
          )}
        </div>
      </div>

      <div className="card">
        {loading ? (
          <p style={{ margin: 0 }}>Loading audit trail...</p>
        ) : logs.length === 0 ? (
          <p style={{ margin: 0, color: "var(--text-muted)" }}>
            {hasActiveFilters
              ? "No matching audit records found for the active filters."
              : "No audit records recorded yet."}
          </p>
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action &amp; Metadata</th>
                    <th>Target</th>
                    <th>IP Address</th>
                    <th>Outcome</th>
                    <th>Entry Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((row) => {
                    const metaSummary = formatDetailsSummary(row.details);
                    return (
                      <tr key={row.seq}>
                        <td className="mono">#{row.seq}</td>
                        <td style={{ whiteSpace: "nowrap" }}>{formatDate(row.occurred_at)}</td>
                        <td>
                          {row.actor_name && (
                            <div style={{ fontWeight: 600, fontSize: "0.84rem" }}>{row.actor_name}</div>
                          )}
                          <div style={{ fontSize: "0.8rem", color: row.actor_name ? "var(--text-muted)" : "var(--text)" }}>
                            {row.actor_email || (row.actor_user_id ? row.actor_user_id.slice(0, 8) : "anonymous")}
                          </div>
                        </td>
                        <td>
                          <span className="mono">{row.action}</span>
                          {row.reason_code && (
                            <div style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>
                              {row.reason_code}
                            </div>
                          )}
                          {metaSummary && <div className="audit-details-text">{metaSummary}</div>}
                        </td>
                        <td>
                          {row.resource_type === "document" && row.resource_id ? (
                            <button
                              type="button"
                              className="audit-doc-btn"
                              title="Click to inspect full audit history for this document"
                              onClick={() => {
                                setSelectedDocId(row.resource_id || "");
                                setSelectedDocLabel(row.resource_label || row.resource_id || "");
                                setPage(0);
                              }}
                            >
                              {row.resource_label || row.resource_id.slice(0, 8)}
                            </button>
                          ) : (
                            row.resource_label || row.resource_type || "—"
                          )}
                        </td>
                        <td className="mono">{row.ip_address || "—"}</td>
                        <td>
                          <span
                            className={`badge ${
                              row.outcome === "success"
                                ? "badge-green"
                                : row.outcome === "denied"
                                  ? "badge-amber"
                                  : "badge-red"
                            }`}
                          >
                            {row.outcome}
                          </span>
                        </td>
                        <td className="mono" title={row.entry_hash}>
                          {row.entry_hash.slice(0, 12)}…
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="audit-pagination">
              <span style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                Showing {startEntry}–{endEntry} of {totalCount} matching entries (Page {page + 1} of {totalPages})
              </span>
              <div style={{ display: "flex", gap: "0.5rem" }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={page === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                >
                  Previous
                </button>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={(page + 1) * PAGE_SIZE >= totalCount}
                  onClick={() => setPage((p) => p + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
