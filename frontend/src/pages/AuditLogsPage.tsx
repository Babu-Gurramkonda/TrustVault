import { useCallback, useEffect, useState } from "react";
import { RefreshCw, ShieldAlert, ShieldCheck } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { AuditLogEntry, AuditVerification } from "../types";

export function AuditLogsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [actionFilter, setActionFilter] = useState("");
  const [outcomeFilter, setOutcomeFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [verifying, setVerifying] = useState(false);
  const [error, setError] = useState("");

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await api.listAuditLogs({
        action: actionFilter || undefined,
        outcome: outcomeFilter || undefined,
      });
      setLogs(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }, [actionFilter, outcomeFilter]);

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

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tamper-Evident Audit Logs</h1>
          <p className="page-subtitle">
            Append-only HMAC-SHA256 hash-chained trail. Owners view events for their documents; admins view all.
          </p>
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
        <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", alignItems: "end" }}>
          <div style={{ minWidth: "220px", flex: 1 }}>
            <label htmlFor="audit-action-filter">Filter by action</label>
            <select id="audit-action-filter" value={actionFilter} onChange={(e) => setActionFilter(e.target.value)}>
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
          <div style={{ minWidth: "180px" }}>
            <label htmlFor="audit-outcome-filter">Filter by outcome</label>
            <select id="audit-outcome-filter" value={outcomeFilter} onChange={(e) => setOutcomeFilter(e.target.value)}>
              <option value="">All outcomes</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failure">failure</option>
            </select>
          </div>
        </div>
      </div>

      <div className="card">
        {loading ? (
          <p style={{ margin: 0 }}>Loading audit trail...</p>
        ) : logs.length === 0 ? (
          <p style={{ margin: 0, color: "var(--text-muted)" }}>No matching audit records found.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Seq</th>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Outcome</th>
                  <th>Entry Hash</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((row) => (
                  <tr key={row.seq}>
                    <td className="mono">#{row.seq}</td>
                    <td>{formatDate(row.occurred_at)}</td>
                    <td>{row.actor_email || (row.actor_user_id ? row.actor_user_id.slice(0, 8) : "anonymous")}</td>
                    <td>
                      <span className="mono">{row.action}</span>
                      {row.reason_code && (
                        <div style={{ fontSize: "0.74rem", color: "var(--text-muted)" }}>{row.reason_code}</div>
                      )}
                    </td>
                    <td>{row.resource_label || row.resource_type || "—"}</td>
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
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
