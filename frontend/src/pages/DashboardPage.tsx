import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { FileText, History, Share2, ShieldCheck, Upload, Users } from "lucide-react";
import { api, formatDate } from "../api/client";
import { useAuth } from "../context/AuthContext";
import type { AuditLogEntry, AuditVerification, DocumentSummary } from "../types";

export function DashboardPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [owned, setOwned] = useState<DocumentSummary[]>([]);
  const [sharedWithMe, setSharedWithMe] = useState<DocumentSummary[]>([]);
  const [sharedByMe, setSharedByMe] = useState<DocumentSummary[]>([]);
  const [recentAudit, setRecentAudit] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditVerification | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [o, swm, sbm, aud, ver] = await Promise.all([
          api.listOwned(),
          api.listSharedWithMe(),
          api.listSharedByMe(),
          api.listAuditLogs(),
          isAdmin ? api.verifyAuditChain() : Promise.resolve(null),
        ]);
        if (!active) return;
        setOwned(o);
        setSharedWithMe(swm);
        setSharedByMe(sbm);
        setRecentAudit(aud.slice(0, 6));
        setVerification(ver);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load dashboard");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [isAdmin]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Welcome, {user?.full_name || user?.email}</h1>
          <p className="page-subtitle">Overview of your private vault, active shares, and audit integrity.</p>
        </div>
        <Link to="/upload" className="btn btn-primary">
          <Upload size={16} /> Upload Document
        </Link>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      {loading ? (
        <div className="card">Loading vault summary...</div>
      ) : (
        <>
          <div className="grid-3" style={{ marginBottom: "1.5rem" }}>
            <div className="stat-card">
              <div className="stat-card-top">
                <span className="stat-label">Owned Documents</span>
                <span className="stat-icon cyan">
                  <FileText size={16} />
                </span>
              </div>
              <div className="stat-value">{owned.length}</div>
              <div className="stat-foot">
                <Link to="/documents">Manage my documents →</Link>
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-card-top">
                <span className="stat-label">Shared With Me</span>
                <span className="stat-icon blue">
                  <Users size={16} />
                </span>
              </div>
              <div className="stat-value">{sharedWithMe.length}</div>
              <div className="stat-foot">
                <Link to="/shared-with-me">View received documents →</Link>
              </div>
            </div>
            <div className="stat-card">
              <div className="stat-card-top">
                <span className="stat-label">Actively Shared By Me</span>
                <span className="stat-icon green">
                  <Share2 size={16} />
                </span>
              </div>
              <div className="stat-value">{sharedByMe.length}</div>
              <div className="stat-foot">
                <Link to="/shared-by-me">Manage access &amp; revoke →</Link>
              </div>
            </div>
          </div>

          <div className="card" style={{ marginBottom: "1.5rem" }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", flexWrap: "wrap" }}>
              <div>
                <h2 style={{ margin: 0, fontSize: "1.05rem", display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <ShieldCheck size={18} color={!isAdmin || verification?.valid ? "#10b981" : "#ef4444"} />
                  {isAdmin ? "Audit Chain Integrity" : "Tamper-Evident Audit Trail"}
                </h2>
                <p style={{ margin: "0.25rem 0 0", fontSize: "0.88rem", color: "var(--text-muted)" }}>
                  {isAdmin
                    ? verification?.valid
                      ? `Verified ${verification.total_entries} tamper-evident entries (latest seq #${verification.last_seq ?? 0}).`
                      : verification?.reason || "Verification failed"
                    : "Your document and account security events are recorded in the append-only audit log. Global chain verification is restricted to administrators."}
                </p>
              </div>
              <Link to="/audit" className="btn btn-secondary btn-sm">
                <History size={15} /> Open Audit Logs
              </Link>
            </div>
          </div>

          <div className="card">
            <h2 style={{ margin: "0 0 0.85rem", fontSize: "1.05rem" }}>Recent Security Events</h2>
            {recentAudit.length === 0 ? (
              <p style={{ color: "var(--text-muted)", margin: 0 }}>No security events recorded yet.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Seq</th>
                      <th>When</th>
                      <th>Action</th>
                      <th>Document</th>
                      <th>Outcome</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recentAudit.map((row) => (
                      <tr key={row.seq}>
                        <td className="mono">#{row.seq}</td>
                        <td>{formatDate(row.occurred_at)}</td>
                        <td className="mono">{row.action}</td>
                        <td>{row.resource_label || row.resource_type || "—"}</td>
                        <td>
                          <span className={`badge ${row.outcome === "success" ? "badge-green" : "badge-red"}`}>
                            {row.outcome}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
