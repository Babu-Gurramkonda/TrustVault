import { FormEvent, useCallback, useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { Lock, Share2, ShieldAlert } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import type { DocumentSummary, ShareRecord } from "../types";

export function ShareDocumentPage() {
  const { id: routeDocId } = useParams<{ id: string }>();
  const [ownedDocs, setOwnedDocs] = useState<DocumentSummary[]>([]);
  const [selectedDocId, setSelectedDocId] = useState(routeDocId || "");
  const [shares, setShares] = useState<ShareRecord[]>([]);
  const [email, setEmail] = useState("");
  const [permission, setPermission] = useState<"VIEW" | "DOWNLOAD">("VIEW");
  const [expiresAt, setExpiresAt] = useState("");
  const [loading, setLoading] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  useEffect(() => {
    if (routeDocId) setSelectedDocId(routeDocId);
  }, [routeDocId]);

  useEffect(() => {
    (async () => {
      try {
        const docs = await api.listOwned();
        setOwnedDocs(docs);
        if (!routeDocId && docs.length > 0) {
          setSelectedDocId((prev) => prev || docs[0].id);
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Failed to load owned documents");
      } finally {
        setLoading(false);
      }
    })();
  }, [routeDocId]);

  const loadShares = useCallback(async (docId: string) => {
    if (!docId) {
      setShares([]);
      return;
    }
    try {
      setShares(await api.listShares(docId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load shares");
    }
  }, []);

  useEffect(() => {
    if (selectedDocId) void loadShares(selectedDocId);
  }, [selectedDocId, loadShares]);

  const handleGrant = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedDocId) return;
    setError("");
    setSuccess("");
    setSubmitting(true);
    try {
      const isoExpiry = expiresAt ? new Date(expiresAt).toISOString() : null;
      await api.createShare(selectedDocId, { email, permission, expires_at: isoExpiry });
      setEmail("");
      setExpiresAt("");
      setSuccess("Access granted and logged to audit trail.");
      await loadShares(selectedDocId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to share document");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRevoke = async (shareId: string) => {
    if (!selectedDocId) return;
    setError("");
    setSuccess("");
    try {
      await api.revokeShare(selectedDocId, shareId);
      setSuccess("Access revoked immediately.");
      await loadShares(selectedDocId);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Revoke failed");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Share Document &amp; Manage Access</h1>
          <p className="page-subtitle">
            Only the document owner can grant or revoke permissions. Revocation takes effect immediately on the server.
          </p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      {loading ? (
        <div className="card">Loading documents...</div>
      ) : ownedDocs.length === 0 ? (
        <div className="card">Upload a document first before sharing it with colleagues.</div>
      ) : (
        <div className="grid-2" style={{ alignItems: "start" }}>
          <div className="card">
            <h2 style={{ margin: "0 0 1rem", fontSize: "1.05rem" }}>Grant Access</h2>
            <form onSubmit={handleGrant}>
              <div className="form-group">
                <label htmlFor="share-doc">Select owned document</label>
                <select id="share-doc" value={selectedDocId} onChange={(e) => setSelectedDocId(e.target.value)}>
                  {ownedDocs.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.title ? `${d.title} (${d.original_filename})` : d.original_filename}
                    </option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label htmlFor="share-email">Recipient registered email</label>
                <input
                  id="share-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="colleague@company.com"
                />
              </div>
              <div className="form-group">
                <label htmlFor="share-perm">Permission level</label>
                <select
                  id="share-perm"
                  value={permission}
                  onChange={(e) => setPermission(e.target.value as "VIEW" | "DOWNLOAD")}
                >
                  <option value="VIEW">VIEW — Watermarked preview only (download blocked)</option>
                  <option value="DOWNLOAD">DOWNLOAD — Preview and download original file</option>
                </select>
              </div>
              <div className="form-group">
                <label htmlFor="share-exp">Optional expiration</label>
                <input
                  id="share-exp"
                  type="datetime-local"
                  value={expiresAt}
                  onChange={(e) => setExpiresAt(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                <Share2 size={16} /> {submitting ? "Granting..." : "Grant Access"}
              </button>
            </form>
          </div>

          <div className="card">
            <h2 style={{ margin: "0 0 1rem", fontSize: "1.05rem" }}>Share History &amp; Active Grants</h2>
            {shares.length === 0 ? (
              <p style={{ margin: 0, color: "var(--text-muted)", display: "flex", alignItems: "center", gap: "0.4rem" }}>
                <Lock size={14} /> No shares created for this document yet.
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Recipient</th>
                      <th>Permission</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {shares.map((s) => (
                      <tr key={s.id}>
                        <td>
                          <div>{s.shared_with_email}</div>
                          <div style={{ fontSize: "0.75rem", color: "var(--text-muted)" }}>
                            Granted {formatDate(s.granted_at)}
                          </div>
                        </td>
                        <td>
                          <span className={`badge ${s.permission === "DOWNLOAD" ? "badge-blue" : "badge-amber"}`}>
                            {s.permission}
                          </span>
                        </td>
                        <td>
                          {s.is_active ? (
                            <span className="badge badge-green">Active</span>
                          ) : (
                            <span className="badge badge-red">
                              {s.revoked_at ? "Revoked" : "Expired"}
                            </span>
                          )}
                        </td>
                        <td>
                          {s.is_active ? (
                            <button type="button" className="btn btn-danger btn-sm" onClick={() => handleRevoke(s.id)}>
                              <ShieldAlert size={14} /> Revoke
                            </button>
                          ) : (
                            <span style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                              {s.revoked_at ? formatDate(s.revoked_at) : "—"}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
