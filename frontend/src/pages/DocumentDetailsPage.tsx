import { FormEvent, useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ChevronLeft, ChevronRight, Download, Edit3, Lock, Share2, Trash2 } from "lucide-react";
import { ApiError, api, formatBytes, formatDate } from "../api/client";
import type { DocumentViewManifest, ShareRecord } from "../types";

export function DocumentDetailsPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();

  const [manifest, setManifest] = useState<DocumentViewManifest | null>(null);
  const [cacheBust, setCacheBust] = useState<number>(() => Date.now());
  const [shares, setShares] = useState<ShareRecord[]>([]);
  const [pageIdx, setPageIdx] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMsg, setStatusMsg] = useState("");

  const [editing, setEditing] = useState(false);
  const [titleInput, setTitleInput] = useState("");
  const [descInput, setDescInput] = useState("");
  const [savingMeta, setSavingMeta] = useState(false);

  const load = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    setError("");
    try {
      const m = await api.getViewManifest(id);
      setManifest(m);
      setCacheBust(Date.now());
      setTitleInput(m.document.title || "");
      setDescInput(m.document.description || "");
      setPageIdx(0);
      if (m.document.is_owner) {
        const s = await api.listShares(id);
        setShares(s);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to open document");
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSaveMeta = async (e: FormEvent) => {
    e.preventDefault();
    if (!id) return;
    setSavingMeta(true);
    setError("");
    setStatusMsg("");
    try {
      const updated = await api.updateDocument(id, titleInput, descInput);
      setManifest((prev) => (prev ? { ...prev, document: updated } : prev));
      setEditing(false);
      setStatusMsg("Document metadata updated.");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update failed");
    } finally {
      setSavingMeta(false);
    }
  };

  const handleRevoke = async (shareId: string) => {
    if (!id) return;
    setError("");
    setStatusMsg("");
    try {
      await api.revokeShare(id, shareId);
      setShares(await api.listShares(id));
      setStatusMsg("Access revoked immediately.");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Revocation failed");
    }
  };

  const handleDelete = async () => {
    if (!id || !manifest) return;
    if (!window.confirm(`Soft-delete "${manifest.document.title || manifest.document.original_filename}"?`)) {
      return;
    }
    try {
      await api.deleteDocument(id);
      navigate("/documents");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed");
    }
  };

  if (loading) {
    return <div className="card">Loading secure document viewer...</div>;
  }

  if (error && !manifest) {
    return (
      <div className="card">
        <div className="alert alert-error">{error}</div>
        <Link to="/documents" className="btn btn-secondary">Back to My Documents</Link>
      </div>
    );
  }

  if (!manifest) return null;

  const doc = manifest.document;
  const canDownload = doc.permission === "OWNER" || doc.permission === "DOWNLOAD";
  const currentPageUrl = manifest.page_urls[pageIdx];

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">{doc.title || doc.original_filename}</h1>
          <p className="page-subtitle">
            File: <span className="mono">{doc.original_filename}</span> · {formatBytes(doc.size_bytes)} ·{" "}
            <span className={`badge ${doc.permission === "VIEW" ? "badge-amber" : "badge-green"}`}>
              Permission: {doc.permission}
            </span>
          </p>
        </div>

        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          {canDownload ? (
            <a href={`/api/documents/${doc.id}/download`} className="btn btn-primary">
              <Download size={16} /> Download Original
            </a>
          ) : (
            <span className="badge badge-amber" title="Server enforces view-only access">
              <Lock size={13} /> View Only (Download Disabled)
            </span>
          )}

          {doc.is_owner && (
            <>
              <button type="button" className="btn btn-secondary" onClick={() => setEditing((v) => !v)}>
                <Edit3 size={15} /> Edit Details
              </button>
              <Link to={`/documents/${doc.id}/share`} className="btn btn-secondary">
                <Share2 size={15} /> Share / Access
              </Link>
              <button type="button" className="btn btn-danger" onClick={handleDelete}>
                <Trash2 size={15} /> Delete
              </button>
            </>
          )}
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {statusMsg && <div className="alert alert-success">{statusMsg}</div>}

      {editing && doc.is_owner && (
        <div className="card" style={{ marginBottom: "1.25rem" }}>
          <form onSubmit={handleSaveMeta}>
            <div className="form-group">
              <label htmlFor="edit-title">Title</label>
              <input id="edit-title" type="text" maxLength={200} value={titleInput} onChange={(e) => setTitleInput(e.target.value)} />
            </div>
            <div className="form-group">
              <label htmlFor="edit-desc">Description</label>
              <textarea id="edit-desc" rows={2} maxLength={2000} value={descInput} onChange={(e) => setDescInput(e.target.value)} />
            </div>
            <div style={{ display: "flex", gap: "0.5rem" }}>
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingMeta}>
                {savingMeta ? "Saving..." : "Save Changes"}
              </button>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditing(false)}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <h2 style={{ margin: "0 0 0.75rem", fontSize: "1.05rem" }}>Watermarked Secure Preview</h2>
          <div className="preview-stage">
            {currentPageUrl ? (
              <img
                src={`${currentPageUrl}?t=${cacheBust}`}
                alt={`Page ${pageIdx + 1} of ${doc.original_filename}`}
                onContextMenu={(e) => e.preventDefault()}
              />
            ) : (
              <p style={{ color: "var(--text-muted)" }}>No preview pages available.</p>
            )}
            {manifest.page_urls.length > 1 && (
              <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={pageIdx === 0}
                  onClick={() => setPageIdx((i) => Math.max(0, i - 1))}
                >
                  <ChevronLeft size={15} /> Previous
                </button>
                <span style={{ fontSize: "0.85rem", color: "var(--text-muted)" }}>
                  Page {pageIdx + 1} of {manifest.page_urls.length}
                </span>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={pageIdx >= manifest.page_urls.length - 1}
                  onClick={() => setPageIdx((i) => Math.min(manifest.page_urls.length - 1, i + 1))}
                >
                  Next <ChevronRight size={15} />
                </button>
              </div>
            )}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          <div className="card">
            <h2 style={{ margin: "0 0 0.75rem", fontSize: "1.05rem" }}>Metadata</h2>
            <p style={{ margin: "0 0 0.5rem", fontSize: "0.88rem", color: "var(--text-muted)" }}>
              {doc.description || "No description provided."}
            </p>
            <div style={{ fontSize: "0.84rem", display: "grid", gap: "0.4rem" }}>
              <div><strong>Owner:</strong> {doc.owner_email}</div>
              <div><strong>MIME Type:</strong> <span className="mono">{doc.content_type}</span></div>
              <div><strong>Pages:</strong> {doc.page_count ?? 1}</div>
              <div><strong>Uploaded:</strong> {formatDate(doc.created_at)}</div>
              <div><strong>SHA-256:</strong> <span className="mono" style={{ wordBreak: "break-all" }}>{doc.sha256}</span></div>
            </div>
          </div>

          {doc.is_owner && (
            <div className="card">
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
                <h2 style={{ margin: 0, fontSize: "1.05rem" }}>Access Control</h2>
                <Link to={`/documents/${doc.id}/share`} className="btn btn-primary btn-sm">
                  <Share2 size={14} /> Grant Access
                </Link>
              </div>
              {shares.length === 0 ? (
                <p style={{ margin: 0, fontSize: "0.88rem", color: "var(--text-muted)" }}>
                  Private — not shared with anyone yet.
                </p>
              ) : (
                <div style={{ display: "grid", gap: "0.6rem" }}>
                  {shares.map((s) => (
                    <div
                      key={s.id}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: "0.5rem",
                        padding: "0.55rem 0.7rem",
                        borderRadius: "8px",
                        border: "1px solid var(--border)",
                        background: "var(--bg)",
                      }}
                    >
                      <div>
                        <div style={{ fontSize: "0.88rem", fontWeight: 600 }}>{s.shared_with_email}</div>
                        <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                          {s.permission} · {s.is_active ? "Active" : "Revoked / Expired"}
                        </div>
                      </div>
                      {s.is_active && (
                        <button type="button" className="btn btn-danger btn-sm" onClick={() => handleRevoke(s.id)}>
                          Revoke
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
