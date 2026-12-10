import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Eye, FileText, Share2, Trash2, Upload } from "lucide-react";
import { ApiError, api, formatBytes, formatDate } from "../api/client";
import { FileTypeIcon } from "../components/FileTypeIcon";
import { classifyFileType } from "../utils/fileTypes";
import type { DocumentSummary } from "../types";

export function MyDocumentsPage() {
  const [docs, setDocs] = useState<DocumentSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setDocs(await api.listOwned());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load documents");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDelete = async (doc: DocumentSummary) => {
    if (!window.confirm(`Soft-delete "${doc.title || doc.original_filename}"? Existing shares will be revoked immediately.`)) {
      return;
    }
    setBusyId(doc.id);
    setError("");
    try {
      await api.deleteDocument(doc.id);
      setDocs((prev) => prev.filter((d) => d.id !== doc.id));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Delete failed");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">My Documents</h1>
          <p className="page-subtitle">Documents you uploaded. Private by default until explicitly shared.</p>
        </div>
        <Link to="/upload" className="btn btn-primary">
          <Upload size={16} /> Upload Document
        </Link>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <p style={{ margin: 0 }}>Loading your documents...</p>
        ) : docs.length === 0 ? (
          <div style={{ textAlign: "center", padding: "2rem 1rem" }}>
            <FileText size={36} color="var(--text-subtle)" />
            <p style={{ color: "var(--text-muted)" }}>You haven&apos;t uploaded any documents yet.</p>
            <Link to="/upload" className="btn btn-primary">Upload your first document</Link>
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Document</th>
                  <th>Type</th>
                  <th>Size</th>
                  <th>Shares</th>
                  <th>Uploaded</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {docs.map((doc) => {
                  const typeMeta = classifyFileType(doc.original_filename, doc.content_type);
                  return (
                    <tr key={doc.id}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: "0.65rem" }}>
                          <span
                            style={{
                              width: "32px",
                              height: "32px",
                              borderRadius: "8px",
                              display: "inline-flex",
                              alignItems: "center",
                              justifyContent: "center",
                              background: "var(--bg-elevated)",
                              border: "1px solid var(--border)",
                              flexShrink: 0,
                            }}
                          >
                            <FileTypeIcon
                              filename={doc.original_filename}
                              contentType={doc.content_type}
                              size={17}
                            />
                          </span>
                          <div style={{ minWidth: 0 }}>
                            <Link to={`/documents/${doc.id}`} style={{ fontWeight: 600 }}>
                              {doc.title || doc.original_filename}
                            </Link>
                            {doc.title && (
                              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                                {doc.original_filename}
                              </div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td>
                        <span className="badge badge-slate" title={doc.content_type}>
                          {typeMeta.extension} · {typeMeta.label}
                        </span>
                      </td>
                      <td>{formatBytes(doc.size_bytes)}</td>
                      <td>
                        <span className={`badge ${(doc.active_share_count || 0) > 0 ? "badge-blue" : "badge-slate"}`}>
                          {(doc.active_share_count || 0) > 0 ? `${doc.active_share_count} active` : "Private"}
                        </span>
                      </td>
                      <td>{formatDate(doc.created_at)}</td>
                      <td>
                        <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
                          <Link to={`/documents/${doc.id}`} className="btn btn-secondary btn-sm">
                            <Eye size={14} /> View
                          </Link>
                          <a href={`/api/documents/${doc.id}/download`} className="btn btn-secondary btn-sm">
                            <Download size={14} /> Download
                          </a>
                          <Link to={`/documents/${doc.id}/share`} className="btn btn-secondary btn-sm">
                            <Share2 size={14} /> Share
                          </Link>
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={busyId === doc.id}
                            onClick={() => handleDelete(doc)}
                          >
                            <Trash2 size={14} /> Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
