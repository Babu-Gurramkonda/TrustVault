import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Eye, Share2 } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import type { DocumentSummary } from "../types";

export function SharedByMePage() {
  const [docs, setDocs] = useState<DocumentSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    (async () => {
      try {
        setDocs(await api.listSharedByMe());
      } catch (err) {
        setError(err instanceof ApiError ? err.message : "Failed to load shared documents");
      } finally {
        setLoading(false);
      }
    })();
  }, []);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Shared By Me</h1>
          <p className="page-subtitle">Owned documents with active external shares. Click Manage Access to revoke anytime.</p>
        </div>
        <Link to="/share" className="btn btn-primary">
          <Share2 size={16} /> Share Another Document
        </Link>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <p style={{ margin: 0 }}>Loading active shares...</p>
        ) : docs.length === 0 ? (
          <p style={{ margin: 0, color: "var(--text-muted)" }}>None of your documents are currently shared.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Document</th>
                  <th>Active Recipients</th>
                  <th>Uploaded</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {docs.map((doc) => (
                  <tr key={doc.id}>
                    <td>
                      <Link to={`/documents/${doc.id}`} style={{ fontWeight: 600 }}>
                        {doc.title || doc.original_filename}
                      </Link>
                      {doc.title && (
                        <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>{doc.original_filename}</div>
                      )}
                    </td>
                    <td>
                      <span className="badge badge-blue">{doc.active_share_count ?? 0} active</span>
                    </td>
                    <td>{formatDate(doc.created_at)}</td>
                    <td>
                      <div style={{ display: "flex", gap: "0.45rem" }}>
                        <Link to={`/documents/${doc.id}`} className="btn btn-secondary btn-sm">
                          <Eye size={14} /> Details
                        </Link>
                        <Link to={`/documents/${doc.id}/share`} className="btn btn-primary btn-sm">
                          <Share2 size={14} /> Manage / Revoke
                        </Link>
                      </div>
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
