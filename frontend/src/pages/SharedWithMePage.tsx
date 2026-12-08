import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Download, Eye, Lock } from "lucide-react";
import { ApiError, api, formatBytes, formatDate } from "../api/client";
import type { DocumentSummary } from "../types";

export function SharedWithMePage() {
  const [docs, setDocs] = useState<DocumentSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    (async () => {
      try {
        setDocs(await api.listSharedWithMe());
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
          <h1 className="page-title">Shared With Me</h1>
          <p className="page-subtitle">Documents colleagues actively share with you. Permissions are enforced server-side.</p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        {loading ? (
          <p style={{ margin: 0 }}>Loading shared documents...</p>
        ) : docs.length === 0 ? (
          <p style={{ margin: 0, color: "var(--text-muted)" }}>No documents are currently shared with you.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Document</th>
                  <th>Owner</th>
                  <th>Permission</th>
                  <th>Size</th>
                  <th>Expires</th>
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
                    <td>{doc.owner_email}</td>
                    <td>
                      <span className={`badge ${doc.permission === "DOWNLOAD" ? "badge-blue" : "badge-amber"}`}>
                        {doc.permission}
                      </span>
                    </td>
                    <td>{formatBytes(doc.size_bytes)}</td>
                    <td>{doc.share_expires_at ? formatDate(doc.share_expires_at) : "Never"}</td>
                    <td>
                      <div style={{ display: "flex", gap: "0.4rem", alignItems: "center" }}>
                        <Link to={`/documents/${doc.id}`} className="btn btn-secondary btn-sm">
                          <Eye size={14} /> View
                        </Link>
                        {doc.permission === "DOWNLOAD" ? (
                          <a href={`/api/documents/${doc.id}/download`} className="btn btn-primary btn-sm">
                            <Download size={14} /> Download
                          </a>
                        ) : (
                          <span className="badge badge-slate">
                            <Lock size={12} /> View Only
                          </span>
                        )}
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
