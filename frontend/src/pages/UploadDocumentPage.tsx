import { FormEvent, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Lock, Upload } from "lucide-react";
import { ApiError, api } from "../api/client";

export function UploadDocumentPage() {
  const navigate = useNavigate();
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Please select a PDF, PNG, or JPEG file");
      return;
    }
    setError("");
    setUploading(true);
    try {
      const created = await api.uploadDocument(file, title, description);
      navigate(`/documents/${created.id}`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Upload failed");
    } finally {
      setUploading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Upload Document</h1>
          <p className="page-subtitle">
            Files are validated by magic bytes on the server, stored privately, and reachable only by you until shared.
          </p>
        </div>
      </div>

      <div className="card" style={{ maxWidth: "640px" }}>
        <div className="alert alert-info">
          <div className="alert-body">
            <Lock size={16} /> Allowed formats: PDF, PNG, JPEG (max 25 MB). Private by default.
          </div>
        </div>

        {error && <div className="alert alert-error" role="alert">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="upload-file">Document file</label>
            <input
              id="upload-file"
              type="file"
              accept=".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"
              required
              onChange={(e) => setFile(e.target.files?.[0] || null)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="upload-title">Display title (optional)</label>
            <input
              id="upload-title"
              type="text"
              maxLength={200}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g., Q4 Financial Audit"
            />
          </div>
          <div className="form-group">
            <label htmlFor="upload-desc">Description (optional)</label>
            <textarea
              id="upload-desc"
              rows={3}
              maxLength={2000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Confidentiality notes or context for recipients"
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={uploading}>
            <Upload size={16} /> {uploading ? "Validating & Uploading..." : "Upload Privately"}
          </button>
        </form>
      </div>
    </div>
  );
}
