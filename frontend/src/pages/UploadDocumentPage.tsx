import { DragEvent, FormEvent, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { AlertCircle, CheckCircle2, FolderOpen, Lock, Upload, X } from "lucide-react";
import { ApiError, api, formatBytes } from "../api/client";
import { FileTypeIcon } from "../components/FileTypeIcon";
import { useToast } from "../context/ToastContext";
import {
  ACCEPT_FILE_TYPES_ATTR,
  classifyFileType,
  validateClientUploadFile,
} from "../utils/fileTypes";
import "./UploadDocumentPage.css";

type QueueStatus = "ready" | "invalid" | "uploading" | "success" | "error";

interface QueuedFileItem {
  localId: string;
  file: File;
  extension: string;
  status: QueueStatus;
  progress: number;
  error: string;
  uploadedDocId?: string;
}

export function UploadDocumentPage() {
  const { showSuccess } = useToast();
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [items, setItems] = useState<QueuedFileItem[]>([]);
  const [dragActive, setDragActive] = useState(false);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [formError, setFormError] = useState("");
  const [uploadingBatch, setUploadingBatch] = useState(false);

  const appendFiles = (fileList: FileList | File[]) => {
    setFormError("");
    const incoming = Array.from(fileList);
    if (incoming.length === 0) return;

    const mapped: QueuedFileItem[] = incoming.map((file) => {
      const validationErr = validateClientUploadFile(file);
      const meta = classifyFileType(file.name, file.type);
      return {
        localId: `${file.name}-${file.size}-${file.lastModified}-${Math.random().toString(36).slice(2, 8)}`,
        file,
        extension: meta.extension,
        status: validationErr ? "invalid" : "ready",
        progress: 0,
        error: validationErr ?? "",
      };
    });

    setItems((prev) => [...prev, ...mapped]);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setDragActive(false);
    if (uploadingBatch) return;
    if (e.dataTransfer.files?.length) {
      appendFiles(e.dataTransfer.files);
    }
  };

  const removeItem = (localId: string) => {
    if (uploadingBatch) return;
    setItems((prev) => prev.filter((item) => item.localId !== localId));
  };

  const readyItems = items.filter((item) => item.status === "ready" || item.status === "error");

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (items.length === 0) {
      setFormError("Please select or drop at least one supported file.");
      return;
    }
    const candidates = items.filter((i) => i.status === "ready" || i.status === "error");
    if (candidates.length === 0) {
      setFormError("No valid pending files to upload.");
      return;
    }

    setFormError("");
    setUploadingBatch(true);

    const applyTitle = candidates.length === 1 ? title : undefined;

    for (const candidate of candidates) {
      setItems((prev) =>
        prev.map((it) =>
          it.localId === candidate.localId
            ? { ...it, status: "uploading", progress: 0, error: "" }
            : it
        )
      );

      try {
        const created = await api.uploadDocumentWithProgress(candidate.file, {
          title: applyTitle,
          description,
          onProgress: (percent) => {
            setItems((prev) =>
              prev.map((it) =>
                it.localId === candidate.localId ? { ...it, progress: percent } : it
              )
            );
          },
        });

        setItems((prev) =>
          prev.map((it) =>
            it.localId === candidate.localId
              ? {
                  ...it,
                  status: "success",
                  progress: 100,
                  error: "",
                  uploadedDocId: created.id,
                }
              : it
          )
        );
        showSuccess("Document uploaded successfully!");
      } catch (err) {
        const message = err instanceof ApiError ? err.message : "Upload failed";
        setItems((prev) =>
          prev.map((it) =>
            it.localId === candidate.localId
              ? { ...it, status: "error", progress: 0, error: message }
              : it
          )
        );
      }
    }

    setUploadingBatch(false);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Upload Document</h1>
          <p className="page-subtitle">
            Every file is validated by extension, signature/content, and isolated preview rendering before private storage.
          </p>
        </div>
      </div>

      <div className="card" style={{ maxWidth: "740px" }}>
        <div className="alert alert-info">
          <div className="alert-body">
            <Lock size={16} style={{ flexShrink: 0, marginTop: "2px" }} />
            <div>
              <strong>Supported formats (max 25 MB per file):</strong> PDF (<code>.pdf</code>), Word (
              <code>.doc</code>, <code>.docx</code>, <code>.odt</code>, <code>.rtf</code>), Text (
              <code>.txt</code>, <code>.md</code>), Spreadsheets (<code>.xls</code>, <code>.xlsx</code>,{" "}
              <code>.csv</code>, <code>.ods</code>), Presentations (<code>.ppt</code>, <code>.pptx</code>,{" "}
              <code>.odp</code>), Images (<code>.jpg</code>, <code>.jpeg</code>, <code>.png</code>,{" "}
              <code>.webp</code>).
              <div className="upload-formats-note">
                Files stay private by default. Note: automated antivirus/malware scanning is not configured in this environment.
              </div>
            </div>
          </div>
        </div>

        {formError && <div className="alert alert-error" role="alert">{formError}</div>}

        <form onSubmit={handleSubmit}>
          <div
            className={`upload-dropzone ${dragActive ? "drag-active" : ""}`}
            onDragOver={(e) => {
              e.preventDefault();
              e.stopPropagation();
              if (!uploadingBatch) setDragActive(true);
            }}
            onDragLeave={(e) => {
              e.preventDefault();
              e.stopPropagation();
              setDragActive(false);
            }}
            onDrop={handleDrop}
            onClick={() => {
              if (!uploadingBatch) fileInputRef.current?.click();
            }}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if ((e.key === "Enter" || e.key === " ") && !uploadingBatch) {
                e.preventDefault();
                fileInputRef.current?.click();
              }
            }}
            aria-label="Drag and drop files here or browse"
          >
            <input
              ref={fileInputRef}
              id="upload-file"
              type="file"
              multiple
              accept={ACCEPT_FILE_TYPES_ATTR}
              className="upload-hidden-input"
              onChange={(e) => {
                if (e.target.files?.length) {
                  appendFiles(e.target.files);
                }
                e.target.value = "";
              }}
            />
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", gap: "0.5rem" }}>
              <Upload size={26} color="var(--accent)" />
              <div style={{ fontWeight: 600 }}>
                {dragActive ? "Drop files to add to upload queue" : "Drag and drop files here"}
              </div>
              <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
                Multiple files supported · Each file is validated independently
              </div>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                style={{ marginTop: "0.25rem" }}
                disabled={uploadingBatch}
                onClick={(e) => {
                  e.stopPropagation();
                  fileInputRef.current?.click();
                }}
              >
                <FolderOpen size={14} /> Browse Files
              </button>
            </div>
          </div>

          {items.length > 0 && (
            <div className="upload-queue" aria-label="Selected upload files">
              {items.map((item) => (
                <div key={item.localId} className={`upload-queue-item is-${item.status}`}>
                  <div className="upload-queue-top">
                    <div className="upload-queue-meta">
                      <FileTypeIcon filename={item.file.name} contentType={item.file.type} size={18} />
                      <div style={{ minWidth: 0 }}>
                        <div
                          style={{
                            fontWeight: 600,
                            fontSize: "0.88rem",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                          }}
                        >
                          {item.file.name}
                        </div>
                        <div style={{ fontSize: "0.76rem", color: "var(--text-muted)" }}>
                          .{item.extension.toLowerCase()} · {formatBytes(item.file.size)}
                        </div>
                      </div>
                    </div>

                    <div style={{ display: "flex", alignItems: "center", gap: "0.45rem", flexShrink: 0 }}>
                      {item.status === "ready" && <span className="badge badge-slate">Ready</span>}
                      {item.status === "invalid" && (
                        <span className="badge badge-red">
                          <AlertCircle size={12} /> Invalid
                        </span>
                      )}
                      {item.status === "uploading" && (
                        <span className="badge badge-blue">Uploading {item.progress}%</span>
                      )}
                      {item.status === "success" && (
                        <>
                          <span className="badge badge-green">
                            <CheckCircle2 size={12} /> Uploaded
                          </span>
                          {item.uploadedDocId && (
                            <Link to={`/documents/${item.uploadedDocId}`} className="btn btn-secondary btn-sm">
                              View
                            </Link>
                          )}
                        </>
                      )}
                      {item.status === "error" && (
                        <span className="badge badge-red">
                          <AlertCircle size={12} /> Failed
                        </span>
                      )}

                      {item.status !== "uploading" && item.status !== "success" && (
                        <button
                          type="button"
                          className="btn btn-secondary btn-sm"
                          onClick={() => removeItem(item.localId)}
                          aria-label={`Remove ${item.file.name}`}
                          disabled={uploadingBatch}
                        >
                          <X size={13} />
                        </button>
                      )}
                    </div>
                  </div>

                  {item.status === "uploading" && (
                    <div className="upload-progress-track">
                      <div className="upload-progress-fill" style={{ width: `${item.progress}%` }} />
                    </div>
                  )}

                  {item.error && <div className="upload-item-error">{item.error}</div>}
                </div>
              ))}
            </div>
          )}

          {readyItems.length <= 1 && (
            <div className="form-group">
              <label htmlFor="upload-title">Display title (optional, single-file upload)</label>
              <input
                id="upload-title"
                type="text"
                maxLength={200}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g., Q4 Financial Audit"
                disabled={uploadingBatch}
              />
            </div>
          )}

          <div className="form-group">
            <label htmlFor="upload-desc">Description (optional)</label>
            <textarea
              id="upload-desc"
              rows={3}
              maxLength={2000}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Confidentiality notes or context for recipients"
              disabled={uploadingBatch}
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={uploadingBatch || readyItems.length === 0}
          >
            <Upload size={16} />{" "}
            {uploadingBatch
              ? "Validating & Uploading..."
              : readyItems.length > 1
                ? `Upload ${readyItems.length} Files`
                : "Upload"}
          </button>
        </form>
      </div>
    </div>
  );
}
