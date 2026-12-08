import { FormEvent, useState } from "react";
import { UserCircle } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function ProfilePage() {
  const { user, setUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSuccess("");
    setSaving(true);
    try {
      const updated = await api.updateProfile(fullName);
      setUser(updated);
      setSuccess("Profile updated.");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update profile");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">User Profile</h1>
          <p className="page-subtitle">Manage your identity details. Role assignments cannot be self-modified.</p>
        </div>
      </div>

      <div className="card" style={{ maxWidth: "560px" }}>
        {error && <div className="alert alert-error">{error}</div>}
        {success && <div className="alert alert-success">{success}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="profile-email">Email (immutable)</label>
            <input id="profile-email" type="email" value={user?.email || ""} disabled />
          </div>
          <div className="form-group">
            <label htmlFor="profile-role">Assigned Role</label>
            <input id="profile-role" type="text" value={user?.role || "user"} disabled />
          </div>
          <div className="form-group">
            <label htmlFor="profile-name">Full Name</label>
            <input
              id="profile-name"
              type="text"
              required
              maxLength={120}
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
            />
          </div>
          <p style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
            Account created: {user ? formatDate(user.created_at) : "—"}
          </p>
          <button type="submit" className="btn btn-primary" disabled={saving}>
            <UserCircle size={16} /> {saving ? "Saving..." : "Save Profile"}
          </button>
        </form>
      </div>
    </div>
  );
}
