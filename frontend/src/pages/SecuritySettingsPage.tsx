import { FormEvent, useCallback, useEffect, useState } from "react";
import { KeyRound, Shield } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import { PasswordStrengthChecklist } from "../components/PasswordStrengthChecklist";
import { useAuth } from "../context/AuthContext";
import type { SessionSummary } from "../types";
import { getPasswordValidationError } from "../utils/passwordStrength";

export function SecuritySettingsPage() {
  const { setUser } = useAuth();
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [loadingSessions, setLoadingSessions] = useState(true);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [savingPw, setSavingPw] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const loadSessions = useCallback(async () => {
    setLoadingSessions(true);
    try {
      setSessions(await api.listSessions());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load sessions");
    } finally {
      setLoadingSessions(false);
    }
  }, []);

  useEffect(() => {
    void loadSessions();
  }, [loadSessions]);

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSuccess("");
    const strengthErr = getPasswordValidationError(newPassword);
    if (strengthErr) {
      setError(strengthErr);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("New passwords do not match");
      return;
    }
    setSavingPw(true);
    try {
      const res = await api.changePassword(currentPassword, newPassword);
      setUser(res.user);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccess("Password updated with Argon2id and all other sessions revoked.");
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Password change failed");
    } finally {
      setSavingPw(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setError("");
    setSuccess("");
    try {
      await api.revokeSession(sessionId);
      setSuccess("Session revoked.");
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to revoke session");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Settings</h1>
          <p className="page-subtitle">
            Rotate your password or inspect and revoke active server-side sessions.
          </p>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      <div className="grid-2" style={{ alignItems: "start" }}>
        <div className="card">
          <h2 style={{ margin: "0 0 1rem", fontSize: "1.05rem", display: "flex", alignItems: "center", gap: "0.45rem" }}>
            <KeyRound size={17} /> Change Password
          </h2>
          <form onSubmit={handlePasswordChange}>
            <div className="form-group">
              <label htmlFor="sec-cur-pw">Current password</label>
              <input
                id="sec-cur-pw"
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label htmlFor="sec-new-pw">New password (min 8 characters)</label>
              <input
                id="sec-new-pw"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
              />
              <PasswordStrengthChecklist password={newPassword} />
            </div>
            <div className="form-group">
              <label htmlFor="sec-confirm-pw">Confirm new password</label>
              <input
                id="sec-confirm-pw"
                type="password"
                required
                minLength={8}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={savingPw}>
              {savingPw ? "Updating..." : "Update Password & Rotate Sessions"}
            </button>
          </form>
        </div>

        <div className="card">
          <h2 style={{ margin: "0 0 1rem", fontSize: "1.05rem", display: "flex", alignItems: "center", gap: "0.45rem" }}>
            <Shield size={17} /> Server-Side Sessions
          </h2>
          {loadingSessions ? (
            <p style={{ margin: 0 }}>Loading sessions...</p>
          ) : sessions.length === 0 ? (
            <p style={{ margin: 0, color: "var(--text-muted)" }}>No session history found.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Session</th>
                    <th>Last Seen</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <div className="mono">{s.ip_address || "unknown IP"}</div>
                        <div style={{ fontSize: "0.74rem", color: "var(--text-muted)", maxWidth: "220px", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                          {s.user_agent || "Browser session"}
                        </div>
                      </td>
                      <td>{formatDate(s.last_seen_at)}</td>
                      <td>
                        {s.revoked_at ? (
                          <span className="badge badge-red">Revoked</span>
                        ) : s.is_current ? (
                          <span className="badge badge-green">Current</span>
                        ) : (
                          <span className="badge badge-blue">Active</span>
                        )}
                      </td>
                      <td>
                        {!s.revoked_at && !s.is_current ? (
                          <button type="button" className="btn btn-danger btn-sm" onClick={() => handleRevokeSession(s.id)}>
                            Revoke
                          </button>
                        ) : (
                          <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>—</span>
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
    </div>
  );
}
