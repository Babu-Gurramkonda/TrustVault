import { FormEvent, useCallback, useEffect, useState } from "react";
import { KeyRound, Laptop, Shield, Smartphone, Tablet } from "lucide-react";
import { ApiError, api, formatDate } from "../api/client";
import { PasswordStrengthChecklist } from "../components/PasswordStrengthChecklist";
import { useAuth } from "../context/AuthContext";
import type { SessionSummary } from "../types";
import { parseUserAgent } from "../utils/deviceInfo";
import { getPasswordValidationError } from "../utils/passwordStrength";

function DeviceIcon({ deviceName }: { deviceName: string }) {
  if (deviceName === "Mobile Phone") return <Smartphone size={16} aria-hidden="true" />;
  if (deviceName === "Tablet") return <Tablet size={16} aria-hidden="true" />;
  return <Laptop size={16} aria-hidden="true" />;
}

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
      setError(err instanceof ApiError ? err.message : "Failed to load logged-in devices");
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
      setUser(res.user, res.idle_timeout_minutes);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setSuccess("Password changed and all other devices logged out.");
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Password change failed");
    } finally {
      setSavingPw(false);
    }
  };

  const handleLogOutDevice = async (sessionId: string) => {
    setError("");
    setSuccess("");
    try {
      await api.revokeSession(sessionId);
      setSuccess("Device logged out.");
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to log out device");
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Account Security</h1>
          <p className="page-subtitle">
            Manage your password and see which devices are logged into your account.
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
              <label htmlFor="sec-cur-pw">Current Password</label>
              <input
                id="sec-cur-pw"
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label htmlFor="sec-new-pw">New Password</label>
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
              <label htmlFor="sec-confirm-pw">Confirm New Password</label>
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
              {savingPw ? "Updating..." : "Change Password & Log Out Other Devices"}
            </button>
          </form>
        </div>

        <div className="card">
          <h2 style={{ margin: "0 0 0.35rem", fontSize: "1.05rem", display: "flex", alignItems: "center", gap: "0.45rem" }}>
            <Shield size={17} /> Logged-in Devices
          </h2>
          <p style={{ margin: "0 0 1rem", fontSize: "0.86rem", color: "var(--text-muted)" }}>
            See where your account is logged in. Log out devices you don&apos;t recognize.
          </p>
          {loadingSessions ? (
            <p style={{ margin: 0 }}>Loading devices...</p>
          ) : sessions.length === 0 ? (
            <p style={{ margin: 0, color: "var(--text-muted)" }}>No device activity found.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Last Activity</th>
                    <th>Status</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {sessions.map((s) => {
                    const device = parseUserAgent(s.user_agent);
                    return (
                      <tr key={s.id}>
                        <td>
                          <div style={{ display: "flex", alignItems: "flex-start", gap: "0.55rem" }}>
                            <span style={{ color: "var(--accent)", marginTop: "2px", flexShrink: 0 }}>
                              <DeviceIcon deviceName={device.deviceName} />
                            </span>
                            <div>
                              <div style={{ fontWeight: 600, fontSize: "0.86rem" }}>
                                {device.deviceName}
                              </div>
                              <div style={{ fontSize: "0.78rem", color: "var(--text-muted)" }}>
                                {device.browser} · {device.os}
                              </div>
                              {s.ip_address && (
                                <details style={{ marginTop: "0.2rem" }}>
                                  <summary style={{ fontSize: "0.72rem", color: "var(--text-subtle)", cursor: "pointer" }}>
                                    Security details
                                  </summary>
                                  <div className="mono" style={{ fontSize: "0.73rem", color: "var(--text-muted)", marginTop: "0.15rem" }}>
                                    IP: {s.ip_address}
                                  </div>
                                </details>
                              )}
                            </div>
                          </div>
                        </td>
                        <td>{formatDate(s.last_seen_at)}</td>
                        <td>
                          {s.revoked_at ? (
                            <span className="badge badge-red">Logged Out</span>
                          ) : s.is_current ? (
                            <span className="badge badge-green">This Device</span>
                          ) : (
                            <span className="badge badge-blue">Logged In</span>
                          )}
                        </td>
                        <td>
                          {!s.revoked_at && !s.is_current ? (
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              onClick={() => handleLogOutDevice(s.id)}
                            >
                              Log Out
                            </button>
                          ) : (
                            <span style={{ color: "var(--text-muted)", fontSize: "0.8rem" }}>—</span>
                          )}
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
    </div>
  );
}
