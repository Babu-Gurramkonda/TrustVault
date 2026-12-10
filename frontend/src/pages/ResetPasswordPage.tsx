import { FormEvent, useState } from "react";
import { Link, Navigate, useSearchParams } from "react-router-dom";
import { KeyRound, ShieldCheck } from "lucide-react";
import { ApiError, api } from "../api/client";
import { PasswordStrengthChecklist } from "../components/PasswordStrengthChecklist";
import { ThemeToggle } from "../components/ThemeToggle";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import { getPasswordValidationError } from "../utils/passwordStrength";

export function ResetPasswordPage() {
  const { user } = useAuth();
  const { showSuccess } = useToast();
  const [searchParams] = useSearchParams();
  const token = (searchParams.get("token") || "").trim();

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setSuccess("");
    if (!token) {
      setError("Missing password reset token. Please request a new reset link.");
      return;
    }
    const strengthErr = getPasswordValidationError(newPassword);
    if (strengthErr) {
      setError(strengthErr);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.resetPassword(token, newPassword);
      setSuccess(res.message);
      setNewPassword("");
      setConfirmPassword("");
      showSuccess("Password reset successful!");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Password reset failed");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <ThemeToggle className="auth-theme-corner" />
      <div className="auth-shell">
        <div className="auth-card">
          <div style={{ display: "flex", alignItems: "center", gap: "0.75rem", marginBottom: "1.25rem" }}>
            <span className="brand-badge">
              <ShieldCheck size={22} />
            </span>
            <div>
              <h1 style={{ margin: 0, fontSize: "1.35rem" }}>Choose a new password</h1>
              <p style={{ margin: "0.15rem 0 0", fontSize: "0.85rem", color: "var(--text-muted)" }}>
                Completing reset clears lockouts and revokes prior sessions
              </p>
            </div>
          </div>

          {!token && !success && (
            <div className="alert alert-error" role="alert">
              <span>
                This password reset link is missing a token.{" "}
                <Link to="/forgot-password">Request a new reset link</Link>.
              </span>
            </div>
          )}
          {error && <div className="alert alert-error" role="alert">{error}</div>}
          {success && (
            <div className="alert alert-success" role="status">
              <span>
                {success} <Link to="/login">Sign in now</Link>
              </span>
            </div>
          )}

          {token && !success && (
            <form onSubmit={handleSubmit}>
              <div className="form-group">
                <label htmlFor="reset-new-pw">New password (minimum 8 characters)</label>
                <input
                  id="reset-new-pw"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="Choose a strong password"
                />
                <PasswordStrengthChecklist password={newPassword} />
              </div>
              <div className="form-group">
                <label htmlFor="reset-confirm-pw">Confirm new password</label>
                <input
                  id="reset-confirm-pw"
                  type="password"
                  required
                  minLength={8}
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                />
              </div>
              <button
                type="submit"
                className="btn btn-primary"
                style={{ width: "100%", justifyContent: "center" }}
                disabled={submitting}
              >
                <KeyRound size={16} />
                {submitting ? "Resetting password..." : "Reset Password"}
              </button>
            </form>
          )}

          <p style={{ marginTop: "1.25rem", marginBottom: 0, fontSize: "0.88rem", color: "var(--text-muted)" }}>
            Need a fresh link? <Link to="/forgot-password">Request password reset</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
