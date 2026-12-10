import { FormEvent, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { Mail, ShieldCheck } from "lucide-react";
import { ApiError, api } from "../api/client";
import { ThemeToggle } from "../components/ThemeToggle";
import { useAuth } from "../context/AuthContext";

export function ForgotPasswordPage() {
  const { user } = useAuth();
  const [email, setEmail] = useState("");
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
    setSubmitting(true);
    try {
      const res = await api.forgotPassword(email);
      setSuccess(res.message);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to request password reset");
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
              <h1 style={{ margin: 0, fontSize: "1.35rem" }}>Reset your password</h1>
              <p style={{ margin: "0.15rem 0 0", fontSize: "0.85rem", color: "var(--text-muted)" }}>
                Enter your registered email to receive a one-time reset link
              </p>
            </div>
          </div>

          {error && <div className="alert alert-error" role="alert">{error}</div>}
          {success && <div className="alert alert-success" role="status">{success}</div>}

          <form onSubmit={handleSubmit}>
            <div className="form-group">
              <label htmlFor="forgot-email">Email address</label>
              <input
                id="forgot-email"
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
              />
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: "100%", justifyContent: "center" }}
              disabled={submitting}
            >
              <Mail size={16} />
              {submitting ? "Sending reset link..." : "Send Reset Link"}
            </button>
          </form>

          <p style={{ marginTop: "1.25rem", marginBottom: 0, fontSize: "0.88rem", color: "var(--text-muted)" }}>
            Remembered your password? <Link to="/login">Back to sign in</Link>
          </p>
        </div>
      </div>
    </div>
  );
}
