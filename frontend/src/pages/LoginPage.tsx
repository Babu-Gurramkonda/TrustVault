import { FormEvent, useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import {
  Eye,
  EyeOff,
  History,
  Lock,
  Share2,
  ShieldCheck,
} from "lucide-react";
import { ApiError, api } from "../api/client";
import { ThemeToggle } from "../components/ThemeToggle";
import { useAuth } from "../context/AuthContext";
import { useToast } from "../context/ToastContext";
import "./LoginPage.css";

const SECURITY_HIGHLIGHTS = [
  {
    title: "Secure Document Management",
    icon: ShieldCheck,
    accent: "green",
  },
  {
    title: "Activity and Audit Tracking",
    icon: History,
    accent: "blue",
  },
  {
    title: "Controlled Document Sharing",
    icon: Share2,
    accent: "blue",
  },
  {
    title: "Privacy-Focused Access",
    icon: Lock,
    accent: "green",
  },
] as const;

export function LoginPage() {
  const { user, setUser, inactivityNotice, clearInactivityNotice } = useAuth();
  const { showSuccess } = useToast();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  if (user) {
    return <Navigate to="/" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    clearInactivityNotice();
    setSubmitting(true);
    try {
      const res = await api.login(email, password);
      setUser(res.user, res.idle_timeout_minutes);
      showSuccess("Login successful! Welcome back.");
      navigate("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Unable to sign in");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-page">
      <ThemeToggle className="auth-theme-corner" />
      <div className="login-bg-glow" aria-hidden="true" />
      <div className="login-layout">
        <section className="login-about" aria-label="About TrustVault">
          <div className="login-about-top">
            <div className="login-brand-row">
              <span className="login-brand-badge">
                <ShieldCheck size={22} />
              </span>
              <span className="login-brand-name">TrustVault</span>
            </div>

            <div className="login-shield-illustration" aria-hidden="true">
              <div className="login-shield-ring" />
              <div className="login-shield-core">
                <ShieldCheck size={34} />
              </div>
            </div>
          </div>

          <h1 className="login-hero-heading">
            Your Documents. Your Security. Your Control.
          </h1>
          <p className="login-hero-description">
            TrustVault helps you securely store, manage and share your important documents with confidence.
          </p>

          <ul className="login-highlights">
            {SECURITY_HIGHLIGHTS.map((item) => {
              const Icon = item.icon;
              return (
                <li key={item.title} className="login-highlight-item">
                  <span className={`login-highlight-icon ${item.accent}`} aria-hidden="true">
                    <Icon size={18} />
                  </span>
                  <span className="login-highlight-text">{item.title}</span>
                </li>
              );
            })}
          </ul>

          <p className="login-tagline">
            One place for your important documents.
          </p>
        </section>

        <section className="login-form-panel" aria-label="Sign in">
          <div className="auth-card login-form-card">
            <div className="login-form-header">
              <h2 className="login-welcome-heading">Welcome Back</h2>
              <p className="login-welcome-subtext">
                Sign in to access your encrypted TrustVault workspace
              </p>
            </div>

            {error && (
              <div className="alert alert-error" role="alert">
                {error}
              </div>
            )}
            {!error && inactivityNotice && (
              <div className="alert alert-warning" role="alert">
                {inactivityNotice}
              </div>
            )}

            <form onSubmit={handleSubmit}>
              <div className="form-group">
                <label htmlFor="login-email">Email address</label>
                <input
                  id="login-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                />
              </div>
              <div className="form-group">
                <div className="label-row">
                  <label htmlFor="login-password">Password</label>
                  <Link to="/forgot-password" style={{ fontSize: "0.82rem" }}>
                    Forgot password?
                  </Link>
                </div>
                <div className="login-pw-wrap">
                  <input
                    id="login-password"
                    type={showPassword ? "text" : "password"}
                    className="login-pw-input"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Enter your password"
                  />
                  <button
                    type="button"
                    className="login-pw-toggle"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    title={showPassword ? "Hide password" : "Show password"}
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>
              <button
                type="submit"
                className="btn btn-primary login-submit-btn"
                disabled={submitting}
              >
                {submitting ? "Signing in..." : "Sign In"}
              </button>
            </form>

            <p className="login-register-prompt">
              New to TrustVault? <Link to="/register">Create an account</Link>
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
