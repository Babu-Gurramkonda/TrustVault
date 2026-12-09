import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  FileText,
  History,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Share2,
  Shield,
  ShieldCheck,
  Upload,
  UserCircle,
  Users,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    isActive ? "nav-link active" : "nav-link";

  const closeMobile = () => setSidebarOpen(false);

  return (
    <div className="app-shell">
      <div
        className={`sidebar-backdrop ${sidebarOpen ? "open" : ""}`}
        onClick={closeMobile}
        aria-hidden="true"
      />
      <aside className={`sidebar ${sidebarOpen ? "open" : ""}`} aria-label="Main navigation">
        <div className="brand">
          <span className="brand-badge">
            <ShieldCheck size={20} />
          </span>
          <span className="brand-title">TrustVault</span>
          {sidebarOpen && (
            <button
              type="button"
              className="btn btn-secondary btn-sm mobile-menu-btn"
              style={{ marginLeft: "auto" }}
              onClick={closeMobile}
              aria-label="Close navigation"
            >
              <X size={16} />
            </button>
          )}
        </div>

        <div className="nav-section">Workspace</div>
        <NavLink to="/" end className={navClass} onClick={closeMobile}>
          <LayoutDashboard size={17} /> Dashboard
        </NavLink>
        <NavLink to="/documents" className={navClass} onClick={closeMobile}>
          <FileText size={17} /> My Documents
        </NavLink>
        <NavLink to="/upload" className={navClass} onClick={closeMobile}>
          <Upload size={17} /> Upload Document
        </NavLink>

        <div className="nav-section">Sharing</div>
        <NavLink to="/shared-with-me" className={navClass} onClick={closeMobile}>
          <Users size={17} /> Shared With Me
        </NavLink>
        <NavLink to="/shared-by-me" className={navClass} onClick={closeMobile}>
          <Share2 size={17} /> Shared By Me
        </NavLink>
        <NavLink to="/share" className={navClass} onClick={closeMobile}>
          <Lock size={17} /> Share Document
        </NavLink>

        <div className="nav-section">Governance</div>
        <NavLink to="/audit" className={navClass} onClick={closeMobile}>
          <History size={17} /> Audit Logs
        </NavLink>
        <NavLink to="/profile" className={navClass} onClick={closeMobile}>
          <UserCircle size={17} /> Profile
        </NavLink>
        <NavLink to="/security" className={navClass} onClick={closeMobile}>
          <Shield size={17} /> Security Settings
        </NavLink>

        <div className="sidebar-footer">
          <div className="sidebar-user-box">
            <div style={{ fontSize: "0.82rem", color: "var(--text-muted)" }}>
              Signed in as{" "}
              <strong style={{ color: "var(--text)", display: "block", marginTop: "0.1rem" }}>
                {user?.full_name || user?.email}
              </strong>
            </div>
            <div style={{ marginTop: "0.35rem" }}>
              <span className="badge badge-slate">role: {user?.role}</span>
            </div>
          </div>
          <button
            type="button"
            className="btn btn-secondary"
            style={{ width: "100%" }}
            onClick={handleLogout}
          >
            <LogOut size={16} /> Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="btn btn-secondary btn-sm mobile-menu-btn"
              onClick={() => setSidebarOpen((v) => !v)}
              aria-label="Toggle menu"
            >
              <Menu size={18} />
            </button>
            <span style={{ fontSize: "0.88rem", color: "var(--text-muted)" }}>
              Zero-Trust Server-Enforced Document Sharing
            </span>
          </div>
          <span className="badge badge-green">
            <ShieldCheck size={13} /> Server Auth Active
          </span>
        </header>

        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
