import { useEffect, useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";
import {
  ChevronLeft,
  ChevronRight,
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
import { InactivityWarningModal } from "./InactivityWarningModal";
import { ThemeToggle } from "./ThemeToggle";

const SIDEBAR_STORAGE_KEY = "tv_sidebar_collapsed";

const NAV_GROUPS = [
  {
    section: "Workspace",
    items: [
      { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
      { to: "/documents", label: "My Documents", icon: FileText, end: false },
      { to: "/upload", label: "Upload Document", icon: Upload, end: false },
    ],
  },
  {
    section: "Sharing",
    items: [
      { to: "/shared-with-me", label: "Shared With Me", icon: Users, end: false },
      { to: "/shared-by-me", label: "Shared By Me", icon: Share2, end: false },
      { to: "/share", label: "Share Document", icon: Lock, end: false },
    ],
  },
  {
    section: "Governance",
    items: [
      { to: "/audit", label: "Audit Logs", icon: History, end: false },
      { to: "/profile", label: "Profile", icon: UserCircle, end: false },
      { to: "/security", label: "Account Security", icon: Shield, end: false },
    ],
  },
] as const;

function readInitialCollapsed(): boolean {
  try {
    return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function Layout() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(readInitialCollapsed);

  useEffect(() => {
    if (!sidebarOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setSidebarOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [sidebarOpen]);

  const toggleDesktopSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next));
      } catch {
        // Ignore storage errors in restricted environments.
      }
      return next;
    });
  };

  const handleLogout = async () => {
    await logout();
    navigate("/login");
  };

  const navClass = ({ isActive }: { isActive: boolean }) =>
    isActive ? "nav-link active" : "nav-link";

  const closeMobile = () => setSidebarOpen(false);

  return (
    <div className={`app-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      <div
        className={`sidebar-backdrop ${sidebarOpen ? "open" : ""}`}
        onClick={closeMobile}
        aria-hidden="true"
      />
      <div className="sidebar-shell">
        <aside className={`sidebar ${sidebarOpen ? "open" : ""}`} aria-label="Main navigation">
          <div className="brand">
            <span className="brand-badge" title={sidebarCollapsed ? "TrustVault" : undefined}>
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

          {NAV_GROUPS.map((group) => (
            <div key={group.section} className="nav-group">
              <div className="nav-section">{group.section}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end}
                    className={navClass}
                    onClick={closeMobile}
                    title={sidebarCollapsed ? item.label : undefined}
                    aria-label={item.label}
                  >
                    <Icon size={17} aria-hidden="true" />
                    <span className="nav-label">{item.label}</span>
                  </NavLink>
                );
              })}
            </div>
          ))}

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
              className="btn btn-secondary sidebar-signout-btn"
              onClick={handleLogout}
              title={sidebarCollapsed ? "Sign Out" : undefined}
              aria-label="Sign Out"
            >
              <LogOut size={16} aria-hidden="true" />
              <span className="nav-label">Sign Out</span>
            </button>
          </div>
        </aside>

        <button
          type="button"
          className="sidebar-edge-toggle"
          onClick={toggleDesktopSidebar}
          aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
          aria-expanded={!sidebarCollapsed}
          title={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {sidebarCollapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
        </button>
      </div>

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
          <div className="topbar-right">
            <ThemeToggle />
            <span className="badge badge-green">
              <ShieldCheck size={13} /> Server Auth Active
            </span>
          </div>
        </header>

        <main className="content">
          <Outlet />
        </main>
      </div>
      <InactivityWarningModal />
    </div>
  );
}
