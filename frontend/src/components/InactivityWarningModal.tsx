import { Clock, LogOut } from "lucide-react";
import { INACTIVITY_WARNING_MESSAGE, useAuth } from "../context/AuthContext";

export function InactivityWarningModal() {
  const {
    inactivityWarningOpen,
    secondsRemaining,
    stayingLoggedIn,
    stayLoggedIn,
    logout,
  } = useAuth();

  if (!inactivityWarningOpen) {
    return null;
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="inactivity-modal-title"
      aria-describedby="inactivity-modal-desc"
    >
      <div className="modal-card">
        <div className="modal-header">
          <span className="modal-warn-icon" aria-hidden="true">
            <Clock size={20} />
          </span>
          <div>
            <h2 id="inactivity-modal-title" className="modal-title">
              Session Expiring Soon
            </h2>
            <p className="modal-countdown" aria-live="polite">
              Logging out automatically in <strong>{secondsRemaining}s</strong>
            </p>
          </div>
        </div>

        <p id="inactivity-modal-desc" className="modal-body-text">
          {INACTIVITY_WARNING_MESSAGE}
        </p>

        <div className="modal-actions">
          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void logout("manual")}
            disabled={stayingLoggedIn}
          >
            <LogOut size={15} /> Log Out
          </button>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void stayLoggedIn()}
            disabled={stayingLoggedIn}
            autoFocus
          >
            {stayingLoggedIn ? "Continuing..." : "Stay Logged In"}
          </button>
        </div>
      </div>
    </div>
  );
}
