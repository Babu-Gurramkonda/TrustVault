import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { ApiError, api, setCsrfToken, setUnauthorizedHandler } from "../api/client";
import type { User } from "../types";

const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
const WARNING_LEAD_MS = 60 * 1000;
const ACTIVITY_THROTTLE_MS = 1000;
const VISIBILITY_CHECK_THROTTLE_MS = 2000;

const ACTIVITY_STORAGE_KEY = "tv_last_activity_at";
const AUTH_SYNC_STORAGE_KEY = "tv_auth_sync_event";
const INACTIVITY_NOTICE_KEY = "tv_inactivity_notice";
const BROADCAST_CHANNEL_NAME = "trustvault_session";

export const INACTIVITY_WARNING_MESSAGE =
  "Your session will expire in 1 minute due to inactivity.";
export const INACTIVITY_LOGOUT_MESSAGE =
  "You have been logged out due to inactivity. Please log in again.";

type LogoutReason = "manual" | "inactivity" | "expired";

interface SyncMessage {
  type: "activity" | "keepalive" | "logout";
  ts: number;
  reason?: LogoutReason;
}

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  refreshUser: () => Promise<void>;
  setUser: (user: User | null, idleTimeoutMinutes?: number) => void;
  logout: (reason?: "manual" | "inactivity") => Promise<void>;
  inactivityNotice: string;
  clearInactivityNotice: () => void;
  inactivityWarningOpen: boolean;
  secondsRemaining: number;
  stayingLoggedIn: boolean;
  stayLoggedIn: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

function readStoredNotice(): string {
  try {
    return window.sessionStorage.getItem(INACTIVITY_NOTICE_KEY) || "";
  } catch {
    return "";
  }
}

function writeStoredNotice(message: string): void {
  try {
    if (message) {
      window.sessionStorage.setItem(INACTIVITY_NOTICE_KEY, message);
    } else {
      window.sessionStorage.removeItem(INACTIVITY_NOTICE_KEY);
    }
  } catch {
    // Ignore storage errors in restricted environments.
  }
}

function readStoredActivity(): number {
  try {
    const raw = window.localStorage.getItem(ACTIVITY_STORAGE_KEY);
    const parsed = raw ? Number(raw) : 0;
    return Number.isFinite(parsed) ? parsed : 0;
  } catch {
    return 0;
  }
}

function writeStoredActivity(ts: number): void {
  try {
    window.localStorage.setItem(ACTIVITY_STORAGE_KEY, String(ts));
  } catch {
    // Ignore storage errors in restricted environments.
  }
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUserState] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [idleTimeoutMs, setIdleTimeoutMs] = useState(DEFAULT_IDLE_TIMEOUT_MS);
  const [inactivityNotice, setInactivityNotice] = useState<string>(readStoredNotice);
  const [inactivityWarningOpen, setInactivityWarningOpen] = useState(false);
  const [secondsRemaining, setSecondsRemaining] = useState(60);
  const [stayingLoggedIn, setStayingLoggedIn] = useState(false);

  const userRef = useRef<User | null>(null);
  const idleTimeoutMsRef = useRef(DEFAULT_IDLE_TIMEOUT_MS);
  const lastActivityRef = useRef<number>(Date.now());
  const warningOpenRef = useRef(false);
  const loggingOutRef = useRef(false);
  const lastVisibilityCheckRef = useRef(0);
  const channelRef = useRef<BroadcastChannel | null>(null);

  userRef.current = user;
  idleTimeoutMsRef.current = idleTimeoutMs;
  warningOpenRef.current = inactivityWarningOpen;

  const clearInactivityNotice = useCallback(() => {
    setInactivityNotice("");
    writeStoredNotice("");
  }, []);

  const broadcastSync = useCallback((msg: SyncMessage) => {
    try {
      channelRef.current?.postMessage(msg);
    } catch {
      // Ignore BroadcastChannel errors.
    }
    try {
      window.localStorage.setItem(AUTH_SYNC_STORAGE_KEY, JSON.stringify(msg));
    } catch {
      // Ignore storage errors.
    }
  }, []);

  const clearClientSession = useCallback((reason?: LogoutReason) => {
    setCsrfToken("");
    setUserState(null);
    setInactivityWarningOpen(false);
    setSecondsRemaining(60);
    try {
      window.localStorage.removeItem(ACTIVITY_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
    if (reason === "inactivity") {
      setInactivityNotice(INACTIVITY_LOGOUT_MESSAGE);
      writeStoredNotice(INACTIVITY_LOGOUT_MESSAGE);
    }
  }, []);

  const setUser = useCallback(
    (nextUser: User | null, idleTimeoutMinutes?: number) => {
      if (idleTimeoutMinutes && idleTimeoutMinutes > 0) {
        setIdleTimeoutMs(idleTimeoutMinutes * 60 * 1000);
      }
      if (nextUser) {
        const now = Date.now();
        lastActivityRef.current = now;
        writeStoredActivity(now);
        setInactivityWarningOpen(false);
        clearInactivityNotice();
        broadcastSync({ type: "activity", ts: now });
      } else {
        setInactivityWarningOpen(false);
      }
      setUserState(nextUser);
    },
    [broadcastSync, clearInactivityNotice]
  );

  const logout = useCallback(
    async (reason: "manual" | "inactivity" = "manual") => {
      if (loggingOutRef.current) return;
      loggingOutRef.current = true;
      try {
        await api.logout(reason);
      } catch {
        // Session may already be expired/revoked on server; still clear local state.
      } finally {
        clearClientSession(reason);
        broadcastSync({ type: "logout", ts: Date.now(), reason });
        loggingOutRef.current = false;
      }
    },
    [broadcastSync, clearClientSession]
  );

  const refreshUser = useCallback(async () => {
    try {
      const res = await api.me({ touch: false });
      if (res.idle_timeout_minutes && res.idle_timeout_minutes > 0) {
        setIdleTimeoutMs(res.idle_timeout_minutes * 60 * 1000);
      }
      const now = Date.now();
      const stored = readStoredActivity();
      lastActivityRef.current = stored > 0 ? Math.min(now, stored) : now;
      if (stored <= 0) {
        writeStoredActivity(now);
      }
      setUserState(res.user);
    } catch {
      setUserState(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
  }, [refreshUser]);

  // Intercept any 401 from protected API calls so revoked/expired sessions log out immediately across tabs.
  useEffect(() => {
    setUnauthorizedHandler(() => {
      if (!userRef.current) return;
      clearClientSession("expired");
      broadcastSync({ type: "logout", ts: Date.now(), reason: "expired" });
    });
    return () => setUnauthorizedHandler(null);
  }, [broadcastSync, clearClientSession]);

  // Cross-tab synchronization via BroadcastChannel + localStorage events.
  useEffect(() => {
    const handleSyncMessage = (msg: SyncMessage) => {
      if (!msg || typeof msg.type !== "string") return;
      if (msg.type === "logout") {
        if (userRef.current) {
          clearClientSession(msg.reason);
        }
      } else if (msg.type === "keepalive") {
        if (msg.ts > lastActivityRef.current) {
          lastActivityRef.current = msg.ts;
        }
        setInactivityWarningOpen(false);
      } else if (msg.type === "activity") {
        if (!warningOpenRef.current && msg.ts > lastActivityRef.current) {
          lastActivityRef.current = msg.ts;
        }
      }
    };

    let bc: BroadcastChannel | null = null;
    if (typeof BroadcastChannel !== "undefined") {
      bc = new BroadcastChannel(BROADCAST_CHANNEL_NAME);
      channelRef.current = bc;
      bc.onmessage = (event: MessageEvent<SyncMessage>) => {
        handleSyncMessage(event.data);
      };
    }

    const onStorage = (event: StorageEvent) => {
      if (event.key === AUTH_SYNC_STORAGE_KEY && event.newValue) {
        try {
          handleSyncMessage(JSON.parse(event.newValue) as SyncMessage);
        } catch {
          // Ignore malformed sync payload.
        }
      } else if (event.key === ACTIVITY_STORAGE_KEY && event.newValue) {
        const ts = Number(event.newValue);
        if (Number.isFinite(ts) && !warningOpenRef.current && ts > lastActivityRef.current) {
          lastActivityRef.current = ts;
        }
      }
    };

    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener("storage", onStorage);
      if (bc) {
        bc.close();
        channelRef.current = null;
      }
    };
  }, [clearClientSession]);

  const stayLoggedIn = useCallback(async () => {
    if (stayingLoggedIn) return;
    setStayingLoggedIn(true);
    try {
      const res = await api.keepalive();
      if (res.idle_timeout_minutes > 0) {
        setIdleTimeoutMs(res.idle_timeout_minutes * 60 * 1000);
      }
      const now = Date.now();
      lastActivityRef.current = now;
      writeStoredActivity(now);
      setInactivityWarningOpen(false);
      broadcastSync({ type: "keepalive", ts: now });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        clearClientSession("inactivity");
        broadcastSync({ type: "logout", ts: Date.now(), reason: "inactivity" });
      }
    } finally {
      setStayingLoggedIn(false);
    }
  }, [broadcastSync, clearClientSession, stayingLoggedIn]);

  // Monitor genuine user activity, countdown warning/expiration, and verify session when tab wakes up.
  useEffect(() => {
    if (!user) return;

    let lastThrottleAt = 0;
    const recordActivity = () => {
      // Once the 1-minute warning modal is visible, require clicking "Stay Logged In".
      if (warningOpenRef.current) return;
      const now = Date.now();
      if (now - lastThrottleAt < ACTIVITY_THROTTLE_MS) return;
      lastThrottleAt = now;
      lastActivityRef.current = now;
      writeStoredActivity(now);
      broadcastSync({ type: "activity", ts: now });
    };

    const activityEvents: Array<keyof WindowEventMap> = [
      "mousemove",
      "mousedown",
      "keydown",
      "scroll",
      "touchstart",
      "click",
    ];
    for (const evt of activityEvents) {
      window.addEventListener(evt, recordActivity, { passive: true });
    }

    const evaluateInactivity = () => {
      if (!userRef.current || loggingOutRef.current) return;
      const effectiveLast = Math.max(lastActivityRef.current, readStoredActivity());
      lastActivityRef.current = effectiveLast;
      const remainingMs = idleTimeoutMsRef.current - (Date.now() - effectiveLast);

      if (remainingMs <= 0) {
        void logout("inactivity");
        return;
      }

      if (remainingMs <= WARNING_LEAD_MS) {
        setInactivityWarningOpen(true);
        setSecondsRemaining(Math.max(1, Math.ceil(remainingMs / 1000)));
      } else if (warningOpenRef.current) {
        setInactivityWarningOpen(false);
      }
    };

    const verifyActiveSessionOnResume = async () => {
      if (!userRef.current || loggingOutRef.current) return;
      if (document.visibilityState !== "visible") return;

      const effectiveLast = Math.max(lastActivityRef.current, readStoredActivity());
      if (Date.now() - effectiveLast >= idleTimeoutMsRef.current) {
        await logout("inactivity");
        return;
      }

      const now = Date.now();
      if (now - lastVisibilityCheckRef.current < VISIBILITY_CHECK_THROTTLE_MS) return;
      lastVisibilityCheckRef.current = now;

      try {
        // Passive backend check (?touch=false) verifies session validity without bumping last_seen_at.
        await api.me({ touch: false });
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          clearClientSession("expired");
          broadcastSync({ type: "logout", ts: Date.now(), reason: "expired" });
        }
      }
    };

    evaluateInactivity();
    const intervalId = window.setInterval(evaluateInactivity, 1000);
    const onVisibilityOrFocus = () => {
      evaluateInactivity();
      void verifyActiveSessionOnResume();
    };
    document.addEventListener("visibilitychange", onVisibilityOrFocus);
    window.addEventListener("focus", onVisibilityOrFocus);

    return () => {
      window.clearInterval(intervalId);
      for (const evt of activityEvents) {
        window.removeEventListener(evt, recordActivity);
      }
      document.removeEventListener("visibilitychange", onVisibilityOrFocus);
      window.removeEventListener("focus", onVisibilityOrFocus);
    };
  }, [broadcastSync, clearClientSession, logout, user]);

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        refreshUser,
        setUser,
        logout,
        inactivityNotice,
        clearInactivityNotice,
        inactivityWarningOpen,
        secondsRemaining,
        stayingLoggedIn,
        stayLoggedIn,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
