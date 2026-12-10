import { useCallback, useEffect, useState } from "react";
import {
  BrowserRouter,
  Navigate,
  Outlet,
  Route,
  Routes,
} from "react-router-dom";
import Navbar from "./Componets/Navbar.jsx";
import { adminApi, api } from "./api.js";
import { initializeAuth, signOut } from "./auth.js";
import { ToastProvider, useToast } from "./context/ToastContext.jsx";
import Auth from "./Pages/Auth.jsx";
import Dashboard from "./Pages/DashBoard.jsx";
import History from "./Pages/History.jsx";
import MyFiles from "./Pages/Myfiles.jsx";
import Verify from "./Pages/Verify.jsx";
import SuperAdmin from "./Pages/SuperAdmin.jsx";
import Recover from "./Pages/Recover.jsx";
import { AppSkeleton } from "./components/Skeleton.jsx";
import AdminDashboard from "./Pages/AdminDashboard.jsx";

function AppLayout({ user, onSignOut, signingOut }) {
  const toast = useToast();
  const [alertCount, setAlertCount] = useState(0);
  const [alertError, setAlertError] = useState("");
  const [monitoringVersion, setMonitoringVersion] = useState(0);
  const [monitoringStatus, setMonitoringStatus] = useState("connecting");
  const [monitoringError, setMonitoringError] = useState("");

  const refreshAlerts = useCallback(async () => {
    if (user?.role === "admin" || user?.role === "superadmin") {
      const { total } = await adminApi.get("/alerts?limit=1&status=open");
      setAlertCount(total);
      setAlertError("");
      return;
    }
    const logs = await api.getHistory();
    setAlertCount(logs.filter((log) => !log.reviewed &&
      (log.result === "modified" || ["malicious", "harmful"].includes(log.securityStatus))).length);
    setAlertError("");
  }, [user?.role]);

  useEffect(() => {
    refreshAlerts().catch((error) => {
      setAlertError(error instanceof Error ? error.message : "Could not load alerts.");
    });
  }, [refreshAlerts]);

  const handleMonitoringEvent = useCallback((event) => {
    setMonitoringVersion((version) => version + 1);
    if (event.severity === "high" || event.severity === "warning") {
      const eventName = event.event.replaceAll(".", " ");
      const message = event.details?.fileName
        ? `${event.details.fileName}: ${eventName}`
        : `Security activity: ${eventName}`;
      toast(message, event.severity === "high" ? "error" : "warning");
    }
    refreshAlerts().catch((error) => {
      setAlertError(error instanceof Error ? error.message : "Could not refresh alerts.");
    });
  }, [refreshAlerts, toast]);

  const handleMonitoringStatus = useCallback((status, message) => {
    setMonitoringStatus(status);
    setMonitoringError(message);
  }, []);

  useEffect(() => {
    const connection = api.subscribeToMonitoring(handleMonitoringEvent, handleMonitoringStatus);
    return () => connection.abort();
  }, [user?.id, handleMonitoringEvent, handleMonitoringStatus]);

  return (
    <div className="app-shell">
      <Navbar alertCount={alertCount} user={user} onSignOut={onSignOut} signingOut={signingOut} />
      <main className="app-main">
        {alertError && <p role="alert" className="mb-4 text-bad">{alertError}</p>}
        <p className={`monitoring-status monitoring-${monitoringStatus}`} role="status" title={monitoringError || undefined}>
          Live monitoring: {monitoringStatus === "connected" ? "Connected"
            : monitoringStatus === "reconnecting" ? "Reconnecting"
              : monitoringStatus === "error" ? "Unavailable" : "Connecting"}
        </p>
        <Outlet context={{ refreshAlerts, monitoringVersion }} />
      </main>
    </div>
  );
}

function AppRoutes({ user, onAuthenticate, onSignOut, signingOut }) {
  return (
    <Routes>
      <Route
        path="/login"
        element={user ? <Navigate to="/" replace /> : <Auth mode="login" onSuccess={onAuthenticate} />}
      />
      <Route
        path="/register"
        element={user ? <Navigate to="/" replace /> : <Auth mode="register" onSuccess={onAuthenticate} />}
      />
      <Route path="/forgot-password" element={user ? <Navigate to="/" replace /> : <Recover mode="forgot" />} />
      <Route path="/reset-password" element={user ? <Navigate to="/" replace /> : <Recover mode="reset" />} />
      <Route
        element={user ? <AppLayout user={user} onSignOut={onSignOut} signingOut={signingOut} /> : <Navigate to="/login" replace />}
      >
        <Route index element={user?.role === "superadmin" ? <Navigate to="/superadmin" replace /> : user?.role === "admin" ? <Navigate to="/admin" replace /> : <Dashboard />} />
        <Route path="files" element={<MyFiles />} />
        <Route path="verify" element={<Verify />} />
        <Route path="history" element={<History />} />
        <Route path="admin" element={user?.role === "admin" ? <AdminDashboard user={user} onUserUpdated={onAuthenticate} /> : user?.role === "superadmin" ? <Navigate to="/superadmin" replace /> : <Navigate to="/" replace />} />
        <Route path="superadmin" element={user?.role === "superadmin" ? <SuperAdmin /> : <Navigate to="/" replace />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

function AppContent() {
  const toast = useToast();
  const [user, setUser] = useState(null);
  const [authReady, setAuthReady] = useState(false);
  const [authError, setAuthError] = useState("");
  const [signingOut, setSigningOut] = useState(false);

  useEffect(() => {
    initializeAuth()
      .then((savedUser) => {
        setUser(savedUser);
        setAuthReady(true);
      })
      .catch((error) => {
        setAuthError(error instanceof Error ? error.message : "Could not initialize FileGuard.");
        setAuthReady(true);
      });
  }, []);

  const handleSignOut = async () => {
    if (signingOut) return;
    setSigningOut(true);
    let signOutError;
    const animationDuration = window.matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 800;

    try {
      await Promise.all([
        signOut().catch((error) => {
          signOutError = error;
        }),
        new Promise((resolve) => window.setTimeout(resolve, animationDuration)),
      ]);
    } catch (error) {
      signOutError = error;
    } finally {
      if (signOutError) {
        toast(signOutError instanceof Error ? signOutError.message : "Could not revoke the server session.");
      }
      setUser(null);
      setSigningOut(false);
    }
  };

  return (
    <BrowserRouter>
      {!authReady ? (
        <AppSkeleton />
      ) : authError ? (
        <p className="startup-error" role="alert">{authError}</p>
      ) : (
        <>
          <AppRoutes user={user} onAuthenticate={setUser} onSignOut={handleSignOut} signingOut={signingOut} />
          {signingOut && (
            <div className="signout-overlay" role="status" aria-live="polite" aria-label="Signing out">
              <div className="signout-card">
                <div className="signout-icon" aria-hidden="true">
                  <span className="signout-door" />
                  <span className="signout-arrow">→</span>
                </div>
                <strong>Signing out…</strong>
                <span>Securing your session</span>
              </div>
            </div>
          )}
        </>
      )}
    </BrowserRouter>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <AppContent />
    </ToastProvider>
  );
}
