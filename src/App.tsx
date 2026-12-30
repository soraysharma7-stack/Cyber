import { useCallback, useEffect, useState } from "react";
import { apiRequest, clearTokens, getAccessToken, openLiveSocket } from "./api/client";
import { AuthScreen } from "./components/AuthScreen";
import { DashboardPage } from "./pages/DashboardPage";
import { ServerManagerPage } from "./pages/ServerManagerPage";
import { AlertsPage, AssetsPage, DetectionRulesPage, IncidentsPage, ReportsPage } from "./pages/SecurityOpsPages";
import { DeploymentCenterPage, DiagnosticsPage, InfrastructureMapPage } from "./pages/InfrastructurePages";
import { AIAgentsPage, AIAnalystPage, AIProvidersPage, AIUsagePage } from "./pages/AIPages";
import { ApprovalsPage, PolicyManagementPage, ResponseCenterPage } from "./pages/ControlPages";
import { IntegrationsPage } from "./pages/IntegrationsPages";
import { PrivacyPages } from "./pages/PrivacyPages";
import { GovernancePages } from "./pages/GovernancePages";
import { SystemPages } from "./pages/SystemPages";
import type { AuthSession, NavPageId } from "./types/platform";

const NAV_GROUPS: { label: string; items: { id: NavPageId; icon: string }[] }[] = [
  { label: "OVERVIEW", items: [{ id: "Security Dashboard", icon: "◈" }] },
  {
    label: "SECURITY OPERATIONS",
    items: [
      { id: "Alerts", icon: "!" },
      { id: "Incidents", icon: "△" },
      { id: "Assets", icon: "▣" },
      { id: "Detection Rules", icon: "≡" },
      { id: "Reports", icon: "▤" },
    ],
  },
  {
    label: "INFRASTRUCTURE",
    items: [
      { id: "Server Manager", icon: "⬡" },
      { id: "Server Groups", icon: "▤" },
      { id: "Agent Management", icon: "◎" },
      { id: "Connection Diagnostics", icon: "⌘" },
      { id: "Infrastructure Map", icon: "◇" },
      { id: "Deployment Center", icon: "↑" },
    ],
  },
  {
    label: "AI",
    items: [
      { id: "AI Analyst", icon: "◉" },
      { id: "AI Agent Management", icon: "✳" },
      { id: "AI Provider Settings", icon: "⚙" },
      { id: "AI Usage", icon: "▦" },
    ],
  },
  {
    label: "CONTROL",
    items: [
      { id: "Approval Center", icon: "✓" },
      { id: "Response Center", icon: "→" },
      { id: "Policy Management", icon: "◫" },
    ],
  },
  {
    label: "INTEGRATIONS",
    items: [
      { id: "Integration Marketplace", icon: "＋" },
      { id: "Connected Integrations", icon: "⇄" },
      { id: "Webhook Management", icon: "⌁" },
    ],
  },
  {
    label: "PRIVACY",
    items: [
      { id: "Redaction Policies", icon: "◈" },
      { id: "Data Transfer Controls", icon: "⊘" },
      { id: "Retention", icon: "◷" },
    ],
  },
  {
    label: "GOVERNANCE",
    items: [
      { id: "Audit Logs", icon: "≡" },
      { id: "Team", icon: "◎" },
      { id: "Roles", icon: "⬡" },
      { id: "Organization Settings", icon: "⚙" },
    ],
  },
  {
    label: "SYSTEM",
    items: [
      { id: "System Health", icon: "●" },
      { id: "Update Center", icon: "↻" },
      { id: "Backup and Recovery", icon: "▣" },
      { id: "Tool Library", icon: "▦" },
      { id: "General Settings", icon: "⚙" },
    ],
  },
];

function App() {
  const [session, setSession] = useState<AuthSession | null>(null);
  const [checking, setChecking] = useState(true);
  const [page, setPage] = useState<NavPageId>("Security Dashboard");
  const [collapsed, setCollapsed] = useState(false);
  const [liveConnected, setLiveConnected] = useState(false);
  const [liveTick, setLiveTick] = useState(0);
  const [notice, setNotice] = useState<string | null>(null);

  const loadSession = useCallback(async () => {
    try {
      const me = await apiRequest<AuthSession>("/api/v1/auth/me");
      setSession(me);
    } catch {
      setSession(null);
    } finally {
      setChecking(false);
    }
  }, []);

  useEffect(() => {
    void loadSession();
  }, [loadSession]);

  useEffect(() => {
    if (!session || !getAccessToken()) return;
    setLiveConnected(true);
    const close = openLiveSocket(() => {
      setLiveTick((t) => t + 1);
    });
    return () => {
      setLiveConnected(false);
      close();
    };
  }, [session]);

  async function logout() {
    try { await apiRequest("/api/v1/auth/logout", { method: "POST" }); } catch { /* ignore */ }
    clearTokens();
    setSession(null);
  }

  function showNotice(msg: string) {
    setNotice(msg);
    window.setTimeout(() => setNotice((cur) => (cur === msg ? null : cur)), 6000);
  }

  if (checking) {
    return <div className="auth-shell"><div className="muted">Connecting to FROGÉ Cyber backend…</div></div>;
  }

  if (!session) {
    return <AuthScreen onAuthenticated={() => void loadSession()} />;
  }

  const groupLabel = NAV_GROUPS.find((g) => g.items.some((i) => i.id === page))?.label || "CONSOLE";

  return (
    <div className="app-shell">
      <aside className={`sidebar ${collapsed ? "collapsed" : ""}`}>
        <div className="brand-row">
          <div className="brand">
            <div className="brand-mark">F</div>
            <div className="brand-text">
              <div className="brand-name">FROGÉ CYBER</div>
              <div className="brand-subtitle">ENTERPRISE SOC v1.0</div>
            </div>
          </div>
          <button className="icon-btn" onClick={() => setCollapsed((c) => !c)} title="Toggle sidebar">
            {collapsed ? "»" : "«"}
          </button>
        </div>
        <nav className="nav-scroll">
          {NAV_GROUPS.map((g) => (
            <div className="nav-group" key={g.label}>
              <div className="nav-group-label">{g.label}</div>
              {g.items.map((item) => (
                <button
                  key={item.id}
                  className={`nav-item ${page === item.id ? "active" : ""}`}
                  onClick={() => setPage(item.id)}
                  title={item.id}
                >
                  <span className="nav-icon">{item.icon}</span>
                  <span className="nav-label">{item.id}</span>
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          Human-controlled AI cybersecurity<br />Terminal-installed Web Console
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <span>{groupLabel}</span>
            <span>/</span>
            <strong>{page}</strong>
          </div>
          <div className="topbar-right">
            <span className={`live-pill ${liveConnected ? "online" : ""}`}>
              <span className="dot" />
              {liveConnected ? "Live WS" : "Polling"}
            </span>
            <span className="org-chip">{session.organization.name} · {session.role.name}</span>
            <button className="btn btn-sm" onClick={() => setLiveTick((t) => t + 1)}>↻ Refresh</button>
            <button className="btn btn-sm" onClick={logout}>Sign Out</button>
          </div>
        </header>

        <main className="page-content">
          <div className="page-header">
            <div>
              <h1>{page}</h1>
              <p>Authenticated organization scope: <strong>{session.organization.name}</strong> ({session.organization.id})</p>
            </div>
          </div>

          {notice && (
            <div className="notice-banner">
              <span>{notice}</span>
              <button className="btn btn-sm" onClick={() => setNotice(null)}>Dismiss</button>
            </div>
          )}

          {page === "Security Dashboard" && <DashboardPage onNavigate={setPage} liveTick={liveTick} />}
          {page === "Alerts" && <AlertsPage liveTick={liveTick} onNotice={showNotice} />}
          {page === "Incidents" && <IncidentsPage liveTick={liveTick} onNotice={showNotice} />}
          {page === "Assets" && <AssetsPage onNotice={showNotice} />}
          {page === "Detection Rules" && <DetectionRulesPage onNotice={showNotice} />}
          {page === "Reports" && <ReportsPage onNotice={showNotice} />}
          {page === "Server Manager" && <ServerManagerPage mode="servers" liveTick={liveTick} onNotice={showNotice} />}
          {page === "Server Groups" && <ServerManagerPage mode="groups" liveTick={liveTick} onNotice={showNotice} />}
          {page === "Agent Management" && <ServerManagerPage mode="agents" liveTick={liveTick} onNotice={showNotice} />}
          {page === "Connection Diagnostics" && <DiagnosticsPage />}
          {page === "Infrastructure Map" && <InfrastructureMapPage />}
          {page === "Deployment Center" && <DeploymentCenterPage />}
          {page === "AI Analyst" && <AIAnalystPage onNotice={showNotice} />}
          {page === "AI Agent Management" && <AIAgentsPage />}
          {page === "AI Provider Settings" && <AIProvidersPage onNotice={showNotice} />}
          {page === "AI Usage" && <AIUsagePage />}
          {page === "Approval Center" && <ApprovalsPage liveTick={liveTick} onNotice={showNotice} />}
          {page === "Response Center" && <ResponseCenterPage />}
          {page === "Policy Management" && <PolicyManagementPage onNotice={showNotice} />}
          {page === "Integration Marketplace" && <IntegrationsPage mode="marketplace" onNotice={showNotice} />}
          {page === "Connected Integrations" && <IntegrationsPage mode="connected" onNotice={showNotice} />}
          {page === "Webhook Management" && <IntegrationsPage mode="webhooks" onNotice={showNotice} />}
          {page === "Redaction Policies" && <PrivacyPages mode="policies" session={session} onNotice={showNotice} />}
          {page === "Data Transfer Controls" && <PrivacyPages mode="transfer" session={session} onNotice={showNotice} />}
          {page === "Retention" && <PrivacyPages mode="retention" session={session} onNotice={showNotice} />}
          {page === "Audit Logs" && <GovernancePages mode="audit" session={session} onNotice={showNotice} />}
          {page === "Team" && <GovernancePages mode="team" session={session} onNotice={showNotice} />}
          {page === "Roles" && <GovernancePages mode="roles" session={session} onNotice={showNotice} />}
          {page === "Organization Settings" && <GovernancePages mode="org" session={session} onNotice={showNotice} />}
          {page === "System Health" && <SystemPages mode="health" session={session} onNotice={showNotice} />}
          {page === "Update Center" && <SystemPages mode="updates" session={session} onNotice={showNotice} />}
          {page === "Backup and Recovery" && <SystemPages mode="backups" session={session} onNotice={showNotice} />}
          {page === "Tool Library" && <SystemPages mode="tools" session={session} onNotice={showNotice} />}
          {page === "General Settings" && <SystemPages mode="settings" session={session} onNotice={showNotice} />}
        </main>
      </div>
    </div>
  );
}

export default App;
