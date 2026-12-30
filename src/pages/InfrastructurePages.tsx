import { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, InlineError, KeyValues, Panel, StatusBadge } from "../components/ui";

export function DiagnosticsPage() {
  const [checks, setChecks] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  function run() {
    apiRequest<{ checks: any[] }>("/api/v1/diagnostics")
      .then((res) => { setChecks(res.checks); setError(null); })
      .catch((err) => setError(err.message));
  }

  useEffect(() => { run(); }, []);

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Connection Diagnostics" subtitle="Live backend, database, TLS, queue, worker, connector, AI & audit checks" action={<button className="btn btn-primary btn-sm" onClick={run}>Re-run Diagnostics</button>}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Component</th><th>Status</th><th>Detail</th></tr></thead>
            <tbody>
              {checks.map((c) => (
                <tr key={c.check}>
                  <td><strong>{c.check}</strong></td>
                  <td><StatusBadge value={c.status} /></td>
                  <td className="muted">{c.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

export function InfrastructureMapPage() {
  const [map, setMap] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest("/api/v1/infrastructure/map").then(setMap).catch((e) => setError(e.message));
  }, []);

  if (error) return <InlineError message={error} />;
  if (!map) return <EmptyState text="Loading live infrastructure topology…" />;

  const servers: any[] = map.servers || [];
  const integrations: any[] = map.integrations || [];
  const aiList: any[] = map.ai_providers || [];

  const statusColor = (st: string) =>
    st === "Connected" || st === "Configured" ? "#34c77b" : st === "Disconnected" || st === "Revoked" ? "#ef5350" : "#f0a742";

  return (
    <Panel title="Live Infrastructure Connection Map" subtitle="Shows only real configured servers, services, integrations, and AI providers">
      <svg className="infra-svg" viewBox="0 0 920 340">
        {/* Edges from core to servers */}
        {servers.map((s, idx) => {
          const y = 60 + idx * (220 / Math.max(servers.length, 1));
          return <line key={s.id} x1="175" y1="170" x2="400" y2={y} stroke={statusColor(s.connection_status)} strokeWidth="1.5" strokeDasharray={s.connection_status === "Connected" ? undefined : "5 4"} />;
        })}
        {/* Edges from core to integrations */}
        {[...integrations, ...aiList].map((item, idx) => {
          const total = Math.max(integrations.length + aiList.length, 1);
          const y = 60 + idx * (220 / total);
          return <line key={item.id} x1="520" y1="170" x2="730" y2={y} stroke={statusColor(item.status)} strokeWidth="1.5" strokeDasharray={item.status === "Connected" || item.status === "Configured" ? undefined : "5 4"} />;
        })}

        {/* Servers column */}
        {servers.length === 0 ? (
          <text x="95" y="175" fill="#667384" fontSize="12" textAnchor="middle">No enrolled servers</text>
        ) : servers.slice(0, 6).map((s, idx) => {
          const y = 60 + idx * (220 / Math.max(servers.length, 1));
          return (
            <g key={s.id} transform={`translate(25, ${y - 20})`}>
              <rect width="150" height="40" rx="5" fill="#151a20" stroke={statusColor(s.connection_status)} />
              <text x="10" y="17" fill="#e6ebf1" fontSize="11" fontWeight="600">{s.label.slice(0, 18)}</text>
              <text x="10" y="31" fill="#8b97a6" fontSize="10">{s.connection_status}</text>
            </g>
          );
        })}

        {/* Central core */}
        <g transform="translate(400, 110)">
          <rect width="120" height="120" rx="8" fill="#12161b" stroke="#22b8cf" strokeWidth="2" />
          <text x="60" y="42" fill="#22b8cf" fontSize="12" fontWeight="700" textAnchor="middle">FROGÉ CORE</text>
          <text x="60" y="65" fill="#e6ebf1" fontSize="10" textAnchor="middle">FastAPI Backend</text>
          <text x="60" y="83" fill={statusColor(map.core.database.status)} fontSize="10" textAnchor="middle">{map.core.database.label}</text>
          <text x="60" y="101" fill={statusColor(map.core.worker.status)} fontSize="10" textAnchor="middle">Worker: {map.core.worker.status}</text>
        </g>

        {/* Right column: integrations + AI */}
        {[...integrations, ...aiList].length === 0 ? (
          <text x="815" y="175" fill="#667384" fontSize="12" textAnchor="middle">No external providers</text>
        ) : [...integrations, ...aiList].slice(0, 6).map((item, idx) => {
          const total = Math.max(integrations.length + aiList.length, 1);
          const y = 60 + idx * (220 / total);
          return (
            <g key={item.id} transform={`translate(730, ${y - 20})`}>
              <rect width="165" height="40" rx="5" fill="#151a20" stroke={statusColor(item.status)} />
              <text x="10" y="17" fill="#e6ebf1" fontSize="11" fontWeight="600">{item.label.slice(0, 20)}</text>
              <text x="10" y="31" fill="#8b97a6" fontSize="10">{item.status}</text>
            </g>
          );
        })}
      </svg>
    </Panel>
  );
}

export function DeploymentCenterPage() {
  const [info, setInfo] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest("/api/v1/deployment").then(setInfo).catch((e) => setError(e.message));
  }, []);

  if (error) return <InlineError message={error} />;
  if (!info) return <EmptyState text="Loading deployment status…" />;

  return (
    <>
      <Panel title="Deployment Overview" subtitle="Web-first terminal deployment — NO desktop installer required">
        <KeyValues rows={[
          ["Environment", info.app_env],
          ["Version", info.app_version],
          ["Backend URL", info.backend_url],
          ["Database Dialect", info.database_dialect],
          ["Event Queue Backend", info.event_queue_backend],
          ["TLS Configured", info.tls_configured ? "Yes" : "No (Dev HTTP)"],
          ["Redis Configured", info.redis_configured ? "Yes" : "Optional (Not set)"],
          ["Background Worker", info.worker_running ? "Running" : "Stopped"],
        ]} />
      </Panel>

      <Panel title="Terminal Installation (No Installer Required)" subtitle="Install and run FROGÉ Cyber cleanly from GitHub on Linux, macOS, Windows, or Docker">
        <h3>Linux / macOS</h3>
        <pre className="code-block">{info.install_commands.linux_macos}</pre>
        <h3>Windows PowerShell</h3>
        <pre className="code-block">{info.install_commands.windows_powershell}</pre>
        <h3>Production Docker Compose (PostgreSQL + Redis + FastAPI + Worker + Nginx TLS)</h3>
        <pre className="code-block">{info.install_commands.docker_compose}</pre>
        <h3>Customer Server Connector (Linux / Windows)</h3>
        <pre className="code-block">{info.install_commands.connector_linux}</pre>
      </Panel>
    </>
  );
}
