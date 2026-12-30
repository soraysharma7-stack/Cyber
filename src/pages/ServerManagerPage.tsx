import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, KeyValues, Metric, Panel, StatusBadge } from "../components/ui";
import type { FleetSummary, ServerGroup, ServerItem } from "../types/platform";

export function ServerManagerPage({
  mode,
  liveTick,
  onNotice,
}: {
  mode: "servers" | "groups" | "agents";
  liveTick: number;
  onNotice: (msg: string) => void;
}) {
  const [summary, setSummary] = useState<FleetSummary | null>(null);
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [groups, setGroups] = useState<ServerGroup[]>([]);
  const [agents, setAgents] = useState<any[]>([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sort, setSort] = useState("created_desc");
  const [selectedServer, setSelectedServer] = useState<any | null>(null);
  const [showWizard, setShowWizard] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Add server wizard state
  const [step, setStep] = useState(1);
  const [deployType, setDeployType] = useState("linux_server");
  const [srvName, setSrvName] = useState("");
  const [srvHost, setSrvHost] = useState("");
  const [srvEnv, setSrvEnv] = useState("production");
  const [srvOs, setSrvOs] = useState("linux");
  const [srvGroup, setSrvGroup] = useState("");
  const [enrollment, setEnrollment] = useState<any | null>(null);
  const [checkResult, setCheckResult] = useState<any | null>(null);

  // New group state
  const [newGroupName, setNewGroupName] = useState("");
  const [newGroupEnv, setNewGroupEnv] = useState("production");

  const loadAll = useCallback(async () => {
    try {
      const [sumRes, srvRes, grpRes, agtRes] = await Promise.all([
        apiRequest<FleetSummary>("/api/v1/servers/summary"),
        apiRequest<{ items: ServerItem[] }>(`/api/v1/servers?search=${encodeURIComponent(search)}&status=${encodeURIComponent(statusFilter)}&sort=${sort}`),
        apiRequest<{ items: ServerGroup[] }>("/api/v1/servers/groups"),
        apiRequest<{ items: any[] }>("/api/v1/agents"),
      ]);
      setSummary(sumRes);
      setServers(srvRes.items);
      setGroups(grpRes.items);
      setAgents(agtRes.items);
      setError(null);
    } catch (err: any) {
      setError(err.message);
    }
  }, [search, statusFilter, sort]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, liveTick]);

  async function inspectServer(id: string) {
    try {
      const [detail, health, act] = await Promise.all([
        apiRequest(`/api/v1/servers/${id}`),
        apiRequest(`/api/v1/servers/${id}/health`),
        apiRequest(`/api/v1/servers/${id}/activity`),
      ]);
      setSelectedServer({ ...detail, health, activity: act.items });
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function revokeServer(id: string) {
    try {
      await apiRequest(`/api/v1/servers/${id}/revoke`, { method: "POST" });
      onNotice("Server and connector credentials revoked.");
      setSelectedServer(null);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function createEnrollment() {
    setError(null);
    try {
      const res = await apiRequest("/api/v1/enrollment/create", {
        method: "POST",
        body: JSON.stringify({
          name: srvName,
          hostname: srvHost,
          environment: srvEnv,
          operating_system: srvOs,
          deployment_type: deployType,
          group_id: srvGroup || null,
        }),
      });
      setEnrollment(res);
      setStep(3);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function verifyEnrollmentConnection() {
    if (!enrollment) return;
    try {
      const st = await apiRequest(`/api/v1/enrollment/status?server_id=${enrollment.server_id}`);
      const srv = await apiRequest<ServerItem>(`/api/v1/servers/${enrollment.server_id}`);
      setCheckResult({ enrollment: st.items?.[0], server: srv });
      if (srv.connection_status === "Connected") setStep(6);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function addGroup(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/servers/groups", {
        method: "POST",
        body: JSON.stringify({ name: newGroupName, environment: newGroupEnv }),
      });
      setNewGroupName("");
      onNotice("Server group created.");
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function rotateAgent(id: string) {
    try {
      const res = await apiRequest(`/api/v1/agents/${id}/rotate-credentials`, { method: "POST" });
      onNotice(`Credentials rotated. New certificate serial: ${res.certificate_serial}`);
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  async function revokeAgent(id: string) {
    try {
      await apiRequest(`/api/v1/agents/${id}/revoke`, { method: "POST" });
      onNotice("Connector agent revoked.");
      await loadAll();
    } catch (err: any) {
      setError(err.message);
    }
  }

  if (mode === "groups") {
    return (
      <>
        {error && <InlineError message={error} />}
        <Panel title="Create Server Group" subtitle="Organize authorized systems across environments">
          <form className="toolbar" onSubmit={addGroup}>
            <input required value={newGroupName} onChange={(e) => setNewGroupName(e.target.value)} placeholder="Group name (e.g. EU-Production)" />
            <select value={newGroupEnv} onChange={(e) => setNewGroupEnv(e.target.value)}>
              <option value="production">Production</option>
              <option value="development">Development</option>
              <option value="testing">Testing</option>
              <option value="cloud">Cloud</option>
              <option value="internal">Internal</option>
            </select>
            <button className="btn btn-primary" type="submit">Add Group</button>
          </form>
        </Panel>
        <Panel title="Server Groups">
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Environment</th><th>Description</th><th>Servers</th></tr></thead>
              <tbody>
                {groups.map((g) => (
                  <tr key={g.id}>
                    <td><strong>{g.name}</strong></td>
                    <td><StatusBadge value={g.environment} /></td>
                    <td className="muted">{g.description || "—"}</td>
                    <td>{g.server_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      </>
    );
  }

  if (mode === "agents") {
    return (
      <>
        {error && <InlineError message={error} />}
        <Panel title="Connector Agent Management" subtitle="Device identities, X.509 certificates, credential rotation, and revocation">
          {agents.length === 0 ? (
            <EmptyState text="No connectors enrolled yet. Use Server Manager → Add Server to generate a single-use enrollment token." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Agent ID</th><th>Server</th><th>Version</th><th>Status</th><th>Queue</th><th>Cert Serial</th><th>Expires</th><th>Actions</th></tr></thead>
                <tbody>
                  {agents.map((a) => (
                    <tr key={a.id}>
                      <td><code>{a.id}</code></td>
                      <td>{a.server_name || a.server_id}</td>
                      <td>{a.version}</td>
                      <td><StatusBadge value={a.status} /></td>
                      <td>{a.queue_depth}</td>
                      <td><code>{a.certificate_serial?.slice(0, 12) || "—"}</code></td>
                      <td className="muted">{formatTime(a.certificate_expires_at)}</td>
                      <td>
                        <div className="btn-row">
                          <button className="btn btn-sm" disabled={Boolean(a.revoked_at)} onClick={() => rotateAgent(a.id)}>Rotate</button>
                          <button className="btn btn-sm btn-danger" disabled={Boolean(a.revoked_at)} onClick={() => revokeAgent(a.id)}>Revoke</button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </>
    );
  }

  return (
    <>
      {error && <InlineError message={error} />}

      {summary && (
        <section className="metrics-grid">
          <Metric label="Total Registered" value={`${summary.total_servers} / ${summary.server_limit}`} foot="Org capacity" />
          <Metric label="Connected" value={summary.connected} foot={`${summary.active_connectors} active connectors`} tone={summary.connected > 0 ? "green" : "default"} />
          <Metric label="Disconnected" value={summary.disconnected} foot={`${summary.degraded} degraded`} tone={summary.disconnected > 0 ? "red" : "default"} />
          <Metric label="Warnings / Critical" value={`${summary.warnings} / ${summary.critical}`} foot="Health intelligence" tone={summary.critical > 0 ? "red" : summary.warnings > 0 ? "amber" : "default"} />
          <Metric label="Awaiting Enrollment" value={summary.awaiting_enrollment} foot="Pending connector handshake" />
          <Metric label="Events Received" value={summary.total_events_received} foot="Authenticated telemetry" tone="cyan" />
        </section>
      )}

      {showWizard && (
        <Panel
          title="Add Server — Secure Connector Enrollment Wizard"
          subtitle="Outbound HTTPS/TLS only · single-use expiring token · zero remote shell access"
          action={<button className="btn btn-sm" onClick={() => { setShowWizard(false); setStep(1); setEnrollment(null); setCheckResult(null); }}>Close</button>}
        >
          <div className="wizard-steps">
            {["1. Deployment", "2. Server Info", "3. Enrollment Token", "4. Install Connector", "5. Verify Connection", "6. Confirmed"].map((label, idx) => (
              <span key={label} className={`wizard-step ${step === idx + 1 ? "active" : step > idx + 1 ? "done" : ""}`}>{label}</span>
            ))}
          </div>

          {step === 1 && (
            <div className="form-stack">
              <div className="card-grid">
                {[
                  ["linux_server", "Existing Linux Server", "Ubuntu, Debian, RHEL via systemd/venv"],
                  ["windows_server", "Existing Windows Server", "Windows Server / workstation via PowerShell"],
                  ["cloud_environment", "Authorized Cloud Environment", "Cloud workload or collector node"],
                  ["on_prem_collector", "On-Premises Collector", "Internal private network relay"],
                  ["froge_deployment", "Another FROGÉ Deployment", "Federated deployment registration"],
                ].map(([val, title, desc]) => (
                  <button
                    type="button"
                    key={val}
                    className="info-card"
                    style={{ textAlign: "left", cursor: "pointer", borderColor: deployType === val ? "var(--accent)" : undefined }}
                    onClick={() => { setDeployType(val); setSrvOs(val.includes("windows") ? "windows" : "linux"); }}
                  >
                    <strong>{title}</strong>
                    <span className="muted">{desc}</span>
                  </button>
                ))}
              </div>
              <div className="btn-row"><button className="btn btn-primary" onClick={() => setStep(2)}>Next: Server Information</button></div>
            </div>
          )}

          {step === 2 && (
            <div className="form-stack">
              <div className="form-grid">
                <label>Server display name *<input value={srvName} onChange={(e) => setSrvName(e.target.value)} placeholder="prod-web-01" /></label>
                <label>Hostname (optional)<input value={srvHost} onChange={(e) => setSrvHost(e.target.value)} placeholder="web-01.corp.local" /></label>
                <label>Environment
                  <select value={srvEnv} onChange={(e) => setSrvEnv(e.target.value)}>
                    <option value="production">Production</option>
                    <option value="development">Development</option>
                    <option value="testing">Testing</option>
                    <option value="cloud">Cloud</option>
                    <option value="internal">Internal</option>
                  </select>
                </label>
                <label>Operating System
                  <select value={srvOs} onChange={(e) => setSrvOs(e.target.value)}>
                    <option value="linux">Linux</option>
                    <option value="windows">Windows</option>
                    <option value="cloud">Cloud / Container</option>
                  </select>
                </label>
                <label>Server Group
                  <select value={srvGroup} onChange={(e) => setSrvGroup(e.target.value)}>
                    <option value="">Unassigned</option>
                    {groups.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                </label>
              </div>
              <div className="btn-row">
                <button className="btn" onClick={() => setStep(1)}>Back</button>
                <button className="btn btn-primary" disabled={srvName.trim().length < 2} onClick={createEnrollment}>Generate Single-Use Enrollment Token</button>
              </div>
            </div>
          )}

          {step === 3 && enrollment && (
            <div className="form-stack">
              <KeyValues rows={[
                ["Server ID", enrollment.server_id],
                ["Organization ID", enrollment.organization_id],
                ["Backend URL", enrollment.backend_url],
                ["Token Expires At", formatTime(enrollment.expires_at)],
              ]} />
              <div className="code-block">SINGLE-USE ENROLLMENT TOKEN (shown once — never stored in plaintext):{"\n"}{enrollment.enrollment_token}</div>
              <div className="btn-row"><button className="btn btn-primary" onClick={() => setStep(4)}>Next: Terminal Install Instructions</button></div>
            </div>
          )}

          {step === 4 && enrollment && (
            <div className="form-stack">
              <p className="muted">Install the connector cleanly from your terminal (no unverified curl|sh piping):</p>
              <div className="code-block">{`# 1. Clone connector source\ngit clone https://github.com/soraysharma7-stack/Cyber.git\ncd Cyber/froge-cyber-connector\n\n# 2. Configure config.yaml\nbackend_url: "${enrollment.backend_url}"\norganization_id: "${enrollment.organization_id}"\nverify_tls: true\n\n# 3. Install & enroll\n${srvOs === "windows" ? ".\\packaging\\windows\\install.ps1\n.\\.venv\\Scripts\\python.exe -m src.main enroll --config config.yaml --token " + enrollment.enrollment_token + "\n.\\.venv\\Scripts\\python.exe -m src.main run --config config.yaml" : "python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt\npython -m src.main enroll --config config.yaml --token " + enrollment.enrollment_token + "\npython -m src.main run --config config.yaml"}`}</div>
              <div className="btn-row">
                <button className="btn" onClick={() => setStep(3)}>Back</button>
                <button className="btn btn-primary" onClick={() => setStep(5)}>Next: Test Connection</button>
              </div>
            </div>
          )}

          {step === 5 && enrollment && (
            <div className="form-stack">
              <p className="muted">A server is only marked <strong>Connected</strong> after authenticated enrollment AND a live heartbeat.</p>
              <div className="btn-row">
                <button className="btn btn-primary" onClick={verifyEnrollmentConnection}>Check Backend Verification Status</button>
              </div>
              {checkResult && (
                <KeyValues rows={[
                  ["Enrollment Token State", checkResult.enrollment?.state || "unknown"],
                  ["Server Connection Status", checkResult.server?.connection_status || "unknown"],
                  ["Connector Version", checkResult.server?.connector_version || "Not yet enrolled"],
                  ["Last Heartbeat", formatTime(checkResult.server?.last_heartbeat_at)],
                ]} />
              )}
            </div>
          )}

          {step === 6 && checkResult && (
            <div className="form-stack">
              <div className="notice-banner">Server verified Connected via authenticated heartbeat!</div>
              <KeyValues rows={[
                ["Server ID", checkResult.server.id],
                ["Connection Status", checkResult.server.connection_status],
                ["Health Status", checkResult.server.health_status],
                ["Connector Version", checkResult.server.connector_version || "1.0.0"],
              ]} />
            </div>
          )}
        </Panel>
      )}

      <Panel
        title="Connected Server Fleet"
        subtitle="Real connection states verified strictly by authenticated heartbeat"
        action={<button className="btn btn-primary" onClick={() => { setShowWizard(true); setStep(1); }}>+ Add Server</button>}
      >
        <div className="toolbar">
          <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search name, hostname, ID…" />
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="Connected">Connected</option>
            <option value="Awaiting Enrollment">Awaiting Enrollment</option>
            <option value="Connecting">Connecting</option>
            <option value="Degraded">Degraded</option>
            <option value="Disconnected">Disconnected</option>
            <option value="Revoked">Revoked</option>
          </select>
          <select value={sort} onChange={(e) => setSort(e.target.value)}>
            <option value="created_desc">Newest first</option>
            <option value="name_asc">Name A–Z</option>
            <option value="heartbeat_desc">Latest heartbeat</option>
            <option value="events_desc">Most events</option>
          </select>
        </div>

        {servers.length === 0 ? (
          <EmptyState text="No servers registered yet. Click '+ Add Server' to start the secure enrollment wizard." />
        ) : (
          <div className="card-grid">
            {servers.map((s) => (
              <div className="info-card" key={s.id}>
                <div className="info-card-head">
                  <div>
                    <strong>{s.name}</strong>
                    <div className="muted"><code>{s.id}</code></div>
                  </div>
                  <StatusBadge value={s.connection_status} />
                </div>
                <div className="muted">{s.environment} · {s.operating_system} · {s.group_name || "No group"}</div>
                <div className="btn-row">
                  <StatusBadge value={s.health_status} />
                  <span className="muted">Connector: {s.connector_version || "none"}</span>
                  <span className="muted">Events: {s.events_received}</span>
                </div>
                <div className="muted">Last heartbeat: {formatTime(s.last_heartbeat_at)}</div>
                <div className="btn-row">
                  <button className="btn btn-sm" onClick={() => inspectServer(s.id)}>Details & History</button>
                  <button className="btn btn-sm btn-danger" disabled={s.connection_status === "Revoked"} onClick={() => revokeServer(s.id)}>Revoke</button>
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {selectedServer && (
        <Panel
          title={`Server Detail: ${selectedServer.name}`}
          subtitle={selectedServer.id}
          action={<button className="btn btn-sm" onClick={() => setSelectedServer(null)}>Close</button>}
        >
          <KeyValues rows={[
            ["Connection Status", selectedServer.connection_status],
            ["Health Status", selectedServer.health_status],
            ["OS / Version", selectedServer.os_version || selectedServer.operating_system],
            ["Agent ID", selectedServer.agent_id || "Not enrolled"],
            ["Connector Version", selectedServer.connector_version || "—"],
            ["Events Received", String(selectedServer.events_received)],
            ["Last Heartbeat", formatTime(selectedServer.last_heartbeat_at)],
            ["Last Sync", formatTime(selectedServer.last_sync_at)],
          ]} />
          <h3>Activity History</h3>
          {selectedServer.activity?.length ? (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Type</th><th>Severity</th><th>Message</th><th>Time</th></tr></thead>
                <tbody>
                  {selectedServer.activity.map((a: any) => (
                    <tr key={a.id}><td>{a.event_type}</td><td><StatusBadge value={a.severity} /></td><td>{a.message}</td><td className="muted">{formatTime(a.created_at)}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <EmptyState text="No activity recorded." />}
        </Panel>
      )}
    </>
  );
}
