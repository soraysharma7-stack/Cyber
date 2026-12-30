import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, Panel, StatusBadge } from "../components/ui";
import type { AlertItem, IncidentItem } from "../types/platform";

export function AlertsPage({ liveTick, onNotice }: { liveTick: number; onNotice: (m: string) => void }) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [noteDraft, setNoteDraft] = useState<Record<string, string>>({});

  const load = useCallback(async () => {
    try {
      const res = await apiRequest<{ items: AlertItem[] }>(`/api/v1/alerts?status=${encodeURIComponent(filter)}`);
      setAlerts(res.items);
      setError(null);
    } catch (e: any) {
      setError(e.message);
    }
  }, [filter]);

  useEffect(() => { void load(); }, [load, liveTick]);

  async function updateStatus(id: string, status: string) {
    try {
      await apiRequest(`/api/v1/alerts/${id}`, { method: "PATCH", body: JSON.stringify({ status, note: noteDraft[id] || undefined }) });
      setNoteDraft((d) => ({ ...d, [id]: "" }));
      onNotice(`Alert updated to ${status}.`);
      await load();
    } catch (e: any) { setError(e.message); }
  }

  async function promoteToIncident(a: AlertItem) {
    try {
      await apiRequest("/api/v1/incidents", {
        method: "POST",
        body: JSON.stringify({ title: a.title, summary: a.reason, severity: a.severity, alert_ids: [a.id] }),
      });
      onNotice("Incident created and linked to alert.");
      await load();
    } catch (e: any) { setError(e.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel
        title="Alert Center"
        subtitle="Investigate, assign, annotate, escalate, and correlate alerts into incidents"
        action={
          <select value={filter} onChange={(e) => setFilter(e.target.value)}>
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="escalated">Escalated</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False positive</option>
          </select>
        }
      >
        {alerts.length === 0 ? <EmptyState text="No alerts found." /> : (
          <div className="form-stack">
            {alerts.map((a) => (
              <div className="info-card" key={a.id}>
                <div className="info-card-head">
                  <div>
                    <strong>{a.title}</strong>
                    <div className="muted">{a.reason}</div>
                  </div>
                  <div className="btn-row">
                    <StatusBadge value={a.severity} />
                    <StatusBadge value={a.status} />
                  </div>
                </div>
                <div className="muted">Source: {a.source} · {formatTime(a.created_at)} {a.incident_id ? `· Incident: ${a.incident_id}` : ""}</div>
                <div className="toolbar" style={{ marginBottom: 0 }}>
                  <input placeholder="Add analyst note…" value={noteDraft[a.id] || ""} onChange={(e) => setNoteDraft((d) => ({ ...d, [a.id]: e.target.value }))} />
                  <button className="btn btn-sm" onClick={() => updateStatus(a.id, "investigating")}>Investigate</button>
                  <button className="btn btn-sm" onClick={() => updateStatus(a.id, "escalated")}>Escalate</button>
                  <button className="btn btn-sm btn-success" onClick={() => updateStatus(a.id, "resolved")}>Resolve</button>
                  {!a.incident_id && <button className="btn btn-sm btn-primary" onClick={() => promoteToIncident(a)}>Create Incident</button>}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}

export function IncidentsPage({ liveTick, onNotice }: { liveTick: number; onNotice: (m: string) => void }) {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [selected, setSelected] = useState<any | null>(null);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [summary, setSummary] = useState("");
  const [evdName, setEvdName] = useState("");
  const [evdContent, setEvdContent] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await apiRequest<{ items: IncidentItem[] }>("/api/v1/incidents");
      setIncidents(res.items);
      setError(null);
    } catch (e: any) { setError(e.message); }
  }, []);

  useEffect(() => { void load(); }, [load, liveTick]);

  async function createIncident(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/incidents", { method: "POST", body: JSON.stringify({ title, summary, severity }) });
      setTitle(""); setSummary("");
      onNotice("Incident created.");
      await load();
    } catch (e: any) { setError(e.message); }
  }

  async function openDetail(id: string) {
    try {
      setSelected(await apiRequest(`/api/v1/incidents/${id}`));
    } catch (e: any) { setError(e.message); }
  }

  async function addEvidence(e: FormEvent) {
    e.preventDefault();
    if (!selected) return;
    try {
      await apiRequest(`/api/v1/incidents/${selected.id}/evidence`, { method: "POST", body: JSON.stringify({ name: evdName, content: evdContent }) });
      setEvdName(""); setEvdContent("");
      onNotice("Passive SHA-256 hashed evidence attached.");
      await openDetail(selected.id);
    } catch (e: any) { setError(e.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Open New Incident">
        <form className="toolbar" onSubmit={createIncident}>
          <input required value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Incident title" />
          <input value={summary} onChange={(e) => setSummary(e.target.value)} placeholder="Summary" />
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
          </select>
          <button className="btn btn-primary" type="submit">Create Incident</button>
        </form>
      </Panel>

      <Panel title="Incident Center">
        {incidents.length === 0 ? <EmptyState text="No incidents opened yet." /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Incident</th><th>Severity</th><th>Status</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>
                {incidents.map((i) => (
                  <tr key={i.id}>
                    <td><strong>{i.title}</strong><div className="muted">{i.summary}</div></td>
                    <td><StatusBadge value={i.severity} /></td>
                    <td><StatusBadge value={i.status} /></td>
                    <td className="muted">{formatTime(i.created_at)}</td>
                    <td><button className="btn btn-sm" onClick={() => openDetail(i.id)}>Inspect</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selected && (
        <Panel title={`Incident: ${selected.title}`} action={<button className="btn btn-sm" onClick={() => setSelected(null)}>Close</button>}>
          <div className="grid-2">
            <div>
              <h3>Evidence Repository (SHA-256 hashed, non-executable)</h3>
              <form className="form-stack" onSubmit={addEvidence}>
                <input required value={evdName} onChange={(e) => setEvdName(e.target.value)} placeholder="Evidence label" />
                <textarea required rows={3} value={evdContent} onChange={(e) => setEvdContent(e.target.value)} placeholder="Paste log snippet or note…" />
                <button className="btn btn-primary btn-sm" type="submit">Attach Evidence</button>
              </form>
              {selected.evidence?.map((ev: any) => (
                <div key={ev.id} className="muted" style={{ marginTop: 8 }}>
                  <strong>{ev.name}</strong> — <code>{ev.sha256.slice(0, 16)}…</code> ({ev.size_bytes} B)
                </div>
              ))}
            </div>
            <div>
              <h3>Timeline</h3>
              {selected.timeline?.map((t: any, idx: number) => (
                <div key={idx} className="muted" style={{ marginBottom: 6 }}>
                  <code>{formatTime(t.timestamp)}</code> — {t.message}
                </div>
              ))}
            </div>
          </div>
        </Panel>
      )}
    </>
  );
}

export function AssetsPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [assets, setAssets] = useState<any[]>([]);
  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState("application");
  const [criticality, setCriticality] = useState("medium");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: any[] }>("/api/v1/assets").then((r) => setAssets(r.items)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function addAsset(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/assets", { method: "POST", body: JSON.stringify({ name, asset_type: assetType, criticality }) });
      setName("");
      onNotice("Asset registered.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Register Asset">
        <form className="toolbar" onSubmit={addAsset}>
          <input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Asset name" />
          <select value={assetType} onChange={(e) => setAssetType(e.target.value)}>
            <option value="server">Server</option><option value="endpoint">Endpoint</option><option value="application">Application</option>
            <option value="database">Database</option><option value="cloud">Cloud</option><option value="identity">Identity</option>
          </select>
          <select value={criticality} onChange={(e) => setCriticality(e.target.value)}>
            <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
          </select>
          <button className="btn btn-primary" type="submit">Add Asset</button>
        </form>
      </Panel>
      <Panel title="Asset Inventory">
        {assets.length === 0 ? <EmptyState text="No standalone assets registered yet." /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Type</th><th>Environment</th><th>Criticality</th></tr></thead>
              <tbody>
                {assets.map((a) => <tr key={a.id}><td><strong>{a.name}</strong></td><td>{a.asset_type}</td><td>{a.environment}</td><td><StatusBadge value={a.criticality} /></td></tr>)}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}

export function DetectionRulesPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [rules, setRules] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: any[] }>("/api/v1/detections/rules").then((r) => setRules(r.items)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function toggle(id: string, enabled: boolean) {
    try {
      await apiRequest(`/api/v1/detections/rules/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !enabled }) });
      onNotice("Detection rule updated.");
      load();
    } catch (e: any) { setError(e.message); }
  }

  async function evaluateNow() {
    try {
      const res = await apiRequest("/api/v1/detections/evaluate", { method: "POST" });
      onNotice(`Evaluated ${res.evaluated_events} event(s); created ${res.alerts_created} alert(s).`);
      load();
    } catch (e: any) { setError(e.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Threat Detection Rules" subtitle="Evidence-backed defensive detection engine" action={<button className="btn btn-primary btn-sm" onClick={evaluateNow}>Evaluate Recent Events</button>}>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Rule</th><th>Severity</th><th>MITRE Tactic</th><th>Threshold</th><th>Hits</th><th>Enabled</th></tr></thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id}>
                  <td><strong>{r.name}</strong><div className="muted">{r.description}</div></td>
                  <td><StatusBadge value={r.severity} /></td>
                  <td className="muted">{r.mitre_tactic}</td>
                  <td>{r.threshold} / {r.window_minutes}m</td>
                  <td>{r.hits_count}</td>
                  <td><button className={`btn btn-sm ${r.enabled ? "btn-success" : ""}`} onClick={() => toggle(r.id, r.enabled)}>{r.enabled ? "Enabled" : "Disabled"}</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}

export function ReportsPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [reports, setReports] = useState<any[]>([]);
  const [title, setTitle] = useState("Executive Security Summary");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: any[] }>("/api/v1/reports").then((r) => setReports(r.items)).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function generate(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/reports", { method: "POST", body: JSON.stringify({ title, report_type: "executive", report_format: "json" }) });
      onNotice("Report generated from live database records.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Generate Security Report">
        <form className="toolbar" onSubmit={generate}>
          <input required value={title} onChange={(e) => setTitle(e.target.value)} />
          <button className="btn btn-primary" type="submit">Generate Snapshot Report</button>
        </form>
      </Panel>
      <Panel title="Generated Reports">
        {reports.length === 0 ? <EmptyState text="No reports generated yet." /> : (
          <div className="form-stack">
            {reports.map((r) => (
              <div className="info-card" key={r.id}>
                <div className="info-card-head"><strong>{r.title}</strong><span className="muted">{formatTime(r.created_at)}</span></div>
                <pre className="code-block">{JSON.stringify(r.summary, null, 2)}</pre>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}
