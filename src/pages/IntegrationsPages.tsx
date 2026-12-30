import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, Panel, StatusBadge } from "../components/ui";
import type { IntegrationItem } from "../types/platform";

export function IntegrationsPage({ mode, onNotice }: { mode: "marketplace" | "connected" | "webhooks"; onNotice: (m: string) => void }) {
  const [catalog, setCatalog] = useState<any[]>([]);
  const [items, setItems] = useState<IntegrationItem[]>([]);
  const [provider, setProvider] = useState(mode === "webhooks" ? "webhook" : "sentinel");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    Promise.all([
      apiRequest<{ items: any[] }>("/api/v1/integrations/catalog"),
      apiRequest<{ items: IntegrationItem[] }>("/api/v1/integrations"),
    ]).then(([c, i]) => { setCatalog(c.items); setItems(i.items); setError(null); }).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function save(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/integrations", { method: "POST", body: JSON.stringify({ provider, name, base_url: baseUrl, api_secret: secret || undefined, enabled: true }) });
      setName(""); setBaseUrl(""); setSecret("");
      onNotice("Integration saved (secrets encrypted at rest). Click Test Connection to verify.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function testConn(id: string) {
    try {
      const res = await apiRequest(`/api/v1/integrations/${id}/test`, { method: "POST" });
      onNotice(`Connection test: ${res.test_result.connection_status} — ${res.test_result.detail}`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  async function disconnect(id: string) {
    try {
      await apiRequest(`/api/v1/integrations/${id}`, { method: "DELETE" });
      onNotice("Integration disconnected.");
      load();
    } catch (err: any) { setError(err.message); }
  }

  const filtered = mode === "webhooks" ? items.filter((i) => i.provider === "webhook") : items;

  return (
    <>
      {error && <InlineError message={error} />}
      {mode === "marketplace" && (
        <Panel title="Integration Marketplace" subtitle="Adapter-based security tool connectors with honest status reporting">
          <div className="card-grid">
            {catalog.map((c) => (
              <div className="info-card" key={c.provider}>
                <div className="info-card-head"><strong>{c.name}</strong><StatusBadge value={c.category} /></div>
                <div className="muted">{c.description}</div>
                <div className="muted">Auth: {c.auth_type}</div>
                <button className="btn btn-sm btn-primary" onClick={() => { setProvider(c.provider); setName(c.name); }}>Configure</button>
              </div>
            ))}
          </div>
        </Panel>
      )}

      <Panel title={mode === "webhooks" ? "Create Signed Webhook Source" : "Connect Integration"}>
        <form className="form-grid" onSubmit={save}>
          <label>Provider
            <select value={provider} onChange={(e) => setProvider(e.target.value)}>
              <option value="sentinel">Microsoft Sentinel</option>
              <option value="splunk">Splunk</option>
              <option value="crowdstrike">CrowdStrike</option>
              <option value="wiz">Wiz</option>
              <option value="webhook">Custom Signed Webhook</option>
            </select>
          </label>
          <label>Display Name<input required value={name} onChange={(e) => setName(e.target.value)} placeholder="Production Splunk" /></label>
          <label>Endpoint Base URL<input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://..." /></label>
          <label>Token / Signing Secret<input type="password" value={secret} onChange={(e) => setSecret(e.target.value)} placeholder="Encrypted with Fernet" /></label>
          <div style={{ display: "flex", alignItems: "end" }}><button className="btn btn-primary" type="submit">Save Integration</button></div>
        </form>
      </Panel>

      <Panel title={mode === "webhooks" ? "Active Webhook Endpoints" : "Connected Integrations"}>
        {filtered.length === 0 ? <EmptyState text="No integrations configured yet." /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>Provider</th><th>Status</th><th>Auth</th><th>Last Sync</th><th>Actions</th></tr></thead>
              <tbody>
                {filtered.map((i) => (
                  <tr key={i.id}>
                    <td><strong>{i.name}</strong>{i.provider === "webhook" && <div className="muted"><code>POST /api/v1/integrations/webhooks/{i.id}/receive</code></div>}</td>
                    <td>{i.provider}</td>
                    <td><StatusBadge value={i.connection_status} /></td>
                    <td className="muted">{i.auth_status}</td>
                    <td className="muted">{formatTime(i.last_sync_at)}</td>
                    <td>
                      <div className="btn-row">
                        <button className="btn btn-sm" onClick={() => testConn(i.id)}>Test Connection</button>
                        <button className="btn btn-sm btn-danger" onClick={() => disconnect(i.id)}>Disconnect</button>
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
