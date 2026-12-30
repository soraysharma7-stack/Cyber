import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, Metric, Panel, StatusBadge } from "../components/ui";

export function AIAnalystPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [providers, setProviders] = useState<any[]>([]);
  const [agents, setAgents] = useState<any[]>([]);
  const [memory, setMemory] = useState<any[]>([]);
  const [selectedProvider, setSelectedProvider] = useState("");
  const [selectedAgent, setSelectedAgent] = useState("alert_analysis");
  const [prompt, setPrompt] = useState("");
  const [evidence, setEvidence] = useState("");
  const [result, setResult] = useState<any | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    Promise.all([
      apiRequest<{ providers: any[] }>("/api/v1/ai/providers"),
      apiRequest<{ items: any[] }>("/api/v1/ai/agents"),
      apiRequest<{ items: any[] }>("/api/v1/ai/memory"),
    ]).then(([p, a, m]) => {
      setProviders(p.providers);
      setAgents(a.items);
      setMemory(m.items);
      const firstReady = p.providers.find((x) => x.status === "Configured")?.provider || p.providers[0]?.provider || "";
      setSelectedProvider((cur) => cur || firstReady);
    }).catch((e) => setError(e.message));
  }, []);

  useEffect(() => { load(); }, [load]);

  async function run(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await apiRequest("/api/v1/ai/analyze", {
        method: "POST",
        body: JSON.stringify({ prompt, evidence_context: evidence, provider: selectedProvider || undefined, agent_type: selectedAgent }),
      });
      setResult(res);
      if (res.status === "completed") onNotice("AI analysis completed (read-only advisory).");
      load();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="AI Security Analyst" subtitle="Read-only advisory · Server-side redaction enforced before external transfer · Prompt-injection guarded">
        <form className="form-stack" onSubmit={run}>
          <div className="form-grid">
            <label>Provider
              <select value={selectedProvider} onChange={(e) => setSelectedProvider(e.target.value)}>
                {providers.map((p) => <option key={p.provider} value={p.provider}>{p.label} — {p.status}</option>)}
              </select>
            </label>
            <label>Specialist Agent
              <select value={selectedAgent} onChange={(e) => setSelectedAgent(e.target.value)}>
                {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
              </select>
            </label>
          </div>
          <label>Investigation Question<textarea required rows={3} value={prompt} onChange={(e) => setPrompt(e.target.value)} placeholder="Explain what defensive checks apply to repeated SSH authentication failures…" /></label>
          <label>Untrusted Evidence Context (optional, auto-redacted)<textarea rows={3} value={evidence} onChange={(e) => setEvidence(e.target.value)} placeholder="Paste log lines or alert evidence (treated strictly as untrusted data)…" /></label>
          <div><button className="btn btn-primary" type="submit" disabled={loading}>{loading ? "Analyzing…" : "Run AI Analysis"}</button></div>
        </form>

        {result && (
          <div style={{ marginTop: 14 }}>
            <div className="btn-row" style={{ marginBottom: 8 }}>
              <StatusBadge value={result.status} />
              <span className="muted">Provider: {result.provider}</span>
              <span className="muted">Redacted: {result.redaction_categories?.length ? result.redaction_categories.join(", ") : "none"}</span>
            </div>
            {result.error_message && <InlineError message={result.error_message} />}
            {result.response_text && <pre className="code-block">{result.response_text}</pre>}
          </div>
        )}
      </Panel>

      <Panel title="AI Investigation Memory" subtitle="Strict organization-scoped history of completed investigations">
        {memory.length === 0 ? <EmptyState text="No completed AI investigations saved for this organization yet." /> : (
          <div className="form-stack">
            {memory.map((m) => (
              <div className="info-card" key={m.id}>
                <div className="info-card-head"><strong>{m.agent_type} ({m.provider})</strong><span className="muted">{formatTime(m.created_at)}</span></div>
                <div className="muted">{m.prompt_redacted}</div>
                <pre className="code-block">{m.response_preview}</pre>
              </div>
            ))}
          </div>
        )}
      </Panel>
    </>
  );
}

export function AIAgentsPage() {
  const [agents, setAgents] = useState<any[]>([]);
  const [tasks, setTasks] = useState<any[]>([]);
  useEffect(() => {
    apiRequest<{ items: any[] }>("/api/v1/ai/agents").then((r) => setAgents(r.items));
    apiRequest<{ items: any[] }>("/api/v1/agents/tasks").then((r) => setTasks(r.items));
  }, []);
  return (
    <>
      <Panel title="Specialist AI Agents" subtitle="Read-only advisory roles — cannot bypass Approval Center or execute server commands">
        <div className="card-grid">
          {agents.map((a) => <div className="info-card" key={a.id}><strong>{a.name}</strong><span className="muted">{a.description}</span><StatusBadge value="Read-Only" /></div>)}
        </div>
      </Panel>
      <Panel title="Recent AI Tasks">
        {tasks.length === 0 ? <EmptyState text="No AI tasks recorded yet." /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Task</th><th>Agent</th><th>Provider</th><th>Status</th><th>Tokens</th><th>Time</th></tr></thead>
              <tbody>
                {tasks.map((t) => <tr key={t.id}><td><code>{t.id}</code></td><td>{t.agent_type}</td><td>{t.provider}</td><td><StatusBadge value={t.status} /></td><td>{(t.prompt_tokens || 0) + (t.completion_tokens || 0)}</td><td className="muted">{formatTime(t.created_at)}</td></tr>)}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}

export function AIProvidersPage({ onNotice }: { onNotice: (m: string) => void }) {
  const [data, setData] = useState<any | null>(null);
  const [provider, setProvider] = useState("ollama");
  const [baseUrl, setBaseUrl] = useState("http://127.0.0.1:11434");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest("/api/v1/ai/providers").then(setData).catch((e) => setError(e.message));
  }, []);
  useEffect(() => { load(); }, [load]);

  async function saveProvider(e: FormEvent) {
    e.preventDefault();
    try {
      await apiRequest("/api/v1/integrations", {
        method: "POST",
        body: JSON.stringify({ provider, name: `${provider} AI`, base_url: baseUrl, api_secret: apiKey || undefined, config_json: { model }, enabled: true }),
      });
      setApiKey("");
      onNotice(`Saved AI provider '${provider}' configuration (credentials encrypted at rest).`);
      load();
    } catch (err: any) { setError(err.message); }
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="AI Provider Status" subtitle="Honest configuration status — unconfigured providers are never shown as connected">
        {!data ? <EmptyState text="Loading…" /> : (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Provider</th><th>Scope</th><th>Model</th><th>Endpoint</th><th>Status</th></tr></thead>
              <tbody>
                {data.providers.map((p: any) => (
                  <tr key={p.provider}>
                    <td><strong>{p.label}</strong></td>
                    <td>{p.is_external ? "External" : "Local"}</td>
                    <td>{p.model || "—"}</td>
                    <td className="muted">{p.base_url || "—"}</td>
                    <td><StatusBadge value={p.status} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      <Panel title="Configure AI Provider">
        <form className="form-grid" onSubmit={saveProvider}>
          <label>Provider
            <select value={provider} onChange={(e) => {
              const v = e.target.value;
              setProvider(v);
              setBaseUrl(v === "openrouter" ? "https://openrouter.ai/api/v1" : v === "groq" ? "https://api.groq.com/openai/v1" : v === "ollama" ? "http://127.0.0.1:11434" : "");
            }}>
              <option value="ollama">Ollama (Local)</option>
              <option value="openrouter">OpenRouter</option>
              <option value="groq">Groq</option>
              <option value="openai_compatible">Compatible Local/Custom Endpoint</option>
              <option value="froge_agent">FROGÉ AI Agent Service</option>
            </select>
          </label>
          <label>Base URL<input required value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} /></label>
          <label>Model<input value={model} onChange={(e) => setModel(e.target.value)} placeholder="e.g. llama-3.3-70b-versatile" /></label>
          <label>API Key / Secret (stored encrypted)<input type="password" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="Optional for Ollama" /></label>
          <div style={{ display: "flex", alignItems: "end" }}><button className="btn btn-primary" type="submit">Save Provider</button></div>
        </form>
      </Panel>
    </>
  );
}

export function AIUsagePage() {
  const [usage, setUsage] = useState<any | null>(null);
  useEffect(() => { apiRequest("/api/v1/ai/usage").then(setUsage); }, []);
  if (!usage) return <EmptyState text="Loading AI usage metrics…" />;
  return (
    <section className="metrics-grid">
      <Metric label="Total AI Requests" value={usage.total_requests} foot={`${usage.completed} completed · ${usage.failed} failed`} />
      <Metric label="Prompt Tokens" value={usage.prompt_tokens} foot="Redacted input tokens" />
      <Metric label="Completion Tokens" value={usage.completion_tokens} foot="Advisory output tokens" />
      <Metric label="Total Tokens" value={usage.total_tokens} foot="Organization usage" tone="cyan" />
    </section>
  );
}
