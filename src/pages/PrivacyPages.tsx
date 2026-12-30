import { useCallback, useEffect, useState, type FormEvent } from "react";
import { apiRequest } from "../api/client";
import { InlineError, Panel, StatusBadge } from "../components/ui";
import type { AuthSession } from "../types/platform";

export function PrivacyPages({ mode, session, onNotice }: { mode: "policies" | "transfer" | "retention"; session: AuthSession; onNotice: (m: string) => void }) {
  const [policies, setPolicies] = useState<any[]>([]);
  const [sample, setSample] = useState("User alice@example.com used api_key=sk-1234567890abcdef1234 from 10.0.0.5");
  const [preview, setPreview] = useState<{ redacted_text: string; detected_categories: string[] } | null>(null);
  const [org, setOrg] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(() => {
    apiRequest<{ items: any[] }>("/api/v1/privacy/policies").then((r) => setPolicies(r.items)).catch((e) => setError(e.message));
    apiRequest(`/api/v1/organizations/${session.organization.id}`).then(setOrg).catch((e) => setError(e.message));
  }, [session.organization.id]);
  useEffect(() => { load(); }, [load]);

  async function runPreview(e: FormEvent) {
    e.preventDefault();
    try {
      setPreview(await apiRequest("/api/v1/privacy/preview", { method: "POST", body: JSON.stringify({ text: sample }) }));
    } catch (err: any) { setError(err.message); }
  }

  async function updateOrgFlag(patch: Record<string, unknown>) {
    try {
      const updated = await apiRequest(`/api/v1/organizations/${session.organization.id}`, { method: "PATCH", body: JSON.stringify(patch) });
      setOrg(updated);
      onNotice("Privacy policy setting saved.");
    } catch (err: any) { setError(err.message); }
  }

  if (mode === "transfer" && org) {
    return (
      <Panel title="Data Transfer Controls" subtitle="Control whether redacted evidence may leave your infrastructure for external AI providers">
        <div className="form-stack">
          <label className="inline-check"><input type="checkbox" checked={org.local_only_ai} onChange={(e) => updateOrgFlag({ local_only_ai: e.target.checked })} /> Local-Only AI Mode (recommended default — blocks all external AI transfers)</label>
          <label className="inline-check"><input type="checkbox" checked={org.allow_external_ai} onChange={(e) => updateOrgFlag({ allow_external_ai: e.target.checked })} /> Allow Redacted Transfer to External AI Providers (OpenRouter / Groq / FROGÉ Agent)</label>
        </div>
      </Panel>
    );
  }

  if (mode === "retention" && org) {
    return (
      <Panel title="Data Retention Policies">
        <div className="form-grid">
          <label>Event Retention (days)<input type="number" min={1} max={3650} value={org.event_retention_days} onChange={(e) => updateOrgFlag({ event_retention_days: Number(e.target.value) })} /></label>
          <label>Audit Log Retention (days)<input type="number" min={30} max={3650} value={org.audit_retention_days} onChange={(e) => updateOrgFlag({ audit_retention_days: Number(e.target.value) })} /></label>
        </div>
      </Panel>
    );
  }

  return (
    <>
      {error && <InlineError message={error} />}
      <Panel title="Server-Side Redaction Preview" subtitle="Runs the exact backend redaction engine executed prior to ingestion and external AI calls">
        <form className="form-stack" onSubmit={runPreview}>
          <textarea rows={3} value={sample} onChange={(e) => setSample(e.target.value)} />
          <div><button className="btn btn-primary btn-sm" type="submit">Test Redaction</button></div>
        </form>
        {preview && (
          <div style={{ marginTop: 12 }}>
            <div className="btn-row">{preview.detected_categories.map((c) => <StatusBadge key={c} value={c} />)}</div>
            <pre className="code-block">{preview.redacted_text}</pre>
          </div>
        )}
      </Panel>
      <Panel title="Active Redaction Policies">
        <div className="table-wrap">
          <table>
            <thead><tr><th>Policy</th><th>Categories</th><th>Ingestion</th><th>External AI</th><th>Status</th></tr></thead>
            <tbody>
              {policies.map((p) => (
                <tr key={p.id}>
                  <td><strong>{p.name}</strong></td>
                  <td className="muted">{(p.categories || []).join(", ")}</td>
                  <td>{p.apply_to_ingestion ? "Yes" : "No"}</td>
                  <td>{p.apply_to_external_ai ? "Yes" : "No"}</td>
                  <td><StatusBadge value={p.enabled ? "Active" : "Disabled"} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>
    </>
  );
}
