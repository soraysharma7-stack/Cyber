import { useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import { EmptyState, formatTime, InlineError, Metric, Panel, StatusBadge } from "../components/ui";
import type { DashboardData, NavPageId } from "../types/platform";

export function DashboardPage({ onNavigate, liveTick }: { onNavigate: (p: NavPageId) => void; liveTick: number }) {
  const [data, setData] = useState<DashboardData | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<DashboardData>("/api/v1/dashboard")
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err) => setError(err.message));
  }, [liveTick]);

  if (error) return <InlineError message={error} />;
  if (!data) return <EmptyState text="Loading live security metrics from backend…" />;

  const m = data.metrics;
  return (
    <>
      <section className="metrics-grid">
        <Metric label="Monitored Assets" value={m.monitored_assets} foot="Servers & registered assets" />
        <Metric label="Enrolled Servers" value={m.enrolled_servers} foot={`${m.connected_servers} connected · ${m.disconnected_servers} disconnected`} tone={m.connected_servers > 0 ? "green" : "default"} />
        <Metric label="Open Alerts" value={m.open_alerts} foot={`${m.critical_alerts} critical`} tone={m.critical_alerts > 0 ? "red" : m.open_alerts > 0 ? "amber" : "green"} />
        <Metric label="Open Incidents" value={m.open_incidents} foot="Active investigations" tone={m.open_incidents > 0 ? "amber" : "default"} />
        <Metric label="Pending Approvals" value={m.pending_approvals} foot="Awaiting human decision" tone={m.pending_approvals > 0 ? "cyan" : "default"} />
        <Metric label="Event Volume" value={m.event_volume} foot={`${m.integrations_connected}/${m.integrations_total} integrations connected`} />
      </section>

      <div className="grid-2">
        <Panel
          title="Recent Alerts"
          subtitle="Live detections generated from ingested telemetry"
          action={<button className="btn btn-sm" onClick={() => onNavigate("Alerts")}>Open Alert Center</button>}
        >
          {data.recent_alerts.length === 0 ? (
            <EmptyState text="No alerts recorded yet. Connect a server connector or ingest events via /api/v1/events/ingest." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Alert</th><th>Severity</th><th>Status</th><th>Time</th></tr></thead>
                <tbody>
                  {data.recent_alerts.map((a) => (
                    <tr key={a.id}>
                      <td>{a.title}</td>
                      <td><StatusBadge value={a.severity} /></td>
                      <td><StatusBadge value={a.status} /></td>
                      <td className="muted">{formatTime(a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel
          title="Operations Notifications"
          subtitle="System, heartbeat, alert & approval events"
          action={<button className="btn btn-sm" onClick={() => onNavigate("Server Manager")}>Server Manager</button>}
        >
          {data.notifications.length === 0 ? (
            <EmptyState text="No operational notifications yet." />
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Event</th><th>Severity</th><th>Time</th></tr></thead>
                <tbody>
                  {data.notifications.map((n) => (
                    <tr key={n.id}>
                      <td><strong>{n.title}</strong><div className="muted">{n.message}</div></td>
                      <td><StatusBadge value={n.severity} /></td>
                      <td className="muted">{formatTime(n.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      </div>
    </>
  );
}
