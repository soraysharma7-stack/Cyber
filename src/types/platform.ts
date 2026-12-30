export type NavPageId =
  // Overview
  | "Security Dashboard"
  // Security Operations
  | "Alerts"
  | "Incidents"
  | "Assets"
  | "Detection Rules"
  | "Reports"
  // Infrastructure
  | "Server Manager"
  | "Server Groups"
  | "Agent Management"
  | "Connection Diagnostics"
  | "Infrastructure Map"
  | "Deployment Center"
  // AI
  | "AI Analyst"
  | "AI Agent Management"
  | "AI Provider Settings"
  | "AI Usage"
  // Control
  | "Approval Center"
  | "Response Center"
  | "Policy Management"
  // Integrations
  | "Integration Marketplace"
  | "Connected Integrations"
  | "Webhook Management"
  // Privacy
  | "Redaction Policies"
  | "Data Transfer Controls"
  | "Retention"
  // Governance
  | "Audit Logs"
  | "Team"
  | "Roles"
  | "Organization Settings"
  // System
  | "System Health"
  | "Update Center"
  | "Backup and Recovery"
  | "General Settings"
  | "Tool Library";

export interface AuthSession {
  user: {
    id: string;
    email: string;
    full_name: string;
    mfa_enabled: boolean;
    is_platform_operator: boolean;
  };
  organization: {
    id: string;
    name: string;
    slug: string;
    allow_external_ai?: boolean;
    local_only_ai?: boolean;
    require_dual_approval?: boolean;
  };
  role: {
    id: string;
    name: string;
    permissions: string[];
  };
  organizations: { id: string; name: string; role: string }[];
}

export interface ServerItem {
  id: string;
  organization_id: string;
  group_id: string | null;
  group_name: string | null;
  name: string;
  hostname: string;
  environment: string;
  operating_system: string;
  os_version: string;
  server_version: string;
  deployment_type: string;
  connection_status: string;
  health_status: string;
  ingestion_status: string;
  events_received: number;
  connector_version: string | null;
  agent_id: string | null;
  agent_status: string | null;
  last_heartbeat_at: string | null;
  last_sync_at: string | null;
  ip_address: string;
  tags: string[];
  created_at: string | null;
}

export interface ServerGroup {
  id: string;
  name: string;
  description: string;
  environment: string;
  server_count: number;
}

export interface FleetSummary {
  total_servers: number;
  connected: number;
  disconnected: number;
  awaiting_enrollment: number;
  degraded: number;
  revoked: number;
  warnings: number;
  critical: number;
  healthy: number;
  active_connectors: number;
  total_events_received: number;
  server_limit: number;
}

export interface AlertItem {
  id: string;
  server_id: string | null;
  rule_id: string | null;
  incident_id: string | null;
  title: string;
  reason: string;
  severity: string;
  status: string;
  source: string;
  assigned_to_user_id: string | null;
  evidence: Record<string, unknown>;
  notes: { author: string; text: string; created_at: string }[];
  created_at: string;
}

export interface IncidentItem {
  id: string;
  title: string;
  summary: string;
  severity: string;
  status: string;
  assigned_to_user_id: string | null;
  resolution_summary: string;
  ai_summary: string;
  timeline: { timestamp: string; type: string; actor?: string; message: string }[];
  created_at: string;
  resolved_at: string | null;
}

export interface ApprovalItem {
  id: string;
  incident_id: string | null;
  action_type: string;
  target: string;
  scope: string;
  reason: string;
  expected_impact: string;
  risk_level: string;
  rollback_available: boolean;
  rollback_plan: string;
  requested_by_user_id: string | null;
  requested_by_label: string;
  status: string;
  decided_by_user_id: string | null;
  decision_note: string;
  expires_at: string;
  decided_at: string | null;
  executed_at: string | null;
  created_at: string;
}

export interface IntegrationItem {
  id: string;
  provider: string;
  name: string;
  enabled: boolean;
  base_url: string;
  config_json: Record<string, unknown>;
  has_secret: boolean;
  connection_status: string;
  auth_status: string;
  permissions: string[];
  last_sync_at: string | null;
  last_error: string;
}

export interface DashboardData {
  metrics: {
    monitored_assets: number;
    enrolled_servers: number;
    connected_servers: number;
    disconnected_servers: number;
    open_alerts: number;
    critical_alerts: number;
    open_incidents: number;
    pending_approvals: number;
    event_volume: number;
    integrations_total: number;
    integrations_connected: number;
  };
  recent_alerts: { id: string; title: string; severity: string; status: string; created_at: string }[];
  notifications: { id: string; severity: string; title: string; message: string; created_at: string }[];
}
