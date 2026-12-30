"""Defensive threat detection rules engine (evidence-backed, no auto-response)."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy.orm import Session

from app.models import Alert, DetectionRule, Incident, NormalizedEvent, Notification, utcnow

BUILTIN_RULES: list[dict] = [
    {
        "rule_key": "auth_repeated_failures",
        "name": "Repeated Authentication Failures",
        "description": "Detects repeated failed login attempts from the same actor or IP within a time window.",
        "category": "authentication",
        "severity": "high",
        "mitre_tactic": "TA0006 Credential Access",
        "conditions": {"event_type_in": ["auth_failure", "ssh_failed_login", "windows_4625"]},
        "threshold": 5,
        "window_minutes": 15,
    },
    {
        "rule_key": "privilege_escalation",
        "name": "Unusual Privilege Change",
        "description": "Detects sudo/administrator group modifications or unexpected role elevations.",
        "category": "privilege",
        "severity": "high",
        "mitre_tactic": "TA0004 Privilege Escalation",
        "conditions": {"event_type_in": ["privilege_change", "sudo_grant", "admin_group_add", "role_escalation"]},
        "threshold": 1,
        "window_minutes": 15,
    },
    {
        "rule_key": "suspicious_account_activity",
        "name": "Suspicious Account Activity",
        "description": "Detects impossible travel, disabled-account login attempts, or account lockouts.",
        "category": "identity",
        "severity": "medium",
        "mitre_tactic": "TA0001 Initial Access",
        "conditions": {"event_type_in": ["account_lockout", "disabled_account_login", "suspicious_account"]},
        "threshold": 1,
        "window_minutes": 30,
    },
    {
        "rule_key": "unexpected_admin_access",
        "name": "Unexpected Administrative Access",
        "description": "Flags administrative session access flagged as unusual or from unapproved source.",
        "category": "access",
        "severity": "high",
        "mitre_tactic": "TA0008 Lateral Movement",
        "conditions": {"event_type_in": ["admin_access", "remote_admin_login", "rdp_admin_login"]},
        "threshold": 1,
        "window_minutes": 15,
    },
    {
        "rule_key": "unusual_api_usage",
        "name": "Unusual API Usage Spike",
        "description": "Detects burst API errors or abnormal token usage patterns.",
        "category": "api",
        "severity": "medium",
        "mitre_tactic": "TA0007 Discovery",
        "conditions": {"event_type_in": ["api_abuse", "api_rate_exceeded", "api_auth_burst"]},
        "threshold": 3,
        "window_minutes": 10,
    },
    {
        "rule_key": "imported_phishing_detection",
        "name": "Imported Phishing Detection",
        "description": "Surfaces phishing alerts imported from approved email or SIEM integrations.",
        "category": "phishing",
        "severity": "high",
        "mitre_tactic": "TA0001 Initial Access",
        "conditions": {"event_type_in": ["phishing_detected", "email_phishing"]},
        "threshold": 1,
        "window_minutes": 60,
    },
    {
        "rule_key": "endpoint_malware_alert",
        "name": "Imported Endpoint Malware Alert",
        "description": "Surfaces malware or EDR detections from CrowdStrike, ClamAV, YARA, or connectors.",
        "category": "malware",
        "severity": "critical",
        "mitre_tactic": "TA0002 Execution",
        "conditions": {"event_type_in": ["malware_detected", "edr_detection", "ransomware_indicator"]},
        "threshold": 1,
        "window_minutes": 60,
    },
    {
        "rule_key": "cloud_permission_change",
        "name": "Suspicious Cloud Permission Change",
        "description": "Flags broad IAM policy or public bucket permission modifications.",
        "category": "cloud",
        "severity": "high",
        "mitre_tactic": "TA0003 Persistence",
        "conditions": {"event_type_in": ["cloud_iam_change", "wiz_finding", "public_exposure"]},
        "threshold": 1,
        "window_minutes": 30,
    },
    {
        "rule_key": "unusual_data_access",
        "name": "Unusual Data-Access Pattern",
        "description": "Detects bulk export or repeated unauthorized access to sensitive records.",
        "category": "data",
        "severity": "high",
        "mitre_tactic": "TA0010 Exfiltration",
        "conditions": {"event_type_in": ["bulk_data_export", "unusual_data_access", "unauthorized_db_read"]},
        "threshold": 1,
        "window_minutes": 30,
    },
    {
        "rule_key": "security_config_change",
        "name": "Security Configuration Change",
        "description": "Detects firewall, audit logging, or baseline configuration tampering.",
        "category": "config",
        "severity": "high",
        "mitre_tactic": "TA0005 Defense Evasion",
        "conditions": {"event_type_in": ["config_drift", "firewall_change", "audit_disabled", "security_config_change"]},
        "threshold": 1,
        "window_minutes": 30,
    },
]


def _event_matches_rule(event: NormalizedEvent, rule: DetectionRule) -> bool:
    cond = rule.conditions or {}
    types = cond.get("event_type_in") or []
    if types and event.event_type not in types:
        return False
    min_sev = cond.get("min_severity")
    if min_sev:
        order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        if order.get(event.severity, 0) < order.get(min_sev, 0):
            return False
    keyword = (cond.get("keyword") or "").strip().lower()
    if keyword and keyword not in (event.message or "").lower():
        return False
    return bool(types or min_sev or keyword)


def evaluate_event_against_rules(db: Session, event: NormalizedEvent) -> list[Alert]:
    rules = (
        db.query(DetectionRule)
        .filter(
            DetectionRule.enabled.is_(True),
            (DetectionRule.organization_id == event.organization_id) | (DetectionRule.organization_id.is_(None)),
        )
        .all()
    )
    created_alerts: list[Alert] = []
    for rule in rules:
        if not _event_matches_rule(event, rule):
            continue
        threshold = max(1, int(rule.threshold or 1))
        window_start = utcnow() - timedelta(minutes=max(1, int(rule.window_minutes or 15)))
        if threshold > 1:
            q = db.query(NormalizedEvent).filter(
                NormalizedEvent.organization_id == event.organization_id,
                NormalizedEvent.event_type == event.event_type,
                NormalizedEvent.event_timestamp >= window_start,
            )
            if event.source_ip:
                q = q.filter(NormalizedEvent.source_ip == event.source_ip)
            elif event.actor:
                q = q.filter(NormalizedEvent.actor == event.actor)
            match_count = q.count()
            if match_count < threshold:
                continue
        else:
            match_count = 1

        reason = (
            f"Rule '{rule.name}' matched {match_count} event(s) of type '{event.event_type}' "
            f"within {rule.window_minutes}m (threshold: {threshold})."
        )
        alert = Alert(
            organization_id=event.organization_id,
            server_id=event.server_id,
            rule_id=rule.id,
            title=f"{rule.name}: {event.target or event.actor or event.source}",
            reason=reason,
            severity=rule.severity,
            status="open",
            source=event.source,
            evidence={
                "event_id": event.id,
                "event_type": event.event_type,
                "actor": event.actor,
                "source_ip": event.source_ip,
                "target": event.target,
                "message": (event.message or "")[:500],
                "match_count": match_count,
                "mitre_tactic": rule.mitre_tactic,
                "event_timestamp": event.event_timestamp.isoformat(),
            },
        )
        db.add(alert)
        rule.hits_count = (rule.hits_count or 0) + 1
        db.flush()

        # Auto-correlate critical alerts into an open incident when appropriate
        if rule.severity == "critical":
            incident = Incident(
                organization_id=event.organization_id,
                title=f"[Critical] {rule.name}",
                summary=reason,
                severity="critical",
                status="open",
                timeline=[
                    {
                        "timestamp": utcnow().isoformat(),
                        "type": "auto_correlated",
                        "message": f"Created automatically from critical alert {alert.id}.",
                    }
                ],
            )
            db.add(incident)
            db.flush()
            alert.incident_id = incident.id

        db.add(
            Notification(
                organization_id=event.organization_id,
                severity=rule.severity,
                title=f"New {rule.severity.upper()} Alert",
                message=alert.title,
            )
        )
        created_alerts.append(alert)
    return created_alerts
