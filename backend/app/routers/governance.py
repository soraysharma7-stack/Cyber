"""Audit trail, reports, asset inventory, configuration baselines, and usage analytics."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.audit import record_audit, verify_audit_chain
from app.database import get_db
from app.models import Alert, Asset, AuditLog, ConfigBaseline, Incident, NormalizedEvent, Report, Server, UsageRecord, utcnow
from app.security import AuthContext, require_permission

router = APIRouter(prefix="/api/v1", tags=["Governance"])


class AssetCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    asset_type: str = "server"
    owner: str = ""
    criticality: str = "medium"
    environment: str = "production"
    server_id: str | None = None


class ReportCreate(BaseModel):
    title: str = Field(min_length=2, max_length=240)
    report_type: str = "executive"
    report_format: str = "json"


class BaselineCreate(BaseModel):
    name: str = Field(min_length=2, max_length=180)
    target_type: str = "linux_server"
    expected_settings: dict = Field(default_factory=dict)


class BaselineCheckRequest(BaseModel):
    actual_settings: dict = Field(default_factory=dict)


@router.get("/audit")
def list_audit_logs(
    action: str = Query(default=""),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    ctx: AuthContext = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog).filter(AuditLog.organization_id == ctx.organization.id)
    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action}%"))
    total = q.count()
    rows = q.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()
    return {
        "total": total,
        "items": [
            {
                "id": r.id,
                "action": r.action,
                "actor_label": r.actor_label,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "result": r.result,
                "detail": r.detail,
                "event_hash": r.event_hash,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ],
    }


@router.get("/audit/verify")
def verify_audit(ctx: AuthContext = Depends(require_permission("audit:read")), db: Session = Depends(get_db)):
    return verify_audit_chain(db)


@router.get("/assets")
def list_assets(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    rows = db.query(Asset).filter(Asset.organization_id == ctx.organization.id).order_by(Asset.created_at.desc()).all()
    return {
        "items": [
            {
                "id": a.id,
                "name": a.name,
                "asset_type": a.asset_type,
                "owner": a.owner,
                "criticality": a.criticality,
                "environment": a.environment,
                "server_id": a.server_id,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ]
    }


@router.post("/assets", status_code=201)
def create_asset(
    body: AssetCreate,
    ctx: AuthContext = Depends(require_permission("servers:write")),
    db: Session = Depends(get_db),
):
    a = Asset(
        organization_id=ctx.organization.id,
        name=body.name.strip(),
        asset_type=body.asset_type.strip(),
        owner=body.owner.strip(),
        criticality=body.criticality.lower(),
        environment=body.environment.strip(),
        server_id=body.server_id,
    )
    db.add(a)
    db.commit()
    return {"id": a.id, "name": a.name, "asset_type": a.asset_type, "criticality": a.criticality}


@router.get("/reports")
def list_reports(ctx: AuthContext = Depends(require_permission("reports:read")), db: Session = Depends(get_db)):
    rows = db.query(Report).filter(Report.organization_id == ctx.organization.id).order_by(Report.created_at.desc()).all()
    return {
        "items": [
            {
                "id": r.id,
                "title": r.title,
                "report_type": r.report_type,
                "report_format": r.report_format,
                "summary": r.summary,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/reports", status_code=201)
def generate_report(
    body: ReportCreate,
    ctx: AuthContext = Depends(require_permission("reports:write")),
    db: Session = Depends(get_db),
):
    org_id = ctx.organization.id
    summary = {
        "generated_at": utcnow().isoformat(),
        "organization": ctx.organization.name,
        "servers_total": db.query(Server).filter(Server.organization_id == org_id).count(),
        "servers_connected": db.query(Server).filter(Server.organization_id == org_id, Server.connection_status == "Connected").count(),
        "events_total": db.query(NormalizedEvent).filter(NormalizedEvent.organization_id == org_id).count(),
        "alerts_open": db.query(Alert).filter(Alert.organization_id == org_id, Alert.status == "open").count(),
        "alerts_critical": db.query(Alert).filter(Alert.organization_id == org_id, Alert.severity == "critical").count(),
        "incidents_open": db.query(Incident).filter(Incident.organization_id == org_id, Incident.status.in_(["open", "investigating"])).count(),
    }
    rpt = Report(
        organization_id=org_id,
        title=body.title.strip(),
        report_type=body.report_type,
        report_format=body.report_format,
        summary=summary,
        created_by_user_id=ctx.user.id,
    )
    db.add(rpt)
    record_audit(
        db,
        "report_generated",
        organization_id=org_id,
        actor_user_id=ctx.user.id,
        actor_label=ctx.user.email,
        target_type="report",
        target_id=rpt.title,
        detail=f"Generated {rpt.report_type} report ({rpt.report_format}).",
    )
    db.commit()
    return {"id": rpt.id, "title": rpt.title, "report_type": rpt.report_type, "summary": summary, "created_at": rpt.created_at.isoformat()}


@router.get("/baselines")
def list_baselines(ctx: AuthContext = Depends(require_permission("servers:read")), db: Session = Depends(get_db)):
    rows = db.query(ConfigBaseline).filter(ConfigBaseline.organization_id == ctx.organization.id).all()
    return {
        "items": [
            {
                "id": b.id,
                "name": b.name,
                "target_type": b.target_type,
                "expected_settings": b.expected_settings,
                "drift_findings": b.drift_findings,
                "last_checked_at": b.last_checked_at.isoformat() if b.last_checked_at else None,
            }
            for b in rows
        ]
    }


@router.post("/baselines", status_code=201)
def create_baseline(
    body: BaselineCreate,
    ctx: AuthContext = Depends(require_permission("servers:write")),
    db: Session = Depends(get_db),
):
    b = ConfigBaseline(
        organization_id=ctx.organization.id,
        name=body.name.strip(),
        target_type=body.target_type.strip(),
        expected_settings=body.expected_settings,
    )
    db.add(b)
    db.commit()
    return {"id": b.id, "name": b.name, "expected_settings": b.expected_settings}


@router.post("/baselines/{baseline_id}/check")
def check_baseline_drift(
    baseline_id: str,
    body: BaselineCheckRequest,
    ctx: AuthContext = Depends(require_permission("servers:read")),
    db: Session = Depends(get_db),
):
    b = db.get(ConfigBaseline, baseline_id)
    if not b or b.organization_id != ctx.organization.id:
        raise HTTPException(status_code=404, detail="Baseline not found.")
    drifts = []
    for k, expected in (b.expected_settings or {}).items():
        actual = body.actual_settings.get(k)
        if actual != expected:
            drifts.append({"setting": k, "expected": expected, "actual": actual})
    b.drift_findings = drifts
    b.last_checked_at = utcnow()
    db.commit()
    return {"baseline_id": b.id, "compliant": len(drifts) == 0, "drift_findings": drifts}


@router.get("/usage")
def usage_analytics(ctx: AuthContext = Depends(require_permission("org:read")), db: Session = Depends(get_db)):
    org_id = ctx.organization.id
    rows = db.query(UsageRecord).filter(UsageRecord.organization_id == org_id).all()
    totals: dict[str, float] = {}
    for r in rows:
        totals[r.metric_name] = totals.get(r.metric_name, 0.0) + r.metric_value
    return {
        "metrics": totals,
        "limits": {
            "server_limit": ctx.organization.server_limit,
            "daily_event_limit": ctx.organization.daily_event_limit,
            "event_retention_days": ctx.organization.event_retention_days,
        },
        "current_servers": db.query(Server).filter(Server.organization_id == org_id).count(),
    }
