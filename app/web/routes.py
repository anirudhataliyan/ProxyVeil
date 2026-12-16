from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings, project_root
from app.core.engine import HTTPRequestEngine
from app.core.exceptions import ConfigurationError, HTTPRequestError
from app.core.scope import resolve_target_url, validate_target_url
from app.database.session import get_db
from app.web.schemas import EndpointCreate, TargetCreate


router = APIRouter(prefix="/api")


@router.get("/dashboard")
def dashboard_data(db: Session = Depends(get_db)) -> dict[str, Any]:
    from app.database.models import EndpointRecord, FindingRecord, ScanRecord, TargetRecord

    targets = list(db.scalars(select(TargetRecord).order_by(TargetRecord.created_at.desc())))
    scans = list(db.scalars(select(ScanRecord).order_by(ScanRecord.started_at.desc()).limit(8)))
    counts = {
        "targets": len(targets),
        "endpoints": db.scalar(select(func.count()).select_from(EndpointRecord)) or 0,
        "findings": db.scalar(select(func.count()).select_from(FindingRecord)) or 0,
        "scans": db.scalar(select(func.count()).select_from(ScanRecord)) or 0,
    }
    return {
        "counts": counts,
        "targets": [_target_json(target, len(target.endpoints)) for target in targets],
        "scans": [_scan_json(scan) for scan in scans],
        "reports_directory": "reports/generated",
    }


@router.post("/targets", status_code=201)
def create_target(payload: TargetCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    from app.database.models import EndpointRecord, TargetRecord
    from app.discovery.suggestions import suggestion_endpoints

    try:
        base_url = validate_target_url(
            payload.base_url,
            allowed_hosts=get_settings().allowed_target_hosts,
        )
    except ConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    target = TargetRecord(name=payload.name.strip(), base_url=base_url)
    db.add(target)
    db.flush()
    db.add_all(
        EndpointRecord(target_id=target.id, **endpoint)
        for endpoint in suggestion_endpoints()
    )
    db.commit()
    db.refresh(target)
    return _target_json(target, len(target.endpoints))


@router.get("/targets")
def list_targets(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    from app.database.models import TargetRecord

    targets = db.scalars(select(TargetRecord).order_by(TargetRecord.created_at.desc()))
    return [_target_json(target, len(target.endpoints)) for target in targets]


@router.get("/endpoint-suggestions")
def list_endpoint_suggestions() -> list[dict[str, Any]]:
    from app.discovery.suggestions import suggestion_endpoints

    return suggestion_endpoints()


@router.post("/targets/{target_id}/endpoint-suggestions", status_code=201)
def add_endpoint_suggestions(target_id: str, db: Session = Depends(get_db)) -> dict[str, int]:
    from app.database.models import EndpointRecord, TargetRecord
    from app.discovery.suggestions import suggestion_endpoints

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    existing = set(
        db.execute(
            select(EndpointRecord.method, EndpointRecord.path).where(
                EndpointRecord.target_id == target_id
            )
        ).all()
    )
    suggestions = [
        EndpointRecord(target_id=target_id, **endpoint)
        for endpoint in suggestion_endpoints()
        if (endpoint["method"], endpoint["path"]) not in existing
    ]
    db.add_all(suggestions)
    db.commit()
    return {"added": len(suggestions)}


@router.post("/targets/{target_id}/import")
async def import_openapi(
    target_id: str,
    spec: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    from app.database.models import EndpointRecord, TargetRecord
    from app.discovery.openapi import OpenAPIImportError, parse_openapi

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    maximum = get_settings().max_request_body_bytes
    document = await spec.read(maximum + 1)
    if len(document) > maximum:
        raise HTTPException(status_code=413, detail="OpenAPI document exceeds the configured size limit")
    try:
        endpoints = parse_openapi(document)
    except OpenAPIImportError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    current = {
        (endpoint.method, endpoint.path): endpoint
        for endpoint in db.scalars(
            select(EndpointRecord).where(EndpointRecord.target_id == target_id)
        )
    }
    spec_keys = {(item["method"], item["path"]) for item in endpoints}
    imported = 0
    for data in endpoints:
        data["source"] = "openapi"
        existing = current.get((data["method"], data["path"]))
        if existing is None:
            db.add(EndpointRecord(target_id=target_id, **data))
        elif existing.source != "custom":
            for key, value in data.items():
                setattr(existing, key, value)
        else:
            continue
        imported += 1
    for key, existing in current.items():
        if existing.source == "openapi" and key not in spec_keys:
            db.delete(existing)
    db.commit()
    return {"imported": imported}


@router.post("/targets/{target_id}/endpoints", status_code=201)
def add_custom_endpoint(
    target_id: str,
    payload: EndpointCreate,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from app.database.models import EndpointRecord, TargetRecord

    if db.get(TargetRecord, target_id) is None:
        raise HTTPException(status_code=404, detail="Target not found")
    existing = db.scalar(
        select(EndpointRecord).where(
            EndpointRecord.target_id == target_id,
            EndpointRecord.method == payload.method,
            EndpointRecord.path == payload.path,
        )
    )
    if existing is not None:
        raise HTTPException(
            status_code=409,
            detail="This method and path already exist in the target inventory",
        )
    endpoint = EndpointRecord(
        target_id=target_id,
        method=payload.method,
        path=payload.path,
        operation_id=None,
        summary=payload.summary.strip(),
        tags=["Custom"],
        query_parameters=[],
        header_parameters=[],
        body_required=payload.body_required,
        auth_required=payload.auth_required,
        source="custom",
    )
    db.add(endpoint)
    db.commit()
    db.refresh(endpoint)
    return _endpoint_json(endpoint)


@router.get("/endpoints")
def list_endpoints(
    target_id: str | None = None,
    search: str = "",
    method: str = "",
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    from app.database.models import EndpointRecord

    query = select(EndpointRecord).order_by(EndpointRecord.path, EndpointRecord.method)
    if target_id:
        query = query.where(EndpointRecord.target_id == target_id)
    if search:
        query = query.where(EndpointRecord.path.ilike(f"%{_escape_like(search)}%"))
    if method:
        query = query.where(EndpointRecord.method == method.upper())
    return [_endpoint_json(endpoint) for endpoint in db.scalars(query)]


@router.post("/targets/{target_id}/inspect", status_code=201)
def inspect_target(target_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    from app.database.models import FindingRecord, ScanRecord, TargetRecord
    from app.modules.passive import PassiveInspectionPlugin, observe_rate_limit
    from app.plugins.registry import PluginRegistry
    from app.reports.generator import write_report

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")

    # This operation intentionally performs a single GET against the registered loopback base URL.
    try:
        base_url, pinned_addresses = resolve_target_url(
            target.base_url,
            allowed_hosts=get_settings().allowed_target_hosts,
        )
        response = HTTPRequestEngine().request(
            "GET",
            f"{base_url}/",
            pinned_addresses=pinned_addresses,
        )
    except (ConfigurationError, HTTPRequestError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    plugins = PluginRegistry()
    plugins.register(PassiveInspectionPlugin())
    findings = plugins.analyze(f"{base_url}/", response)
    summary = {
        "requests": 1,
        "endpoints": len(target.endpoints),
        "http_status": response.status_code,
        "content_type": response.headers.get("content-type"),
        "rate_limit_headers": observe_rate_limit(response.headers),
        "mode": "passive-read-only",
    }
    scan_id = str(uuid4())
    json_name, html_name = write_report(
        target={"name": target.name, "base_url": target.base_url},
        scan_id=scan_id,
        summary=summary,
        findings=findings,
    )
    scan = ScanRecord(
        id=scan_id,
        target_id=target_id,
        status="completed",
        summary=summary,
        report_json=json_name,
        report_html=html_name,
    )
    db.add(scan)
    db.flush()
    db.add_all(
        FindingRecord(
            id=finding.id,
            scan_id=scan_id,
            title=finding.title,
            endpoint=finding.endpoint,
            method=finding.method,
            parameter=finding.parameter,
            cwe_id=finding.cwe_id,
            impact=finding.impact,
            cvss_score=finding.cvss_score,
            description=finding.description,
            severity=finding.severity.value,
            confidence=finding.confidence,
            status=finding.status.value,
            evidence=finding.evidence.model_dump(mode="json"),
            remediation=finding.remediation,
        )
        for finding in findings
    )
    db.commit()

    return {
        "scan": _scan_json(scan),
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "reports": {
            "json": f"/api/reports/{scan_id}/download?format=json",
            "html": f"/api/reports/{scan_id}/download?format=html",
        },
    }


@router.post("/targets/{target_id}/crawl", status_code=201)
def crawl_target(
    target_id: str,
    max_urls: int | None = Query(default=None, ge=1, le=500),
    max_depth: int | None = Query(default=None, ge=0, le=10),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from app.database.models import EndpointRecord, FindingRecord, ScanRecord, TargetRecord
    from app.discovery.crawler import CrawlConfig, crawl_application
    from app.reports.generator import write_report

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    settings = get_settings()
    try:
        base_url = validate_target_url(
            target.base_url,
            allowed_hosts=settings.allowed_target_hosts,
        )
        auth_headers = {}
        if settings.scan_authorization:
            auth_headers["Authorization"] = settings.scan_authorization
        if settings.scan_cookie:
            auth_headers["Cookie"] = settings.scan_cookie
        result = crawl_application(
            base_url,
            config=CrawlConfig(
                max_urls=max_urls if max_urls is not None else settings.crawl_max_urls,
                max_depth=max_depth if max_depth is not None else settings.crawl_max_depth,
                max_duration_seconds=settings.crawl_max_seconds,
                allowed_hosts=settings.allowed_target_hosts,
                headers=auth_headers,
            ),
        )
    except ConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    current = {
        (endpoint.method, endpoint.path): endpoint
        for endpoint in db.scalars(
            select(EndpointRecord).where(EndpointRecord.target_id == target_id)
        )
    }
    for data in result.endpoints:
        key = (data["method"], data["path"])
        existing = current.get(key)
        if existing is None:
            db.add(EndpointRecord(target_id=target_id, **data))
        elif existing.source == "suggested":
            for name, value in data.items():
                setattr(existing, name, value)

    scan_id = str(uuid4())
    json_name, html_name = write_report(
        target={"name": target.name, "base_url": target.base_url},
        scan_id=scan_id,
        summary=result.summary,
        findings=result.findings,
    )
    scan = ScanRecord(
        id=scan_id,
        target_id=target_id,
        status="completed" if result.summary.get("scan_complete") else "incomplete",
        summary=result.summary,
        report_json=json_name,
        report_html=html_name,
    )
    db.add(scan)
    db.flush()
    db.add_all(
        FindingRecord(
            id=finding.id,
            scan_id=scan_id,
            title=finding.title,
            endpoint=finding.endpoint,
            method=finding.method,
            parameter=finding.parameter,
            cwe_id=finding.cwe_id,
            impact=finding.impact,
            cvss_score=finding.cvss_score,
            description=finding.description,
            severity=finding.severity.value,
            confidence=finding.confidence,
            status=finding.status.value,
            evidence=finding.evidence.model_dump(mode="json"),
            remediation=finding.remediation,
        )
        for finding in result.findings
    )
    db.commit()
    return {
        "scan": _scan_json(scan),
        "findings": [finding.model_dump(mode="json") for finding in result.findings],
        "endpoints_discovered": result.endpoints,
        "reports": {
            "json": f"/api/reports/{scan_id}/download?format=json",
            "html": f"/api/reports/{scan_id}/download?format=html",
        },
    }


@router.post("/targets/{target_id}/review-inventory", status_code=201)
def review_target_inventory(target_id: str, db: Session = Depends(get_db)) -> dict[str, Any]:
    from app.database.models import EndpointRecord, FindingRecord, ScanRecord, TargetRecord
    from app.modules.openapi_review import review_inventory
    from app.reports.generator import write_report

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    endpoints = list(
        db.scalars(
            select(EndpointRecord)
            .where(
                EndpointRecord.target_id == target_id,
                EndpointRecord.source != "suggested",
            )
            .order_by(EndpointRecord.path, EndpointRecord.method)
        )
    )
    if not endpoints:
        raise HTTPException(
            status_code=422,
            detail="Import an OpenAPI specification or add custom endpoints before reviewing the inventory",
        )

    findings = review_inventory(endpoints)
    summary = {
        "requests": 0,
        "endpoints": len(endpoints),
        "observations": len(findings),
        "mode": "openapi-static-review",
        "note": "Review prompts only; no target requests were sent and no vulnerability was confirmed.",
    }
    scan_id = str(uuid4())
    json_name, html_name = write_report(
        target={"name": target.name, "base_url": target.base_url},
        scan_id=scan_id,
        summary=summary,
        findings=findings,
    )
    scan = ScanRecord(
        id=scan_id,
        target_id=target_id,
        status="completed",
        summary=summary,
        report_json=json_name,
        report_html=html_name,
    )
    db.add(scan)
    db.flush()
    db.add_all(
        FindingRecord(
            id=finding.id,
            scan_id=scan_id,
            title=finding.title,
            endpoint=finding.endpoint,
            method=finding.method,
            parameter=finding.parameter,
            cwe_id=finding.cwe_id,
            impact=finding.impact,
            cvss_score=finding.cvss_score,
            description=finding.description,
            severity=finding.severity.value,
            confidence=finding.confidence,
            status=finding.status.value,
            evidence=finding.evidence.model_dump(mode="json"),
            remediation=finding.remediation,
        )
        for finding in findings
    )
    db.commit()
    return {
        "scan": _scan_json(scan),
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "reports": {
            "json": f"/api/reports/{scan_id}/download?format=json",
            "html": f"/api/reports/{scan_id}/download?format=html",
        },
    }


@router.post("/targets/{target_id}/analyze-har", status_code=201)
async def analyze_har_capture(
    target_id: str,
    capture: UploadFile = File(...),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    from app.database.models import EndpointRecord, FindingRecord, ScanRecord, TargetRecord
    from app.modules.har_analysis import HARAnalysisError, analyze_har
    from app.reports.generator import write_report

    target = db.get(TargetRecord, target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Target not found")
    maximum = get_settings().max_request_body_bytes
    document = await capture.read(maximum + 1)
    if len(document) > maximum:
        raise HTTPException(status_code=413, detail="HAR archive exceeds the configured size limit")
    try:
        endpoints, findings, summary = analyze_har(document, target_url=target.base_url)
    except HARAnalysisError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    existing = {
        (endpoint.method, endpoint.path): endpoint
        for endpoint in db.scalars(
            select(EndpointRecord).where(EndpointRecord.target_id == target_id)
        )
    }
    for data in endpoints:
        key = (data["method"], data["path"])
        endpoint = existing.get(key)
        if endpoint is None:
            db.add(EndpointRecord(target_id=target_id, **data))
        elif endpoint.source == "suggested":
            for name, value in data.items():
                setattr(endpoint, name, value)

    scan_id = str(uuid4())
    json_name, html_name = write_report(
        target={"name": target.name, "base_url": target.base_url},
        scan_id=scan_id,
        summary=summary,
        findings=findings,
    )
    scan = ScanRecord(
        id=scan_id,
        target_id=target_id,
        status="completed",
        summary=summary,
        report_json=json_name,
        report_html=html_name,
    )
    db.add(scan)
    db.flush()
    db.add_all(
        FindingRecord(
            id=finding.id,
            scan_id=scan_id,
            title=finding.title,
            endpoint=finding.endpoint,
            method=finding.method,
            parameter=finding.parameter,
            cwe_id=finding.cwe_id,
            impact=finding.impact,
            cvss_score=finding.cvss_score,
            description=finding.description,
            severity=finding.severity.value,
            confidence=finding.confidence,
            status=finding.status.value,
            evidence=finding.evidence.model_dump(mode="json"),
            remediation=finding.remediation,
        )
        for finding in findings
    )
    db.commit()
    return {
        "scan": _scan_json(scan),
        "findings": [finding.model_dump(mode="json") for finding in findings],
        "reports": {
            "json": f"/api/reports/{scan_id}/download?format=json",
            "html": f"/api/reports/{scan_id}/download?format=html",
        },
    }


@router.get("/findings")
def list_findings(
    severity: str | None = None,
    status: str | None = None,
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    from app.database.models import FindingRecord

    query = select(FindingRecord).order_by(FindingRecord.created_at.desc())
    if severity:
        query = query.where(FindingRecord.severity == severity)
    if status:
        query = query.where(FindingRecord.status == status)
    return [_finding_json(item) for item in db.scalars(query)]


@router.get("/reports")
def list_reports(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    from app.database.models import ScanRecord, TargetRecord

    scans = db.scalars(
        select(ScanRecord).order_by(ScanRecord.started_at.desc()).where(ScanRecord.report_json.is_not(None))
    )
    targets = {target.id: target.name for target in db.scalars(select(TargetRecord))}
    return [
        {
            **_scan_json(scan),
            "target_name": targets.get(scan.target_id, "Unknown target"),
            "json_url": f"/api/reports/{scan.id}/download?format=json",
            "html_url": f"/api/reports/{scan.id}/download?format=html",
        }
        for scan in scans
    ]


@router.get("/reports/{scan_id}/download")
def download_report(
    scan_id: str,
    format: str = Query(pattern="^(json|html)$"),
    db: Session = Depends(get_db),
) -> FileResponse:
    from app.database.models import ScanRecord

    scan = db.get(ScanRecord, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Report not found")
    report_name = scan.report_json if format == "json" else scan.report_html
    if not report_name or Path(report_name).name != report_name:
        raise HTTPException(status_code=404, detail="Report file not found")
    path = project_root() / "reports" / "generated" / report_name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report file not found")
    media_type = "application/json" if format == "json" else "text/html"
    return FileResponse(path, media_type=media_type, filename=report_name)


def _target_json(target: Any, endpoint_count: int) -> dict[str, Any]:
    return {
        "id": target.id,
        "name": target.name,
        "base_url": target.base_url,
        "endpoint_count": endpoint_count,
        "created_at": target.created_at.isoformat(),
    }


def _endpoint_json(endpoint: Any) -> dict[str, Any]:
    return {
        "id": endpoint.id,
        "target_id": endpoint.target_id,
        "method": endpoint.method,
        "path": endpoint.path,
        "operation_id": endpoint.operation_id,
        "summary": endpoint.summary,
        "tags": endpoint.tags,
        "query_parameters": endpoint.query_parameters,
        "header_parameters": endpoint.header_parameters,
        "body_required": endpoint.body_required,
        "auth_required": endpoint.auth_required,
        "source": endpoint.source,
    }


def _scan_json(scan: Any) -> dict[str, Any]:
    return {
        "id": scan.id,
        "target_id": scan.target_id,
        "status": scan.status,
        "summary": scan.summary,
        "started_at": scan.started_at.isoformat(),
        "report_json": scan.report_json,
        "report_html": scan.report_html,
    }


def _finding_json(finding: Any) -> dict[str, Any]:
    return {
        "id": finding.id,
        "scan_id": finding.scan_id,
        "title": finding.title,
        "endpoint": finding.endpoint,
        "method": finding.method,
        "parameter": finding.parameter,
        "cwe_id": finding.cwe_id,
        "impact": finding.impact,
        "cvss_score": finding.cvss_score,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "status": finding.status,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "created_at": finding.created_at.isoformat(),
    }


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
