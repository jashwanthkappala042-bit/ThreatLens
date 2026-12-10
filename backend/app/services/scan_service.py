"""Scan orchestration and persistence."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

from flask import current_app

from ..database import get_session
from ..detection import risk_engine
from ..models import Scan, ScanFinding, utcnow
from ..scanners.email_scanner import analyze_email
from ..scanners.image_scanner import analyze_image
from ..scanners.url_scanner import analyze_url
from ..utils.text import clamp, extract_urls, normalize_whitespace


def _persist(
    *,
    input_type: str,
    input_label: str,
    input_preview: str,
    analysis: dict[str, Any],
    assessment: dict[str, Any],
    user_id: int | None,
) -> Scan:
    session = get_session()
    findings = assessment.get("supporting_findings") or []
    analysis = dict(analysis)
    analysis["assessment"] = assessment

    scan = Scan(
        id=str(uuid.uuid4()),
        user_id=user_id,
        input_type=input_type,
        input_label=clamp(input_label, 500),
        input_preview=clamp(input_preview, 2000),
        status="completed",
        classification=assessment["classification"],
        risk_score=round(float(assessment["risk_score"]), 2),
        risk_level=assessment["risk_level"],
        summary=clamp(assessment["summary"], 2000),
        findings_count=len(findings),
        analysis=analysis,
        created_at=utcnow(),
        completed_at=utcnow(),
    )
    session.add(scan)
    for item in findings:
        session.add(
            ScanFinding(
                scan_id=scan.id,
                indicator_id=clamp(str(item.get("indicator_id", "")), 100),
                title=clamp(str(item.get("title", "")), 200),
                description=clamp(str(item.get("description", "")), 2000),
                category=clamp(str(item.get("category", "general")), 60),
                severity=clamp(str(item.get("severity", "low")), 20),
                source=clamp(str(item.get("source", "heuristic")), 30),
                weight=float(item.get("weight", 0)),
                evidence=item.get("evidence") or {},
            )
        )
    session.commit()
    return scan


def run_url_scan(url: str, user_id: int | None) -> Scan:
    analysis = analyze_url(url)
    assessment = risk_engine.assess("url", analysis, analysis.get("signals") or [])
    http = analysis.get("http") or {}
    preview_parts = [analysis.get("normalized_url", "")]
    if http.get("available"):
        preview_parts.append(
            f"HTTP {http.get('status_code')} · {http.get('content_type') or 'unknown content type'}"
        )
    html = analysis.get("html") or {}
    if html.get("title"):
        preview_parts.append(html["title"])
    return _persist(
        input_type="url",
        input_label=analysis.get("normalized_url", url),
        input_preview=" · ".join(part for part in preview_parts if part),
        analysis=analysis,
        assessment=assessment,
        user_id=user_id,
    )


def run_email_scan(
    subject: str,
    sender: str,
    body: str,
    user_id: int | None,
    attachment_analysis: dict[str, Any] | None = None,
) -> Scan:
    analysis = analyze_email(subject, sender, body)
    signals = list(analysis.get("signals") or [])
    limitations = list(analysis.get("limitations") or [])
    stages = list(analysis.get("stages") or [])

    if attachment_analysis:
        file_results = list(attachment_analysis.get("file_results") or [])
        attachment_findings = list(attachment_analysis.get("findings") or [])
        attachment_urls = list(attachment_analysis.get("extracted_urls") or [])
        analysis["file_results"] = file_results
        analysis["attachments"] = attachment_analysis.get("attachments") or {}
        analysis["attachment_extracted_urls"] = attachment_urls
        if attachment_findings:
            signals.extend(attachment_findings)
        # Merge attachment URL results into top-level url_results without
        # duplicating the same URL object.
        existing_url_results = list(analysis.get("url_results") or [])
        seen_urls = {str(item.get("url", "")).lower() for item in existing_url_results}
        for file_result in file_results:
            for url_result in file_result.get("url_results") or []:
                key = str(url_result.get("url", "")).lower()
                if key and key in seen_urls:
                    continue
                if key:
                    seen_urls.add(key)
                existing_url_results.append(url_result)
        if existing_url_results:
            analysis["url_results"] = existing_url_results
        # Merge extracted URLs.
        merged_urls = list(dict.fromkeys([*(analysis.get("extracted_urls") or []), *attachment_urls]))
        if merged_urls:
            analysis["extracted_urls"] = merged_urls
        # Stages / limitations.
        for file_result in file_results:
            file_name = file_result.get("file_name", "attachment")
            file_status = file_result.get("status", "unknown")
            stages.append(
                {
                    "name": f"Attachment analysis: {file_name}",
                    "status": "completed" if file_status == "analysed" else "failed",
                    "detail": (
                        f"Status: {file_status}. "
                        f"{len(file_result.get('findings') or [])} indicator(s), "
                        f"{len(file_result.get('extracted_urls') or [])} extracted URL(s)."
                    ),
                }
            )
            for limitation in file_result.get("limitations") or []:
                limitations.append(f"{file_name}: {limitation}")
        # If there was no message text, make that explicit.
        if not (subject.strip() or sender.strip() or (body or "").strip()):
            limitations.append("No message body was supplied; analysis used uploaded file content only.")

        analysis["signals"] = signals
        analysis["limitations"] = list(dict.fromkeys(limitations))
        analysis["stages"] = stages

    assessment = risk_engine.assess("email", analysis, signals)

    label = subject.strip() or sender.strip() or normalize_whitespace(body)[:120]
    if not label and attachment_analysis:
        names = [r.get("file_name") for r in (attachment_analysis.get("file_results") or []) if r.get("file_name")]
        label = names[0] if len(names) == 1 else f"{len(names)} attached files"
    label = label or "Email / message"

    preview = normalize_whitespace(body)[:300]
    if not preview and attachment_analysis:
        names = [r.get("file_name") for r in (attachment_analysis.get("file_results") or []) if r.get("file_name")]
        preview = f"Attached files: {', '.join(names[:5])}"
    if not preview:
        preview = "No message body supplied."
    return _persist(
        input_type="email",
        input_label=label,
        input_preview=preview,
        analysis=analysis,
        assessment=assessment,
        user_id=user_id,
    )


def run_image_scan(data: bytes, filename: str, declared_type: str, user_id: int | None) -> Scan:
    analysis = analyze_image(data, filename, declared_type)
    assessment = risk_engine.assess("image", analysis, analysis.get("signals") or [])
    extracted = analysis.get("extracted_text") or ""
    preview = normalize_whitespace(extracted)[:300]
    if not preview:
        preview = "No text or QR content was extracted from the image."
    return _persist(
        input_type="image",
        input_label=filename,
        input_preview=preview,
        analysis=analysis,
        assessment=assessment,
        user_id=user_id,
    )


def scan_access_allowed(scan: Scan, user) -> bool:
    if scan.user_id is None:
        return True  # Anonymous scans are retrievable by their unguessable UUID.
    if user is None:
        return False
    return scan.user_id == user.id or bool(getattr(user, "is_admin", False))


def preview_extracted_urls(text: str) -> list[str]:
    return extract_urls(text, limit=10)


def model_capabilities() -> dict[str, Any]:
    """Report configured model artifacts without loading them into memory."""

    config = current_app.config

    def artifact_status(config_key: str) -> dict[str, Any]:
        path_value = str(config.get(config_key, ""))
        path = Path(path_value)

        if path.is_file():
            return {
                "available": True,
                "reason": "Model artifact found. Loading is deferred until inference.",
            }

        return {
            "available": False,
            "reason": "No trained model artifact is configured.",
        }

    return {
        "url_model": artifact_status("URL_MODEL_PATH"),
        "email_model": artifact_status("EMAIL_MODEL_PATH"),
        "sms_model": artifact_status("SMS_MODEL_PATH"),
    }
