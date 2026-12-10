"""Central, documented and testable risk-assessment policy.

The engine does not average unrelated scores. It:

1. Groups explainable findings by category.
2. Combines findings within a category with diminishing returns
   (highest + 1/2 second + 1/4 of the rest).
3. Sums category contributions, capped at 100.00.
4. Deduplicates repeated evidence.
5. Applies documented verdict thresholds.
6. Refuses to imply safety when essential analysis stages failed or no
   content could be extracted.

The resulting score is explicitly heuristic and uncalibrated.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Iterable

CLASSIFICATION_LABELS = {
    "no_significant_indicators": "Low Risk",
    "suspicious": "Suspicious",
    "high_risk": "High Risk",
    "malicious": "Critical Risk",
    "unknown": "Inconclusive",
}

RISK_LEVELS = {
    "no_significant_indicators": "low",
    "suspicious": "medium",
    "high_risk": "high",
    "malicious": "critical",
    "unknown": "unknown",
}

# Configurable heuristic verdict thresholds (evaluation defaults).
CRITICAL_THRESHOLD = 80.0
HIGH_RISK_THRESHOLD = 50.0
SUSPICIOUS_THRESHOLD = 20.0

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

_URL_KEY_STAGES = {"Static URL inspection", "HTTP inspection"}
_EMAIL_KEY_STAGES = {"Text heuristics"}
_IMAGE_KEY_STAGES = {"Image validation"}


def _combine_category(weights: Iterable[float]) -> float:
    weights = sorted((float(w) for w in weights if float(w) > 0), reverse=True)
    if not weights:
        return 0.0
    total = weights[0]
    if len(weights) > 1:
        total += weights[1] * 0.5
    if len(weights) > 2:
        total += sum(weights[2:]) * 0.25
    return total


def _dedupe(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate by indicator id; keep highest-weight instance.

    Also suppress near-duplicate evidence where the same indicator is emitted
    twice with different ids by falling back to category+title+evidence key.
    """
    best: dict[str, dict[str, Any]] = {}
    for item in findings:
        if not isinstance(item, dict) or not item.get("title"):
            continue
        key = str(item.get("indicator_id") or f"{item.get('category')}:{item.get('title')}")
        # Secondary key catches same evidence emitted under different IDs.
        evidence = item.get("evidence") or {}
        secondary = (
            str(item.get("category", "")),
            str(item.get("title", "")),
            str(evidence.get("hostname", "")),
            str(evidence.get("url", "")),
            str(evidence.get("final_host", "")),
        )
        existing = best.get(key)
        if existing is None or float(item.get("weight", 0)) > float(existing.get("weight", 0)):
            best[key] = item
        # Also collapse exact secondary duplicates with different IDs.
        sec_key = "secondary:" + "|".join(secondary)
        if sec_key != "secondary:||||":
            existing_sec = best.get(sec_key)
            if existing_sec is None or float(item.get("weight", 0)) > float(existing_sec.get("weight", 0)):
                # Keep under primary key but mark secondary seen.
                best[sec_key] = {"_alias_for": key}
            else:
                # Drop weaker duplicate.
                if existing is not None and key != sec_key:
                    # If this item is weaker than an existing secondary match, skip.
                    pass
    # Remove alias markers and collect.
    cleaned: dict[str, dict[str, Any]] = {}
    for k, v in best.items():
        if k.startswith("secondary:"):
            continue
        cleaned[k] = v
    # Final pass: collapse by (category,title,hostname) keeping strongest.
    by_evidence: dict[tuple, dict[str, Any]] = {}
    for item in cleaned.values():
        ev = item.get("evidence") or {}
        sig = (
            str(item.get("category", "")),
            str(item.get("title", "")),
            str(ev.get("hostname", "")),
            str(ev.get("registrable_domain", "")),
        )
        cur = by_evidence.get(sig)
        if cur is None or float(item.get("weight", 0)) > float(cur.get("weight", 0)):
            by_evidence[sig] = item

    values = list(by_evidence.values())
    # Avoid double-counting: if we have the stronger brand+password combo,
    # suppress the weaker standalone brand-hostname indicator for same host.
    has_combo = any(str(v.get("indicator_id")) == "html_brand_password_combo" for v in values)
    if has_combo:
        values = [v for v in values if str(v.get("indicator_id")) != "url_brand_hostname"]

    # Avoid double-counting URL title brand claim when same brand-hostname evidence exists.
    has_brand_host = any(str(v.get("indicator_id")) == "url_brand_hostname" for v in values) or has_combo
    if has_brand_host:
        values = [v for v in values if str(v.get("indicator_id")) != "url_title_brand_mismatch"]

    return sorted(
        values,
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity", "low")), 5),
            -float(f.get("weight", 0)),
            str(f.get("title", "")),
        ),
    )


def _category_scores(findings: list[dict[str, Any]]) -> tuple[float, list[dict[str, Any]]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for item in findings:
        groups.setdefault(str(item.get("category", "general")), []).append(item)
    breakdown: list[dict[str, Any]] = []
    total = 0.0
    for category, items in groups.items():
        score = _combine_category(float(i.get("weight", 0)) for i in items)
        if score <= 0:
            continue
        total += score
        breakdown.append(
            {
                "category": category,
                "score": round(score, 2),
                "indicator_count": len(items),
                "indicators": [i.get("title") for i in items],
            }
        )
    breakdown.sort(key=lambda c: c["score"], reverse=True)
    return min(100.0, total), breakdown


def _stages_summary(stages: list[dict[str, Any]]) -> dict[str, Any]:
    attempted = [s for s in stages if s.get("status") != "skipped"]
    completed = [s for s in attempted if s.get("status") in {"completed", "partial"}]
    ratio = len(completed) / len(attempted) if attempted else 0.0
    return {
        "attempted": len(attempted),
        "completed": len(completed),
        "ratio": round(ratio, 2),
        "stages": stages,
    }


def _essential_failed(input_type: str, stages: list[dict[str, Any]]) -> list[str]:
    key = {
        "url": _URL_KEY_STAGES,
        "email": _EMAIL_KEY_STAGES,
        "image": _IMAGE_KEY_STAGES,
    }.get(input_type, set())
    failed: list[str] = []
    for stage in stages:
        name = str(stage.get("name", ""))
        if name in key and stage.get("status") in {"failed", "unavailable"}:
            failed.append(name)
    return failed


def _has_supporting_evidence(findings: list[dict[str, Any]], indicator_id: str) -> bool:
    """True when there is at least one other non-info finding outside the same indicator."""
    for item in findings:
        if str(item.get("indicator_id")) == indicator_id:
            continue
        if str(item.get("severity", "info")) in {"low", "medium", "high", "critical"}:
            if float(item.get("weight", 0)) > 0:
                return True
    return False


def _ml_disagreement(
    input_type: str,
    analysis: dict[str, Any],
    findings: list[dict[str, Any]],
) -> list[str]:
    ml = analysis.get("ml") or {}
    if not ml.get("available"):
        return []
    prediction = str(ml.get("predicted_label", "")).lower()
    probability = ml.get("probability")
    if probability is None:
        return []
    try:
        probability = float(probability)
    except (TypeError, ValueError):
        return []

    heuristic_findings = [f for f in findings if f.get("source") != "ml"]
    heuristic_score, _ = _category_scores(heuristic_findings)
    if heuristic_score >= HIGH_RISK_THRESHOLD:
        heuristic_class = "risky"
    elif heuristic_score >= SUSPICIOUS_THRESHOLD:
        heuristic_class = "suspicious"
    else:
        heuristic_class = "low"

    ml_class = "suspicious" if prediction in {"phishing", "malicious", "spam", "smishing", "1"} else "low"
    if probability >= 0.75:
        ml_class = "risky"
    if ml_class == "risky" and heuristic_class == "low":
        return [
            "The machine-learning classifier scored this input as higher risk while rule-based "
            "indicators were limited. Treat the model output as an uncalibrated signal, not proof."
        ]
    if ml_class == "low" and heuristic_class in {"suspicious", "risky"}:
        return [
            "The machine-learning classifier did not flag this input, while rule-based indicators "
            "were present. The engines disagree; review the listed indicators manually."
        ]
    return []


def _recommendations(input_type: str, classification: str) -> list[str]:
    common = {
        "malicious": [
            "Do not enter credentials, payment details or personal information on the inspected content.",
            "Do not download or run files from this source.",
            "If you already interacted with it, change affected passwords and enable multi-factor authentication.",
            "Report the incident to the relevant platform and, in India, consider https://cybercrime.gov.in/.",
        ],
        "high_risk": [
            "Do not enter credentials, payment details or personal information on the inspected content.",
            "Verify the destination independently using an official app or a website address you type yourself.",
            "If you already interacted with it, change affected passwords and enable multi-factor authentication.",
        ],
        "suspicious": [
            "Verify the request independently using an official app or a website address you type yourself.",
            "Avoid clicking links until the destination is confirmed by another channel.",
            "Do not share passwords, one-time codes or payment details.",
        ],
        "no_significant_indicators": [
            "No significant indicators were found, but this is not a guarantee of safety.",
            "Confirm unexpected requests through an official channel before acting.",
            "Keep your browser and security software up to date.",
        ],
        "unknown": [
            "The available evidence is insufficient for a reliable assessment.",
            "Retry the scan later or inspect the content manually using trusted tools.",
            "Do not treat an inconclusive result as a clean result.",
        ],
    }[classification]

    if input_type == "email":
        common = [
            "Do not reply to the message or send additional information.",
            "Report the message as phishing to your email provider.",
            *common,
        ]
    elif input_type == "image":
        common = [
            "Do not scan QR codes from untrusted sources unless you intend to visit the destination.",
            "Preview the decoded destination before opening it, and never open it on a work device.",
            *common,
        ]
    elif input_type == "url":
        common = [
            "Type the organisation's official address manually instead of following the link.",
            *common,
        ]
    return common[:6]


def assess(
    input_type: str,
    analysis: dict[str, Any],
    findings_in: list[dict[str, Any]],
) -> dict[str, Any]:
    findings = _dedupe(findings_in)
    stages = [s for s in (analysis.get("stages") or []) if isinstance(s, dict)]
    trace: list[str] = []

    raw_score, breakdown = _category_scores(findings)
    score = min(100.0, round(raw_score, 2))
    trace.append(f"Category contributions sum to {score:.2f} (heuristic, capped at 100.00).")

    # Escalation rule (documented, not a blanket floor): critical evidence is
    # escalated when corroborated by another independent indicator.
    critical_findings = [f for f in findings if str(f.get("severity")) == "critical" and float(f.get("weight", 0)) > 0]
    corroborated_critical = False
    for cf in critical_findings:
        others = [f for f in findings if f is not cf and float(f.get("weight", 0)) > 0 and str(f.get("severity")) != "info"]
        if others:
            corroborated_critical = True
            break
    if corroborated_critical and score < HIGH_RISK_THRESHOLD:
        trace.append(
            "Escalation applied: corroborated critical evidence present; score raised to at least the High Risk threshold."
        )
        score = max(score, HIGH_RISK_THRESHOLD)
    elif critical_findings and score < SUSPICIOUS_THRESHOLD:
        trace.append("Escalation applied: critical evidence present; score raised to at least Suspicious.")
        score = max(score, SUSPICIOUS_THRESHOLD)

    # Strong corroborated critical+credential evidence can reach Critical Risk.
    has_critical_cred = any(str(f.get("category")) == "credential_theft" and str(f.get("severity")) == "critical" for f in findings)
    high_support = [f for f in findings if str(f.get("severity")) in {"high", "critical"} and f not in critical_findings]
    if has_critical_cred and len(high_support) >= 1 and score < CRITICAL_THRESHOLD and score >= HIGH_RISK_THRESHOLD:
        # Bump toward critical when there is critical credential evidence plus another high/critical indicator.
        score = max(score, min(100.0, round(score + 15.0, 2)))
        trace.append("Critical credential evidence corroborated by additional high-severity indicator; score increased by 15.00.")

    score = min(100.0, round(score, 2))

    essential_failed = _essential_failed(input_type, stages)
    content_extracted = analysis.get("content_extracted")
    insufficient = False
    insufficient_reason = ""

    if input_type == "image" and content_extracted is False:
        insufficient = True
        insufficient_reason = (
            "The image was readable, but no QR content or OCR text could be extracted, so the "
            "visible content could not be assessed."
        )
    if essential_failed and score < SUSPICIOUS_THRESHOLD:
        insufficient = True
        if not insufficient_reason:
            insufficient_reason = (
                "Essential analysis stage(s) did not complete: "
                + ", ".join(essential_failed)
                + "."
            )
    if not findings and not insufficient and input_type == "url":
        # No static indicators is fine only if the page was actually retrieved.
        http_stage = next((s for s in stages if s.get("name") == "HTTP inspection"), None)
        if http_stage is None or http_stage.get("status") not in {"completed", "partial"}:
            insufficient = True
            insufficient_reason = (
                "The page could not be retrieved, so the absence of indicators is not informative."
            )

    if insufficient:
        classification = "unknown"
    elif score >= CRITICAL_THRESHOLD:
        classification = "malicious"
    elif score >= HIGH_RISK_THRESHOLD:
        classification = "high_risk"
    elif score >= SUSPICIOUS_THRESHOLD:
        classification = "suspicious"
    else:
        classification = "no_significant_indicators"

    trace.append(
        f"Thresholds: >= {CRITICAL_THRESHOLD:.2f} Critical Risk, >= {HIGH_RISK_THRESHOLD:.2f} High Risk, "
        f">= {SUSPICIOUS_THRESHOLD:.2f} Suspicious, below {SUSPICIOUS_THRESHOLD:.2f} Low Risk; "
        "insufficient evidence => Inconclusive."
    )
    trace.append(f"Final heuristic score: {score:.2f} / 100.00.")
    if insufficient_reason:
        trace.append(f"Insufficient-evidence rule applied: {insufficient_reason}")

    quality = _stages_summary(stages)
    categories_with_findings = len([c for c in breakdown if c["score"] >= 5])
    if categories_with_findings >= 3 and quality["ratio"] >= 0.75:
        confidence_level = "high"
    elif categories_with_findings >= 2 and quality["ratio"] >= 0.5:
        confidence_level = "moderate"
    else:
        confidence_level = "low"
    if classification == "unknown":
        confidence_level = "low"

    display_score = round(min(100.0, max(0.0, score)), 2)

    subject = {
        "url": "the URL and, where reachable, the page it serves",
        "email": "the supplied message text and extracted links",
        "image": "the uploaded image content and extracted links",
    }.get(input_type, "the submitted content")

    summaries = {
        "malicious": (
            f"Strong indicators were found for {subject}. The evidence supports treating this as "
            "critical risk, although an automated assessment cannot prove malicious intent."
        ),
        "high_risk": (
            f"Multiple concerning indicators were found for {subject}. The evidence supports treating this as "
            "high risk, but it is not proof of malicious intent."
        ),
        "suspicious": (
            f"Some indicators were found for {subject}. Treat it with caution and verify through "
            "an official channel before interacting."
        ),
        "no_significant_indicators": (
            f"No significant indicators were detected for {subject} in the stages that completed. "
            "This is not a guarantee of safety."
        ),
        "unknown": (
            f"The assessment for {subject} is inconclusive. {insufficient_reason or 'Not enough reliable evidence was available.'}"
        ),
    }

    limitations = list(dict.fromkeys(list(analysis.get("limitations") or [])))
    limitations.append(
        "The risk score is a heuristic, uncalibrated score derived from indicators; it is not a "
        "probability of maliciousness."
    )
    for stage in stages:
        if stage.get("status") in {"failed", "unavailable"}:
            limitations.append(f"{stage.get('name')}: {stage.get('detail', 'not available')}")
    if insufficient_reason:
        limitations.append(insufficient_reason)
    limitations = list(dict.fromkeys(limitations))

    ml = analysis.get("ml") or {}
    engine_results: list[dict[str, Any]] = []
    for stage in stages:
        engine_results.append(
            {
                "name": stage.get("name"),
                "status": stage.get("status"),
                "detail": stage.get("detail", ""),
            }
        )
    if ml.get("available"):
        calibration = "calibrated" if ml.get("calibrated") else "uncalibrated"
        engine_results.append(
            {
                "name": "ML text classifier" if input_type == "email" else "ML classifier",
                "status": "completed",
                "detail": (
                    f"Predicted '{ml.get('predicted_label')}' with an {calibration} model score of "
                    f"{ml.get('probability')}. Model score is not the heuristic risk score."
                ),
            }
        )
    elif ml:
        engine_results.append(
            {
                "name": "ML classifier",
                "status": "unavailable",
                "detail": ml.get("reason", "Model artifact not available."),
            }
        )

    result = {
        "classification": classification,
        "classification_label": CLASSIFICATION_LABELS[classification],
        "risk_score": display_score,
        "risk_level": RISK_LEVELS[classification],
        "score_kind": "heuristic_uncalibrated",
        "summary": summaries[classification],
        "confidence": {
            "level": confidence_level,
            "calibrated": False,
            "explanation": (
                "Confidence reflects the number of independent indicator categories and completed "
                "analysis stages. It is not a statistical probability."
            ),
        },
        "supporting_findings": findings,
        "categories": breakdown,
        "stages": stages,
        "evidence_quality": quality,
        "decision_trace": trace,
        "limitations": limitations,
        "recommended_actions": _recommendations(input_type, classification),
        "engine_results": engine_results,
        "disagreements": _ml_disagreement(input_type, analysis, findings),
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    }
    return result
