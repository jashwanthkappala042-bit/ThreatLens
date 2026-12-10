"""Unit tests for the documented risk-scoring policy."""

from __future__ import annotations

from app.detection.findings import finding
from app.detection import risk_engine


def assess_url(findings):
    return risk_engine.assess(
        "url",
        {
            "stages": [
                {"name": "Static URL inspection", "status": "completed", "detail": "ok"},
                {"name": "HTTP inspection", "status": "completed", "detail": "ok"},
            ],
            "limitations": [],
        },
        findings,
    )


def test_empty_findings_returns_low_risk():
    result = assess_url([])
    assert result["classification"] == "no_significant_indicators"
    assert result["classification_label"] == "Low Risk"
    assert result["risk_score"] == 0.0
    assert result["confidence"]["level"] in {"low", "moderate", "high"}
    assert result["confidence"]["calibrated"] is False


def test_single_high_finding_is_not_automatically_high_risk():
    result = assess_url(
        [
            finding(
                "test_ip_literal",
                "IP literal host",
                "URL uses an IP address.",
                "high",
                "infrastructure",
                "heuristic",
            )
        ]
    )
    # No blanket floor: one high (weight 22) should be Suspicious, not forced to >=40/High Risk.
    assert result["risk_score"] == 22.0
    assert result["classification"] == "suspicious"


def test_critical_finding_with_corroboration_escalates():
    result = assess_url(
        [
            finding("test_critical", "Critical signal", "A critical indicator.", "critical", "credential_theft", "html"),
            finding("test_support", "Supporting signal", "Another indicator.", "medium", "infrastructure", "static"),
        ]
    )
    assert result["risk_score"] >= 50.0
    assert result["classification"] in {"high_risk", "malicious"}


def test_categories_combine_with_diminishing_returns_not_averaging():
    findings = [
        finding("a", "A", "desc", "medium", "one", "heuristic"),
        finding("b", "B", "desc", "medium", "one", "heuristic"),
        finding("c", "C", "desc", "medium", "two", "heuristic"),
    ]
    result = assess_url(findings)
    # category one = 12 + 6 = 18, category two = 12; total 30.
    assert result["risk_score"] == 30.0
    assert result["classification"] == "suspicious"


def test_duplicate_findings_do_not_inflate_score():
    one = assess_url([finding("dup", "Same", "desc", "high", "obfuscation", "static", evidence={"hostname": "x.test"})])
    two = assess_url([
        finding("dup", "Same", "desc", "high", "obfuscation", "static", evidence={"hostname": "x.test"}),
        finding("dup", "Same", "desc", "high", "obfuscation", "static", evidence={"hostname": "x.test"}),
    ])
    assert one["risk_score"] == two["risk_score"] == 22.0


def test_generic_obfuscation_alone_is_not_high_risk():
    result = assess_url([
        finding(
            "html_obfuscated_js",
            "Potentially obfuscating JavaScript patterns",
            "Generic JS patterns.",
            "low",
            "obfuscation",
            "html",
            weight=2.0,
            evidence={"patterns": ["eval()"]},
        )
    ])
    assert result["risk_score"] < 50.0
    assert result["classification"] in {"no_significant_indicators", "suspicious"}


def test_failed_essential_stages_force_inconclusive():
    result = risk_engine.assess(
        "url",
        {
            "stages": [
                {"name": "Static URL inspection", "status": "completed", "detail": ""},
                {"name": "HTTP inspection", "status": "failed", "detail": "timeout"},
            ],
            "limitations": [],
        },
        [
            finding(
                "test_generic",
                "A low-specificity marker",
                "Should not produce a safe verdict when retrieval failed.",
                "low",
                "obfuscation",
                "static",
            )
        ],
    )
    assert result["classification"] == "unknown"
    assert result["classification_label"] == "Inconclusive"
    assert any("insufficient" in a.lower() or "inconclusive" in a.lower() for a in result["limitations"] + [result["summary"]])


def test_image_without_extractable_content_is_inconclusive():
    result = risk_engine.assess(
        "image",
        {
            "content_extracted": False,
            "stages": [{"name": "Image validation", "status": "completed", "detail": "ok"}],
            "limitations": [],
        },
        [],
    )
    assert result["classification"] == "unknown"
    assert "not a clean result" in " ".join(result["limitations"]).lower() or "inconclusive" in result["summary"].lower()


def test_assessment_explains_heuristic_limits():
    result = assess_url([finding("test", "Test", "desc", "low", "general", "static")])
    assert result["score_kind"] == "heuristic_uncalibrated"
    assert "not a probability" in result["summary"].lower() or "not a probability" in " ".join(result["limitations"]).lower()


def test_recommendations_are_input_specific():
    result = risk_engine.assess(
        "email",
        {"stages": [{"name": "Text heuristics", "status": "completed", "detail": ""}], "limitations": []},
        [
            finding("test_critical", "Critical signal", "A critical indicator.", "critical", "credential_theft", "html"),
            finding("test_support", "Supporting signal", "Another indicator.", "high", "credential_theft", "heuristic"),
        ],
    )
    assert result["classification"] in {"high_risk", "malicious"}
    assert "Report the message as phishing to your email provider." in result["recommended_actions"]


def test_score_is_bounded_and_two_decimal_precision():
    many = [finding(f"id{i}", f"t{i}", "d", "high", "cat"+str(i%5), "static") for i in range(50)]
    result = assess_url(many)
    assert 0.0 <= result["risk_score"] <= 100.0
    assert result["risk_score"] == round(result["risk_score"], 2)
