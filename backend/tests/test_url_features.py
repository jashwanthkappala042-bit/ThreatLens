"""Tests for URL feature/brand matching safety."""

from __future__ import annotations

from app.detection.url_features import extract_url_features, url_feature_findings, registrable_domain, BRAND_REGISTRY


def test_registrable_domain_handles_common_second_level_suffix():
    assert registrable_domain("www.example.co.in") == "example.co.in"
    assert registrable_domain("login.example.com") == "example.com"


def test_official_seed_domain_not_flagged_as_brand_impersonation():
    # Use a non-bank brand from the seed registry to avoid bank-specific scoring assumptions.
    features = extract_url_features("https://www.paypal.com/signin")
    findings = url_feature_findings(features)
    ids = {f["indicator_id"] for f in findings}
    assert "url_brand_hostname" not in ids


def test_lookalike_deceptive_subdomain_is_flagged():
    features = extract_url_features("https://paypal.com.security-check.example.com/login")
    findings = url_feature_findings(features)
    ids = {f["indicator_id"] for f in findings}
    assert "url_brand_hostname" in ids


def test_misspelled_brand_like_domain_is_flagged_when_brand_token_present():
    # contains brand token but not official domain
    features = extract_url_features("https://paypal-login-secure.example.com/account")
    findings = url_feature_findings(features)
    ids = {f["indicator_id"] for f in findings}
    assert "url_brand_hostname" in ids


def test_brand_registry_has_metadata():
    assert BRAND_REGISTRY
    for name, entry in BRAND_REGISTRY.items():
        assert "domains" in entry
        assert "source" in entry
        assert "verified_at" in entry
        assert "verification_status" in entry
