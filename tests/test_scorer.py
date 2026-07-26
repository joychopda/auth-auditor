from auditor.core.models import Finding, ServerReport, Severity


def _finding(check: str, severity: Severity, confidence: float = 1.0) -> Finding:
    return Finding(check=check, title="t", severity=severity, confidence=confidence, tier="static", evidence="e")


def test_clean_report_has_zero_score():
    report = ServerReport(target="x").finalize()
    assert report.risk_score == 0
    assert report.verdict == "clean"


def test_single_critical_finding_is_critical_verdict():
    report = ServerReport(target="x", findings=[_finding("missing_auth_guard", Severity.CRITICAL)])
    report.finalize()
    assert report.verdict == "critical"


def test_repeated_same_check_findings_decay():
    """Score should track variety of distinct gaps, not raw finding count —
    5 identical-check findings should score well below 5x a single finding."""
    one = ServerReport(target="x", findings=[_finding("missing_auth_guard", Severity.HIGH)]).finalize()
    five = ServerReport(
        target="x", findings=[_finding("missing_auth_guard", Severity.HIGH) for _ in range(5)]
    ).finalize()
    assert five.risk_score < one.risk_score * 5
    assert five.risk_score > one.risk_score  # still counts for something


def test_score_is_capped_at_100():
    findings = [_finding(f"check_{i}", Severity.CRITICAL) for i in range(20)]
    report = ServerReport(target="x", findings=findings).finalize()
    assert report.risk_score == 100


def test_low_confidence_finding_contributes_less():
    high_conf = ServerReport(target="x", findings=[_finding("c", Severity.HIGH, confidence=1.0)]).finalize()
    low_conf = ServerReport(target="x", findings=[_finding("c", Severity.HIGH, confidence=0.3)]).finalize()
    assert low_conf.risk_score < high_conf.risk_score
