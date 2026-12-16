from app.models.finding import Finding, FindingSeverity, FindingStatus


def test_finding_defaults_and_serialization():
    finding = Finding(title="Test finding", endpoint="/users", method="GET")

    assert finding.severity == FindingSeverity.MEDIUM
    assert finding.status == FindingStatus.NEEDS_VALIDATION
    assert finding.id
    assert finding.created_at.tzinfo is not None


def test_finding_accepts_known_values():
    finding = Finding.model_validate(
        {
            "title": "Sensitive data exposure",
            "endpoint": "/profile",
            "method": "GET",
            "severity": "High",
            "confidence": "Low",
            "status": "Confirmed",
        }
    )

    assert finding.severity == FindingSeverity.HIGH
