from secops_showcase import audit_security_headers


def test_audit_security_headers_full_pass():
    res = audit_security_headers({
        "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
    })
    assert res["passed"] is True
    assert res["score"] == 100.0
    assert res["missing"] == []


def test_audit_security_headers_partial():
    res = audit_security_headers({"X-Content-Type-Options": "nosniff"})
    assert res["passed"] is False
    assert "strict-transport-security" in res["missing"]
    assert res["score"] == 20.0
