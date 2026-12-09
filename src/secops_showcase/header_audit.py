from __future__ import annotations

from collections.abc import Mapping

REQUIRED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


def audit_security_headers(headers: Mapping[str, str]) -> dict[str, object]:
    normalized = {k.lower().strip(): v.strip() for k, v in headers.items()}
    present = [h for h in REQUIRED_HEADERS if normalized.get(h)]
    missing = [h for h in REQUIRED_HEADERS if h not in present]
    score = round((len(present) / len(REQUIRED_HEADERS)) * 100, 1)
    return {
        "score": score,
        "present": present,
        "missing": missing,
        "passed": len(missing) == 0,
    }
