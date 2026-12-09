from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request

from .header_audit import audit_security_headers


def fetch_headers(url: str, timeout: float = 5.0) -> dict[str, str]:
    req = urllib.request.Request(url, method="HEAD")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return dict(resp.headers.items())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="secops-audit",
        description="Audit HTTP security response headers for a target URL or JSON header file.",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="Target URL to inspect via HTTP HEAD.")
    group.add_argument("--headers-json", help="Path to a JSON file containing header key/value pairs.")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout in seconds.")
    args = parser.parse_args(argv)

    try:
        if args.url:
            headers = fetch_headers(args.url, timeout=args.timeout)
        else:
            with open(args.headers_json, encoding="utf-8") as fh:
                headers = json.load(fh)
    except (OSError, urllib.error.URLError, ValueError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    report = audit_security_headers(headers)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
