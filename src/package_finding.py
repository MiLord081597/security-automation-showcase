#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

SECRET_PATTERNS = [
    (re.compile(r'(Bearer\s+)[A-Za-z0-9\-._~+/]+=*', re.I), r'\1[REDACTED_TOKEN]'),
    (re.compile(r'(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)'), '[REDACTED_JWT]'),
    (re.compile(r'(AIza[0-9A-Za-z\-_]{35})'), '[REDACTED_GCP_KEY]'),
    (re.compile(r'("refresh_token"\s*:\s*")[^"]+(")'), r'\1[REDACTED]\2'),
    (re.compile(r'("access_token"\s*:\s*")[^"]+(")'), r'\1[REDACTED]\2'),
]

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def redact_text(text: str) -> str:
    for pattern, repl in SECRET_PATTERNS:
        text = pattern.sub(repl, text)
    return text

def main():
    parser = argparse.ArgumentParser(description="Package a sanitized bug bounty finding with SHA-256 hashes.")
    parser.add_argument("--program", required=True, help="Target program name (e.g., Bugcrowd / program)")
    parser.add_argument("--title", required=True, help="Concise vulnerability title")
    parser.add_argument("--severity", default="Medium", choices=["Critical", "High", "Medium", "Low", "Informational"])
    parser.add_argument("--target-url", required=True, help="Affected endpoint or scope item")
    parser.add_argument("--notes", default="", help="Summary of impact and reproduction steps")
    parser.add_argument("--files", nargs="*", default=[], help="Evidence files (HTTP dumps, screenshots, logs)")
    parser.add_argument("--out-root", default=os.path.expanduser("~/security/bounty_engine/findings"))
    args = parser.parse_args()

    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", args.title.strip())[:40].strip("_") or "finding"
    bundle_dir = Path(args.out_root) / f"{stamp}_{slug}"
    ev_dir = bundle_dir / "evidence"
    ev_dir.mkdir(parents=True, exist_ok=True)

    manifest = []
    for raw in args.files:
        src = Path(raw).expanduser().resolve()
        if not src.exists() or not src.is_file():
            print(f"[!] Skipping missing file: {raw}")
            continue
        dst = ev_dir / src.name
        if src.suffix.lower() in {".txt", ".md", ".log", ".json", ".har", ".http", ".py", ".sh"}:
            sanitized = redact_text(src.read_text(errors="replace"))
            dst.write_text(sanitized)
        else:
            dst.write_bytes(src.read_bytes())
        manifest.append({
            "file": f"evidence/{dst.name}",
            "sha256": sha256_file(dst),
            "bytes": dst.stat().st_size,
        })

    report_md = f"""# {args.title}

- **Program:** {args.program}
- **Severity Estimate:** {args.severity}
- **Target:** `{args.target_url}`
- **Packaged (UTC):** {datetime.now(timezone.utc).isoformat()}

## Summary & Impact
{args.notes or "[Add clear impact: who is affected, what data or action can be accessed, and why it matters.]"}

## Reproduction Steps
1. [Step 1]
2. [Step 2]
3. [Observed vs. expected result]

## Evidence & SHA-256 Integrity Manifest
"""
    if manifest:
        for item in manifest:
            report_md += f"- `{item['file']}` (`{item['bytes']}` bytes) — SHA-256: `{item['sha256']}`\n"
    else:
        report_md += "- No files attached.\n"

    report_path = bundle_dir / "REPORT.md"
    report_path.write_text(report_md)
    (bundle_dir / "manifest.json").write_text(json.dumps({
        "program": args.program,
        "title": args.title,
        "severity": args.severity,
        "target_url": args.target_url,
        "packaged_utc": datetime.now(timezone.utc).isoformat(),
        "evidence": manifest,
    }, indent=2))

    print(f"[+] Created report bundle: {bundle_dir}")
    print(f"    Report: {report_path}")

if __name__ == "__main__":
    main()
