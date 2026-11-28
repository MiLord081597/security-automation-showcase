#!/usr/bin/env python3
import hashlib
import json
import re
import sys
from pathlib import Path

RECORD_RE = re.compile(r"^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.*)$")


def parse_log(log_path: Path) -> list[dict[str, object]]:
    records: list[dict[str, object]] = []
    in_answer = False
    for raw_line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line == ";; ANSWER SECTION:":
            in_answer = True
            continue
        if in_answer and (not line or line.startswith(";;")):
            in_answer = False
            continue
        if in_answer:
            match = RECORD_RE.match(line)
            if match:
                records.append(
                    {
                        "name": match.group(1),
                        "ttl": int(match.group(2)),
                        "class": match.group(3),
                        "type": match.group(4),
                        "value": match.group(5),
                    }
                )
    return records


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: parse_dns_log.py <path/to/file.log> [output.json]\n")
        return 2

    log_path = Path(sys.argv[1]).expanduser().resolve()
    if not log_path.is_file():
        sys.stderr.write(f"Log not found: {log_path}\n")
        return 1

    if len(sys.argv) >= 3:
        out_path = Path(sys.argv[2]).expanduser().resolve()
    else:
        out_path = log_path.parent / "parsed" / f"{log_path.stem}.json"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    records = parse_log(log_path)
    payload = {
        "source_log": str(log_path),
        "record_count": len(records),
        "records": records,
    }
    serialized = json.dumps(payload, indent=2) + "\n"
    out_path.write_text(serialized, encoding="utf-8")

    digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    sha_path = Path(f"{out_path}.sha256")
    sha_path.write_text(f"{digest}  {out_path}\n", encoding="utf-8")

    print(f"Wrote {out_path} ({len(records)} records)")
    print(f"SHA-256: {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
