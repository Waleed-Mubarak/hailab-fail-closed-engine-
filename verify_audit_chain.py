import hashlib
import re
import sys
from pathlib import Path

GENESIS = "0000000000000000"
LINE_RE = re.compile(
    r"^(?P<body>.+?)(?:\s*\|\s*PREV:(?P<prev>[0-9a-fA-F]{16}|GENESIS))?\s*\|\s*HASH:(?P<digest>[0-9a-fA-F]{16})$"
)


def main() -> int:
    target = Path(sys.argv[1] if len(sys.argv) > 1 else "hailab_secure_audit.log")
    if not target.exists():
        print(f"MISSING: {target}")
        return 2

    lines = [line.strip() for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
    expected_prev = GENESIS

    for idx, line in enumerate(lines, start=1):
        match = LINE_RE.match(line)
        if not match:
            print(f"LINE {idx}: regex_mismatch")
            return 1

        body = match.group("body")
        prev_tag = match.group("prev")
        digest = match.group("digest").lower()

        if prev_tag is not None:
            normalized_prev = GENESIS if prev_tag.lower() == "genesis" else prev_tag.lower()
            if normalized_prev != expected_prev:
                print(f"LINE {idx}: prev_mismatch")
                return 1
            payload = f"{body} | PREV:{prev_tag}".encode("utf-8")
        else:
            payload = body.encode("utf-8")

        expected_digest = hashlib.sha256(payload).hexdigest()[:16].lower()
        if digest != expected_digest:
            print(f"LINE {idx}: digest_mismatch")
            return 1

        expected_prev = digest

    print(f"OK: {len(lines)} entries verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
