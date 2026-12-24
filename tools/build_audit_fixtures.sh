#!/usr/bin/env bash
set -euo pipefail
REPO_ROOT="${REPO_ROOT:-$(git rev-parse --show-toplevel 2>/dev/null || echo "$HOME/hailab-fail-closed-engine-")}"
cd "$REPO_ROOT"
SRC_RUN="$(ls -dt reports/live_netem_* | head -n 1)"
ROOT="fixtures/third_party_audit"
VALID="$ROOT/valid_bundle"
TAMPERED="$ROOT/tampered_bundle"
test -n "$SRC_RUN"
rm -rf "$ROOT" && mkdir -p "$VALID" "$TAMPERED"
cp -a "$SRC_RUN/." "$VALID/" && cp -a "$VALID/." "$TAMPERED/"
python3 -c 'import json,sys; from pathlib import Path; p=Path(sys.argv[1]); rows=[json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]; [r.__setitem__("complete", not bool(r.get("complete"))) for r in rows if r.get("event")=="wire_transport"]; p.write_text("\n".join(json.dumps(r,ensure_ascii=False) for r in rows)+"\n",encoding="utf-8")' "$TAMPERED/real_evidence_events.jsonl"
(cd "$VALID" && sha256sum -c manifest.sha256 >/dev/null)
if (cd "$TAMPERED" && sha256sum -c manifest.sha256 >/dev/null 2>&1); then exit 1; else echo "TAMPER_DETECTED=1"; fi
test -z "$(git status --porcelain src/)" && echo "SRC_IMMUTABLE=1"
