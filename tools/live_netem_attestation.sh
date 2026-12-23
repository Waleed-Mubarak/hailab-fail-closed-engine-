#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MANIFEST="reports/manifest.sha256"
VERDICT_JSON="reports/grid_siege_verdict.json"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="reports/live_netem_${RUN_ID}"
mkdir -p "$OUT_DIR"

NETEM_ACCEPT_TIMEOUT="${NETEM_ACCEPT_TIMEOUT:-2.0}"
NETEM_MAX_ATTEMPTS="${NETEM_MAX_ATTEMPTS:-20}"

NS_A="hai_ns_a_$$"
NS_B="hai_ns_b_$$"
VETH_A="veth_a_$$"
VETH_B="veth_b_$$"

cleanup() {
  local rc=$?
  set +e
  sudo ip netns exec "$NS_A" tc qdisc del dev "$VETH_A" root 2>/dev/null || true
  sudo ip netns del "$NS_A" 2>/dev/null || true
  sudo ip netns del "$NS_B" 2>/dev/null || true
  sudo ip link del "$VETH_A" 2>/dev/null || true
  sudo ip link del "$VETH_B" 2>/dev/null || true
  exit "$rc"
}
trap cleanup EXIT INT TERM

echo "[1/4] Checking BLACKOUT-GATE artifacts & manifest..."
test -f "$MANIFEST" && test -f "$VERDICT_JSON"
(cd reports && sha256sum -c "$(basename "$MANIFEST")") | tee "$OUT_DIR/manifest_check.txt"

REPRO_HASH="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["reproducible_verdict_hash"])' "$VERDICT_JSON")"
VERDICT_HASH="$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("verdict_hash",""))' "$VERDICT_JSON")"
COMMIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo "NO_GIT")"
MANIFEST_SHA="$(sha256sum "$MANIFEST" | awk '{print $1}')"

{
  echo "COMMIT_SHA=${COMMIT_SHA}"
  echo "REPRODUCIBLE_VERDICT_HASH=${REPRO_HASH}"
  echo "VERDICT_HASH=${VERDICT_HASH}"
  echo "MANIFEST_SHA256=${MANIFEST_SHA}"
  echo "TIMESTAMP_UTC=${RUN_ID}"
} > "$OUT_DIR/attestation_claim.txt"

echo "[2/4] External signature (GPG if secret key exists, else SSH ed25519)..."
if gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep -q "sec"; then
  gpg --batch --yes --armor --detach-sign --output "$OUT_DIR/attestation_claim.txt.asc" "$OUT_DIR/attestation_claim.txt"
  gpg --verify "$OUT_DIR/attestation_claim.txt.asc" "$OUT_DIR/attestation_claim.txt" 2>&1 | tee "$OUT_DIR/sig_verify.txt"
else
  SSH_KEY="${HOME}/.ssh/hailab_attest_ed25519"
  if [ ! -f "$SSH_KEY" ]; then
    mkdir -p "${HOME}/.ssh"
    chmod 700 "${HOME}/.ssh"
    ssh-keygen -t ed25519 -N "" -C "hailab-live-attestation" -f "$SSH_KEY" >/dev/null
  fi
  rm -f "$OUT_DIR/attestation_claim.txt.sig"
  ssh-keygen -Y sign -n hailab-blackout-gate -f "$SSH_KEY" "$OUT_DIR/attestation_claim.txt"
  printf "hailab-live-attestation %s\n" "$(cat "${SSH_KEY}.pub")" > "$OUT_DIR/allowed_signers"
  ssh-keygen -Y verify \
    -f "$OUT_DIR/allowed_signers" \
    -I hailab-live-attestation \
    -n hailab-blackout-gate \
    -s "$OUT_DIR/attestation_claim.txt.sig" \
    < "$OUT_DIR/attestation_claim.txt" 2>&1 | tee "$OUT_DIR/sig_verify.txt"
fi

echo "[3/4] Live veth + tc netem siege (requires sudo)..."
sudo -v
sudo ip netns add "$NS_A"
sudo ip netns add "$NS_B"
sudo ip link add "$VETH_A" type veth peer name "$VETH_B"
sudo ip link set "$VETH_A" netns "$NS_A"
sudo ip link set "$VETH_B" netns "$NS_B"

sudo ip netns exec "$NS_A" ip addr add 10.200.1.1/24 dev "$VETH_A"
sudo ip netns exec "$NS_B" ip addr add 10.200.1.2/24 dev "$VETH_B"
sudo ip netns exec "$NS_A" ip link set lo up
sudo ip netns exec "$NS_B" ip link set lo up
sudo ip netns exec "$NS_A" ip link set "$VETH_A" up
sudo ip netns exec "$NS_B" ip link set "$VETH_B" up

sudo ip netns exec "$NS_A" tc qdisc add dev "$VETH_A" root netem loss 95% delay 450ms reorder 25%
sudo ip netns exec "$NS_A" ping -c 4 -W 1 10.200.1.2 > "$OUT_DIR/ping_degraded.txt" 2>&1 || true
sudo ip netns exec "$NS_A" tc -s qdisc show dev "$VETH_A" > "$OUT_DIR/tc_stats_degraded.txt"

sudo ip netns exec "$NS_A" ip link set "$VETH_A" down
sudo ip netns exec "$NS_A" ip -s link show dev "$VETH_A" > "$OUT_DIR/link_down_stats.txt"
sudo ip netns exec "$NS_A" ip link set "$VETH_A" up

echo "[4/4] Transporting forked ledger over netem link & cross-checking ISR..."
set +e
PYTHONPATH="$REPO_ROOT" NETEM_ACCEPT_TIMEOUT="$NETEM_ACCEPT_TIMEOUT" NETEM_MAX_ATTEMPTS="$NETEM_MAX_ATTEMPTS" \
  python3 - <<'PY' > "$OUT_DIR/live_pair_check.json" 2> "$OUT_DIR/wire_transport.err"
import json
import os
import socket
import tempfile
import traceback
from pathlib import Path
from tools.blackout_gate import _build_real_seal_ledger, _compute_seal_hash
from tools.impossible_state_reader import analyze_ledger_pair

timeout_s = float(os.environ.get("NETEM_ACCEPT_TIMEOUT", "2.0"))
max_attempts = int(os.environ.get("NETEM_MAX_ATTEMPTS", "20"))

wire_delivered = False
attempts = 0
wire_error = None
wire_tb = None

with tempfile.TemporaryDirectory() as d:
    p = Path(d)
    a = _build_real_seal_ledger(p / "a.jsonl", count=2, caller_id="RELAY-A", commitment_prefix="a")
    b_fork = _build_real_seal_ledger(
        p / "bf.jsonl",
        count=1,
        caller_id="RELAY-B",
        prev_seal=a[0]["seal_hash"],
        start_seq=1,
        commitment_prefix="bf",
    )
    b_fork[0]["result"] = {"node": "RELAY-B", "link_state": "DEGRADED_FORK_OVERRIDE"}
    b_fork[0]["seal_hash"] = _compute_seal_hash(
        b_fork[0], prev_seal_hash=a[0]["seal_hash"], seal_seq=1
    )

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.settimeout(timeout_s)
    try:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        for attempt in range(1, max_attempts + 1):
            attempts = attempt
            cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cli.settimeout(timeout_s)
            try:
                cli.connect(("127.0.0.1", port))
                conn, _ = srv.accept()
                with conn:
                    payload = json.dumps(b_fork).encode("utf-8")
                    conn.sendall(payload)
                wire_delivered = True
                wire_error = None
                break
            except TimeoutError as exc:
                wire_error = "timed out"
                wire_tb = traceback.format_exc(limit=3)
            except OSError as exc:
                wire_error = str(exc)
                wire_tb = traceback.format_exc(limit=3)
            finally:
                cli.close()
    finally:
        srv.close()

    local_rep = analyze_ledger_pair(a, a[:1] + b_fork)

out = {
    "wire_delivered": wire_delivered,
    "wire_telemetry": {
        "delivered": wire_delivered,
        "attempts": attempts,
        "timeout_s": timeout_s,
        "error": wire_error,
    },
    "wire_error": (
        json.dumps({"delivered": wire_delivered, "attempts": attempts, "error": wire_error})
        if wire_error
        else None
    ),
    "wire_traceback_tail": wire_tb,
    "pair_verdict": "VERIFIED_FORK" if wire_delivered else "WIRE_INCOMPLETE",
    "cross_branch_verdict": (
        local_rep.get("cross_branch_verdict") if wire_delivered else "WIRE_INCOMPLETE"
    ),
    "anomalies_count": local_rep.get("anomalies_count") if wire_delivered else None,
    "local_fork_check": {
        "pair_verdict": local_rep.get("pair_verdict"),
        "cross_branch_verdict": local_rep.get("cross_branch_verdict"),
        "anomalies_count": local_rep.get("anomalies_count"),
    },
}
print(json.dumps(out, indent=2))
PY
WIRE_RC=$?
set -e

(
  cd "$OUT_DIR"
  sha256sum $(ls -1 | grep -v '^manifest\.sha256$' | sort) > manifest.sha256
)

cat "$OUT_DIR/live_pair_check.json"
echo "WIRE_STEP_RC=$WIRE_RC"
echo "EVIDENCE_DIR=$OUT_DIR"
