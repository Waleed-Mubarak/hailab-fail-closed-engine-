#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MANIFEST="reports/manifest.sha256"
VERDICT_JSON="reports/grid_siege_verdict.json"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="reports/live_netem_${RUN_ID}"
mkdir -p "$OUT_DIR"

NS_A="hai_ns_a_$$"
NS_B="hai_ns_b_$$"
VETH_A="veth_a_$$"
VETH_B="veth_b_$$"
LISTEN_PID=""
TMP_WIRE_DIR=""

cleanup() {
  local rc=$?
  set +e
  if [ -n "$LISTEN_PID" ]; then
    kill "$LISTEN_PID" 2>/dev/null || true
    wait "$LISTEN_PID" 2>/dev/null || true
  fi
  sudo -n ip netns exec "$NS_A" tc qdisc del dev "$VETH_A" root 2>/dev/null || true
  sudo -n ip netns exec "$NS_A" ip link set "$VETH_A" down 2>/dev/null || true
  sudo -n ip netns exec "$NS_B" ip link set "$VETH_B" down 2>/dev/null || true
  sudo -n ip netns del "$NS_A" 2>/dev/null || true
  sudo -n ip netns del "$NS_B" 2>/dev/null || true
  sudo -n ip link del "$VETH_A" 2>/dev/null || true
  [ -n "$TMP_WIRE_DIR" ] && rm -rf "$TMP_WIRE_DIR" 2>/dev/null || true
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
SIG_FILE=""
SIG_TYPE="none"
if gpg --list-secret-keys --keyid-format LONG 2>/dev/null | grep -q "sec"; then
  SIG_FILE="$OUT_DIR/attestation_claim.txt.asc"
  SIG_TYPE="gpg"
  rm -f "$OUT_DIR/attestation_claim.txt.sig"
  gpg --batch --yes --armor --detach-sign --output "$SIG_FILE" "$OUT_DIR/attestation_claim.txt"
  gpg --verify "$SIG_FILE" "$OUT_DIR/attestation_claim.txt" 2>&1 | tee "$OUT_DIR/sig_verify.txt"
else
  SIG_FILE="$OUT_DIR/attestation_claim.txt.sig"
  SIG_TYPE="ssh-ed25519"
  rm -f "$OUT_DIR/attestation_claim.txt.asc" "$SIG_FILE"
  SSH_KEY="${HOME}/.ssh/hailab_attest_ed25519"
  if [ ! -f "$SSH_KEY" ]; then
    mkdir -p "${HOME}/.ssh"
    chmod 700 "${HOME}/.ssh"
    ssh-keygen -t ed25519 -N "" -C "hailab-live-attestation" -f "$SSH_KEY" >/dev/null
  fi
  ssh-keygen -Y sign -n hailab-blackout-gate -f "$SSH_KEY" "$OUT_DIR/attestation_claim.txt"
  printf "hailab-live-attestation %s\n" "$(cat "${SSH_KEY}.pub")" > "$OUT_DIR/allowed_signers"
  ssh-keygen -Y verify \
    -f "$OUT_DIR/allowed_signers" \
    -I hailab-live-attestation \
    -n hailab-blackout-gate \
    -s "$SIG_FILE" \
    < "$OUT_DIR/attestation_claim.txt" 2>&1 | tee "$OUT_DIR/sig_verify.txt"
fi

echo "[3/4] Live veth + tc netem siege (requires sudo)..."
sudo -n true 2>/dev/null || sudo -v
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

MAC_A="$(sudo ip netns exec "$NS_A" cat /sys/class/net/"$VETH_A"/address)"
MAC_B="$(sudo ip netns exec "$NS_B" cat /sys/class/net/"$VETH_B"/address)"
sudo ip netns exec "$NS_A" ip neigh replace 10.200.1.2 lladdr "$MAC_B" nud permanent dev "$VETH_A"
sudo ip netns exec "$NS_B" ip neigh replace 10.200.1.1 lladdr "$MAC_A" nud permanent dev "$VETH_B"

sudo ip netns exec "$NS_A" tc qdisc add dev "$VETH_A" root netem loss 95% delay 450ms reorder 25%
sudo ip netns exec "$NS_A" ping -c 4 -W 1 10.200.1.2 > "$OUT_DIR/ping_degraded.txt" 2>&1 || true
sudo ip netns exec "$NS_A" tc -s qdisc show dev "$VETH_A" > "$OUT_DIR/tc_stats_degraded.txt"
sudo ip netns exec "$NS_B" ip -s link show dev "$VETH_B" > "$OUT_DIR/peer_rx_stats.txt"

echo "[4/4] Transporting forked ledger over netem link & cross-checking ISR..."
TMP_WIRE_DIR="$(mktemp -d "${OUT_DIR}/wire_XXXXXX")"
PYTHONPATH="$REPO_ROOT" python3 - <<'PY' "$TMP_WIRE_DIR"
import hashlib, json, sys
from pathlib import Path
from tools.blackout_gate import _build_real_seal_ledger, _compute_seal_hash

out = Path(sys.argv[1])
a = _build_real_seal_ledger(out / "a.jsonl", count=2, caller_id="RELAY-A", commitment_prefix="a")
b_fork = _build_real_seal_ledger(
    out / "bf.jsonl",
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
branch_path = out / "b_branch.jsonl"
payload = ("\n".join(json.dumps(r, sort_keys=True, separators=(",", ":")) for r in (a[:1] + b_fork)) + "\n").encode("utf-8")
branch_path.write_bytes(payload)
(out / "b_branch.sha256").write_text(hashlib.sha256(payload).hexdigest() + "\n", encoding="utf-8")
PY

PORT=18443
READY_FILE="${TMP_WIRE_DIR}/listener.ready"
RECV_ERR_FILE="${OUT_DIR}/wire_recv_error.txt"
: > "$RECV_ERR_FILE"
rm -f "$READY_FILE"

sudo ip netns exec "$NS_B" python3 - <<'PY' "$PORT" "$TMP_WIRE_DIR/received_b.jsonl" "$READY_FILE" "$RECV_ERR_FILE" &
import os, socket, sys, traceback

port, dest, ready_file, err_file = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("10.200.1.2", port))
    srv.listen(1)
    srv.settimeout(60.0)
    tmp_ready = f"{ready_file}.tmp"
    with open(tmp_ready, "w", encoding="utf-8") as rf:
        rf.write("READY\n")
    os.replace(tmp_ready, ready_file)

    conn, addr = srv.accept()
    total = 0
    with conn, open(dest, "wb") as fh:
        conn.settimeout(15.0)
        while chunk := conn.recv(4096):
            fh.write(chunk)
            total += len(chunk)
    with open(err_file, "a", encoding="utf-8") as ef:
        ef.write(f"ACCEPTED_FROM={addr} BYTES_RECEIVED={total}\n")
except Exception:
    with open(err_file, "a", encoding="utf-8") as ef:
        ef.write(traceback.format_exc())
    sys.exit(1)
finally:
    srv.close()
PY
LISTEN_PID=$!

READY_OK=0
for _ in $(seq 1 50); do
  if [ -f "$READY_FILE" ]; then
    READY_OK=1
    break
  fi
  if ! kill -0 "$LISTEN_PID" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

WIRE_OK=0
WIRE_ERR=""
if [ "$READY_OK" -ne 1 ]; then
  WIRE_ERR="listener_not_ready"
  printf '{"delivered":false,"attempts":0,"error":"listener_not_ready"}\n' > "$OUT_DIR/wire_send.json"
elif sudo ip netns exec "$NS_A" python3 - <<'PY' "$PORT" "$TMP_WIRE_DIR/b_branch.jsonl" > "$OUT_DIR/wire_send.json" 2>&1
import json, socket, sys, time
port, src = int(sys.argv[1]), sys.argv[2]
payload = open(src, "rb").read()
t0 = time.perf_counter()
last_err = ""
for attempt in range(1, 21):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect(("10.200.1.2", port))
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        dt = round((time.perf_counter() - t0) * 1000.0, 2)
        print(json.dumps({"delivered": True, "attempts": attempt, "bytes": len(payload), "latency_ms": dt}))
        sys.exit(0)
    except OSError as exc:
        last_err = str(exc)
        time.sleep(0.5)
    finally:
        s.close()
print(json.dumps({"delivered": False, "attempts": 20, "error": last_err}))
sys.exit(1)
PY
then
  WIRE_OK=1
else
  WIRE_ERR="$(cat "$OUT_DIR/wire_send.json" 2>/dev/null || echo "send_failed")"
fi

wait "$LISTEN_PID" 2>/dev/null || true
LISTEN_PID=""

sudo ip netns exec "$NS_A" ip link set "$VETH_A" down
sudo ip netns exec "$NS_A" ip -s link show dev "$VETH_A" > "$OUT_DIR/link_down_stats.txt"
sudo ip netns exec "$NS_A" ip link set "$VETH_A" up

PYTHONPATH="$REPO_ROOT" python3 - <<'PY' "$TMP_WIRE_DIR" "$WIRE_OK" "$WIRE_ERR" "$RECV_ERR_FILE" > "$OUT_DIR/live_pair_check.json"
import hashlib, json, sys
from pathlib import Path
from tools.impossible_state_reader import analyze_jsonl_file, analyze_ledger_pair

wire_dir = Path(sys.argv[1])
wire_ok = sys.argv[2] == "1"
wire_err = sys.argv[3]
recv_err_path = Path(sys.argv[4])
recv_diag = recv_err_path.read_text(encoding="utf-8").strip() if recv_err_path.is_file() else ""

expected_sha = (wire_dir / "b_branch.sha256").read_text(encoding="utf-8").strip()
recv_path = wire_dir / "received_b.jsonl"
recv_bytes = recv_path.read_bytes() if recv_path.is_file() else b""
recv_sha = hashlib.sha256(recv_bytes).hexdigest() if recv_bytes else None
wire_complete = bool(wire_ok and recv_sha == expected_sha)

a_records = analyze_jsonl_file(wire_dir / "a.jsonl").get("records", [])
b_records = analyze_jsonl_file(recv_path).get("records", []) if wire_complete else []

wire_meta = {}
wire_file = wire_dir.parent / "wire_send.json"
if wire_file.is_file():
    try:
        wire_meta = json.loads(wire_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        wire_meta = {"raw": wire_file.read_text(encoding="utf-8").strip()}

if a_records and b_records and wire_complete:
    rep = analyze_ledger_pair(a_records, b_records)
    out = {
        "wire_delivered": wire_ok,
        "wire_complete": True,
        "expected_sha256": expected_sha,
        "received_sha256": recv_sha,
        "listener_diag": recv_diag,
        "wire_telemetry": wire_meta,
        "pair_verdict": rep.get("pair_verdict"),
        "cross_branch_verdict": rep.get("cross_branch_verdict"),
        "anomalies_count": rep.get("anomalies_count"),
    }
else:
    out = {
        "wire_delivered": wire_ok,
        "wire_complete": False,
        "expected_sha256": expected_sha,
        "received_sha256": recv_sha,
        "listener_diag": recv_diag or "no_listener_diag",
        "wire_telemetry": wire_meta,
        "wire_error": wire_err or "payload_hash_mismatch_or_incomplete",
        "pair_verdict": "WIRE_INCOMPLETE",
        "cross_branch_verdict": "WIRE_INCOMPLETE",
        "anomalies_count": None,
    }
print(json.dumps(out, indent=2))
PY

rm -rf "$TMP_WIRE_DIR"
TMP_WIRE_DIR=""

EVIDENCE_JSONL="${OUT_DIR}/real_evidence_events.jsonl"
python3 - "$OUT_DIR" "$EVIDENCE_JSONL" "$SIG_FILE" "$SIG_TYPE" <<'PY'
import hashlib, json, sys
from pathlib import Path

out_dir = Path(sys.argv[1])
dest = Path(sys.argv[2])
sig_path = Path(sys.argv[3]) if sys.argv[3] else None
sig_type = sys.argv[4]

def sha256_file(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if (p and p.is_file()) else None

pair_path = out_dir / "live_pair_check.json"
pair = json.loads(pair_path.read_text(encoding="utf-8")) if pair_path.is_file() else {}
claim_path = out_dir / "attestation_claim.txt"

events = [
    {
        "seq": 1,
        "event": "attestation_claim",
        "path": claim_path.name,
        "sha256": sha256_file(claim_path),
        "sig_type": sig_type,
        "sig_path": sig_path.name if (sig_path and sig_path.is_file()) else None,
        "sig_sha256": sha256_file(sig_path),
    },
    {
        "seq": 2,
        "event": "wire_transport",
        "delivered": bool(pair.get("wire_delivered")),
        "complete": bool(pair.get("wire_complete")),
        "expected_sha256": pair.get("expected_sha256"),
        "received_sha256": pair.get("received_sha256"),
        "attempts": (pair.get("wire_telemetry") or {}).get("attempts"),
        "error": pair.get("wire_error"),
    },
    {
        "seq": 3,
        "event": "isr_cross_check",
        "pair_verdict": pair.get("pair_verdict"),
        "cross_branch_verdict": pair.get("cross_branch_verdict"),
        "anomalies_count": pair.get("anomalies_count"),
    },
]

with dest.open("w", encoding="utf-8") as f:
    for ev in events:
        f.write(json.dumps(ev, ensure_ascii=False) + "\n")
PY

(
  cd "$OUT_DIR"
  LC_ALL=C find . -maxdepth 1 -type f ! -name 'manifest.sha256' ! -name 'manifest_check.txt' -printf '%f\n' \
    | LC_ALL=C sort \
    | xargs -r sha256sum > manifest.sha256
  sha256sum -c manifest.sha256 > manifest_check.txt
)

BUNDLE_MANIFEST_SHA="$(sha256sum "$OUT_DIR/manifest.sha256" | awk '{print $1}')"
cat "$OUT_DIR/live_pair_check.json"
echo "EVIDENCE_DIR=$OUT_DIR"
echo "EVIDENCE_JSONL=$EVIDENCE_JSONL"
echo "SIG_TYPE=$SIG_TYPE"
echo "BUNDLE_MANIFEST_SHA256=$BUNDLE_MANIFEST_SHA"
echo "MANIFEST_CHECK=$(cat "$OUT_DIR/manifest_check.txt" | tr '\n' '; ')"
