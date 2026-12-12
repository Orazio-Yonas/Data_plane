#!/usr/bin/env bash
# reset_lab.sh — Reset Data Plane state (AGENT_GUARD, dnsmasq, or VMware snapshots)
# Usage:
#   ./reset_lab.sh soft                 # Fast firewall/service reset + health check
#   ./reset_lab.sh snapshot             # Revert VMs via vmrun to SNAPSHOT_NAME
#   ./reset_lab.sh snapshot --start-api # Also restart live_gateway_api uvicorn service

set -euo pipefail

# Load .env if present so IOTGOAT_SSH_PASSWORD / paths are available
if [[ -f ".env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

MODE="${1:-soft}"
EXTRA_FLAG="${2:-}"

# Network & VMware configuration (matches your Data Plane setup)
MGMT_IP="${IOTGOAT_MGMT_IP:-192.168.56.10}"
LAN_IP="${IOTGOAT_LAN_IP:-192.168.1.1}"
CLIENT_IP="${BENIGN_CLIENT_IP:-192.168.1.100}"
ATTACKER_IP="${ATTACKER_VM_IP:-192.168.1.200}"
SSH_USER="${IOTGOAT_SSH_USER:-root}"
SSH_PASS="${IOTGOAT_SSH_PASSWORD:-}"
SSH_KEY="${IOTGOAT_SSH_KEY:-$HOME/.ssh/id_iotgoat}"

# VMware snapshot settings (update VMX paths to match your .vmx files)
SNAPSHOT_NAME="${VMWARE_SNAPSHOT_NAME:-Clean_Baseline}"
IOTGOAT_VMX="${IOTGOAT_VMX:-}"
CLIENT_VMX="${CLIENT_VMX:-}"
ATTACKER_VMX="${ATTACKER_VMX:-}"
HEADLESS_FLAG="${VMWARE_HEADLESS:-nogui}" # "nogui" or "gui"

SSH_OPTS=(
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o ConnectTimeout=4
  -o HostKeyAlgorithms=+ssh-rsa
  -o PubkeyAcceptedKeyTypes=+ssh-rsa
  -o LogLevel=ERROR
)

if [[ -f "$SSH_KEY" ]]; then
  SSH_OPTS+=(-i "$SSH_KEY")
fi

run_remote() {
  local cmd="$1"
  if [[ -n "$SSH_PASS" ]] && command -v sshpass >/dev/null 2>&1; then
    sshpass -p "$SSH_PASS" ssh "${SSH_OPTS[@]}" "${SSH_USER}@${MGMT_IP}" "$cmd"
  else
    ssh "${SSH_OPTS[@]}" "${SSH_USER}@${MGMT_IP}" "$cmd"
  fi
}

wait_for_ssh() {
  local retries="${1:-30}"
  local delay="${2:-2}"
  echo "[WAIT] Waiting for SSH on ${SSH_USER}@${MGMT_IP}..."
  for ((i = 1; i <= retries; i++)); do
    if run_remote "true" >/dev/null 2>&1; then
      echo "[OK] SSH is up on ${MGMT_IP}."
      return 0
    fi
    sleep "$delay"
  done
  echo "[ERROR] Timed out waiting for SSH on ${MGMT_IP}." >&2
  return 1
}

ensure_guard_and_services() {
  echo "[RESET] Flushing AGENT_GUARD & MINIUPNPD rules and verifying dnsmasq on IoTGoat..."
  run_remote "
    iptables -N AGENT_GUARD 2>/dev/null || true
    iptables -C INPUT -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I INPUT 1 -i eth0 -j AGENT_GUARD
    iptables -C FORWARD -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I FORWARD 1 -i eth0 -j AGENT_GUARD
    iptables -F AGENT_GUARD
    iptables -t nat -F MINIUPNPD 2>/dev/null || true
    /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
    pidof dnsmasq >/dev/null 2>&1 && echo 'DNSMASQ=ALIVE' || echo 'DNSMASQ=DEAD'
  "
}

revert_vm_if_configured() {
  local label="$1"
  local vmx_path="$2"
  if [[ -z "$vmx_path" ]]; then
    echo "[SKIP] ${label} VMX path not set; skipping snapshot revert."
    return 0
  fi
  if [[ ! -f "$vmx_path" ]]; then
    echo "[ERROR] ${label} VMX not found at: $vmx_path" >&2
    return 1
  fi
  echo "[SNAPSHOT] Reverting ${label} to '${SNAPSHOT_NAME}'..."
  vmrun -T ws revertToSnapshot "$vmx_path" "$SNAPSHOT_NAME"
  vmrun -T ws start "$vmx_path" "$HEADLESS_FLAG"
}

verify_topology() {
  echo "[VERIFY] Checking management and LAN reachability..."
  ping -c 1 -W 1 "$MGMT_IP" >/dev/null 2>&1 && echo "  - mgmt (${MGMT_IP}): UP" || echo "  - mgmt (${MGMT_IP}): DOWN"
  run_remote "ping -c 1 -W 1 '$CLIENT_IP' >/dev/null 2>&1" && echo "  - client (${CLIENT_IP}): UP" || echo "  - client (${CLIENT_IP}): DOWN"
  run_remote "ping -c 1 -W 1 '$ATTACKER_IP' >/dev/null 2>&1" && echo "  - attacker (${ATTACKER_IP}): UP" || echo "  - attacker (${ATTACKER_IP}): DOWN"
}

case "$MODE" in
  soft)
    wait_for_ssh 10 1
    ensure_guard_and_services
    verify_topology
    echo "[DONE] Soft lab reset complete."
    ;;

  snapshot)
    if ! command -v vmrun >/dev/null 2>&1; then
      echo "[ERROR] 'vmrun' not found in PATH. Install VMware VIX/Workstation CLI tools or use './reset_lab.sh soft'." >&2
      exit 1
    fi
    revert_vm_if_configured "IoTGoat" "$IOTGOAT_VMX"
    revert_vm_if_configured "Benign Client" "$CLIENT_VMX"
    revert_vm_if_configured "Attacker" "$ATTACKER_VMX"
    wait_for_ssh 45 2
    ensure_guard_and_services
    verify_topology

    if [[ "$EXTRA_FLAG" == "--start-api" ]]; then
      echo "[API] Restarting uvicorn live_gateway_api on port 8000..."
      pkill -f "uvicorn data_plane.live_gateway_api:app" 2>/dev/null || true
      sleep 1
      nohup uvicorn data_plane.live_gateway_api:app --env-file .env --host 0.0.0.0 --port 8000 \
        >/tmp/live_gateway_api.log 2>&1 &
      sleep 2
      echo "[API] Started (logs: /tmp/live_gateway_api.log)."
    fi
    echo "[DONE] Snapshot lab reset complete."
    ;;

  *)
    echo "Usage: $0 {soft|snapshot} [--start-api]"
    exit 1
    ;;
esac