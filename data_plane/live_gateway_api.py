# data_plane/live_gateway_api.py
from contextlib import asynccontextmanager
import ipaddress
import os
import threading
import time
from fastapi import FastAPI
import paramiko
from data_plane.collector import GatewayCollector, MGMT_IP, POLL_INTERVAL, SSH_PASSWORD, SSH_USER
from shared.contract import ContainmentDecision, EnforceResponse, TelemetryBundle

CLIENT_IP = os.getenv("BENIGN_CLIENT_IP", "192.168.1.100")
HOST_MGMT_IP = os.getenv("HOST_MGMT_IP", "192.168.56.1")

PROTECTED_IPS = {
    os.getenv("IOTGOAT_LAN_IP", "192.168.1.1"),
    CLIENT_IP,
    MGMT_IP,
    HOST_MGMT_IP,
    "127.0.0.1",
}

collector = GatewayCollector()


def run_ssh_cmd(cmd: str, timeout: float = 5.0) -> tuple[int, str, str]:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=MGMT_IP,
            username=SSH_USER,
            password=SSH_PASSWORD or None,
            timeout=timeout,
            allow_agent=True,
            look_for_keys=True,
        )
        _, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        exit_status = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="ignore").strip()
        err = stderr.read().decode("utf-8", errors="ignore").strip()
        return exit_status, out, err
    finally:
        client.close()

def ensure_agent_guard_chain() -> None:
    setup_cmd = (
        "iptables -N AGENT_GUARD 2>/dev/null || true; "
        "iptables -C INPUT -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I INPUT 1 -i eth0 -j AGENT_GUARD; "
        "iptables -C FORWARD -i eth0 -j AGENT_GUARD 2>/dev/null || iptables -I FORWARD 1 -i eth0 -j AGENT_GUARD"
    )
    run_ssh_cmd(setup_cmd)


def verify_benign_client_health() -> bool:
    """Probes reachability to the Benign Client and dnsmasq health after enforcement."""
    probe_cmd = (
        f"ping -c 1 -W 1 {CLIENT_IP} >/dev/null 2>&1 && "
        "pidof dnsmasq >/dev/null 2>&1"
    )
    code, _, _ = run_ssh_cmd(probe_cmd, timeout=4.0)
    return code == 0


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        ensure_agent_guard_chain()
        collector.collect_once()
    except Exception as exc:
        print(f"[STARTUP WARNING] Could not reach IoTGoat on {MGMT_IP}: {exc}")

    poll_thread = threading.Thread(
        target=collector.poll_loop, args=(POLL_INTERVAL,), daemon=True
    )
    poll_thread.start()
    yield


app = FastAPI(title="Live IoTGoat Data Plane API", lifespan=lifespan)


@app.get("/telemetry", response_model=TelemetryBundle)
def get_telemetry() -> TelemetryBundle:
    if collector.latest_bundle is not None:
        return collector.latest_bundle
    return collector.collect_once()


@app.post("/enforce", response_model=EnforceResponse)
def enforce_policy(decision: ContainmentDecision) -> EnforceResponse:
    t0 = time.perf_counter()

    if decision.action == "NO_ACTION" and not decision.restart_dnsmasq:
        return EnforceResponse(
            applied=False,
            rejected_reason="no_action_needed",
            enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    # Validate IPv4 address & anti-self-lockout guard
    if decision.target_ip:
        try:
            ipaddress.IPv4Address(decision.target_ip)
        except ValueError:
            return EnforceResponse(
                applied=False,
                rejected_reason=f"invalid_ip:{decision.target_ip}",
                enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

        if decision.target_ip in PROTECTED_IPS:
            return EnforceResponse(
                applied=False,
                rejected_reason=f"protected_ip:{decision.target_ip}",
                enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
            )

    commands: list[str] = []

    if decision.restart_dnsmasq:
        commands.append("/etc/init.d/dnsmasq restart")

    if decision.target_ip and decision.action in {"DROP_IP", "RATE_LIMIT_IP"}:
        proto_flag = f"-p {decision.protocol}" if decision.protocol != "all" else ""
        port_flag = (
            f"--dport {int(decision.port)}"
            if decision.port and decision.protocol in {"tcp", "udp"}
            else ""
        )
        match_spec = f"-s {decision.target_ip} {proto_flag} {port_flag}".strip()

        if decision.action == "DROP_IP":
            commands.append(
                f"iptables -C AGENT_GUARD {match_spec} -j DROP 2>/dev/null || "
                f"iptables -A AGENT_GUARD {match_spec} -j DROP"
            )
        elif decision.action == "RATE_LIMIT_IP":
            commands.append(
                f"iptables -A AGENT_GUARD {match_spec} -m limit --limit 10/sec --limit-burst 20 -j ACCEPT && "
                f"iptables -A AGENT_GUARD {match_spec} -j DROP"
            )

    if not commands:
        return EnforceResponse(
            applied=False,
            rejected_reason="missing_target_ip",
            enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    code, _, err = run_ssh_cmd(" && ".join(commands))
    if code != 0:
        return EnforceResponse(
            applied=False,
            rejected_reason=f"ssh_exec_failed:{err[:120]}",
            enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    # Connectivity probe & automatic rollback if legitimate client traffic breaks
    if not verify_benign_client_health():
        run_ssh_cmd("iptables -F AGENT_GUARD")
        return EnforceResponse(
            applied=False,
            rejected_reason="health_probe_failed_auto_rolled_back",
            rolled_back=True,
            enforcement_latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )

    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    return EnforceResponse(
        applied=True,
        rolled_back=False,
        enforcement_latency_ms=latency_ms,
    )


@app.post("/reset")
def reset_guard_rules() -> dict:
    """Helper endpoint to flush AGENT_GUARD between experimental trials."""
    run_ssh_cmd("iptables -F AGENT_GUARD")
    return {"status": "AGENT_GUARD flushed"}
