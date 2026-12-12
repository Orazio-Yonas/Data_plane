# IoTGoat Data Plane — GitHub README

This `README.md` documents the **Data Plane** testbed and services built on **Laptop A** (Ubuntu host + **VMware Workstation Pro**) for the IoT security project, connecting to the **Control Plane** on **Laptop B** over a shared API contract (`GET /telemetry` and `POST /enforce`)[cite: 1, 2, 5].

---

## Architecture Overview

Laptop A runs a 3-VM testbed across two VMware Host-Only networks so attack traffic and `iptables` rules on the LAN do not sever out-of-band management or control communication[cite: 1, 5]:

- **`vmnet2`** (`192.168.1.0/24`, DHCP **disabled**): Internal Layer-2 LAN connecting **OWASP IoTGoat**, the **Benign Client VM**, and the **Attacker VM**.
- **`vmnet1`** (`192.168.56.0/24`): Out-of-band management network connecting Laptop A's Ubuntu host directly to IoTGoat's second NIC (`eth1`) for SSH polling and firewall enforcement[cite: 1, 5].
- **Tailscale WireGuard Mesh**: Connects **Laptop A** and **Laptop B** remotely (`100.x.y.z`) so Laptop B can query `GET /telemetry` and send `POST /enforce` without exposing port `8000` publicly[cite: 1, 5].

| Node / VM | `vmnet2` (`192.168.1.0/24`) | `vmnet1` (`192.168.56.0/24`) | Role |
| :--- | :--- | :--- | :--- |
| **OWASP IoTGoat (OpenWrt)** | `192.168.1.1` (`eth0` / `br-lan`) | `192.168.56.10` (`eth1` / `mgmt`) | Edge gateway, telemetry source, `AGENT_GUARD` firewall |
| **Benign Client VM (Ubuntu/Alpine)** | `192.168.1.100` | — | Generates normal HTTP/DNS traffic and benign DNS bursts |
| **Attacker VM (Kali/Ubuntu)** | `192.168.1.200` | — | Runs ARP MitM, DNS DoS, MiniUPnP abuse, and port scan scripts[cite: 1, 5] |

---

## Repository Structure (Current & Planned)

```text
.
├── README.md
├── requirements.txt                # Includes paramiko==4.0.0 (avoid 5.1 compatibility issues)
├── shared/
│   └── contract.py                 # TelemetryBundle, ContainmentDecision, EnforceResponse
├── data_plane/
│   ├── collector.py                # Polls IoTGoat over eth1 SSH & emits anomaly_triggers
│   └── live_gateway_api.py         # FastAPI server: GET /telemetry, POST /enforce, POST /reset
├── traces/                         # Captured TelemetryBundle JSON snapshots per scenario
├── reset_lab.sh                    # Soft or VMware snapshot reset script
└── eval/                           # Trial runner & evaluation logs (planned)