# Axix OT Digital Twin Lab

Simulate an OT network on one PC and monitor it with the **Axix Edge** collector. All services run in Docker on a shared bridge network.

## Architecture

```
        FUXA (SCADA)          OpenPLC (PLC)
        Modbus client    →    Modbus server :502
                    ↘         ↙
                  ot_network (bridge)
                    ↙         ↘
              Axix Edge (passive capture on eth0)
                    +
              Traffic generator (inside Edge container → OpenPLC)
```

- **openplc**: Minimal Modbus TCP server (port 502), built from `plc/` in this lab. (The image `thiagoralves/openplc_v3` is unavailable; this replaces it.)
- **FUXA**: SCADA HMI (port 1881); add Modbus device `openplc:502`.
- **Kali**: Attacker box for scans/flood (optional).
- **Axix Edge**: Scapy capture on `eth0`, dashboard on host port **8001** (container 8000), stores events in Postgres.
- A **traffic generator** runs inside the Edge container and polls OpenPLC so the Edge sees real Modbus on its interface.

## Prerequisites

- Docker and Docker Compose.
- Run from the **CyberDragon repo root** (parent of `axix-ot-lab`).

```bash
# From project root
cd /path/to/CyberDragon
```

## 1. Install Docker (if needed)

```bash
sudo apt update
sudo apt install docker.io docker-compose -y
sudo systemctl enable docker
sudo systemctl start docker
sudo usermod -aG docker $USER
# Re-login, then:
docker --version
docker-compose --version
```

## 2. Start the lab

From **CyberDragon** repo root:

```bash
cd axix-ot-lab
docker compose up -d
docker ps
```

You should see: `openplc`, `fuxa`, `kali`, `ot-lab-postgres`, `axix_edge`.

## 3. PLC (Modbus server)

The **openplc** service is a minimal Modbus TCP server (pymodbus) listening on port 502. It starts automatically with the stack; no web UI or login. Coils and holding registers are available at address 0; FUXA and the traffic generator can read/write them.

## 4. Configure FUXA (SCADA)

1. Open **http://localhost:1881**
2. New project → add **Device**: Modbus TCP, Host: `openplc`, Port: `502`, Unit ID: `1`.
3. Add tags (e.g. Coil 0, Holding Register 0) and a dashboard widget.
4. SCADA will poll the PLC and generate more Modbus traffic.

## 5. Monitor with the Edge

- **Dashboard**: **http://localhost:8001** (health, assets, events).
- **Traffic**: The Edge container runs a small Modbus client that polls `openplc` every second so the Edge’s capture on `eth0` sees real Modbus (and any FUXA↔OpenPLC traffic that the bridge exposes).

Verify capture in the Edge container:

```bash
docker exec -it axix_edge bash
apt-get update && apt-get install -y tcpdump 2>/dev/null || true
tcpdump -i eth0 port 502 -n
```

You should see Modbus TCP (e.g. Read Coils, Read Holding Registers).

## 6. More traffic from Kali (optional)

```bash
docker exec -it kali bash
apt update && apt install -y python3-pip && pip install pymodbus
python3 -c "
from pymodbus.client import ModbusTcpClient
import time
c = ModbusTcpClient('openplc', port=502)
while True:
    c.read_coils(0, 10)
    time.sleep(0.5)
"
```

## 7. Simulate attack (optional)

From Kali:

```bash
nmap -p 502 openplc
# or
apt install -y hping3 && hping3 -S -p 502 openplc --flood
```

Use the Edge dashboard and events to observe scan/flood behavior.

## 8. Stop the lab

```bash
docker compose down
```

## Limitation (same-PC / bridge)

On a single Docker bridge, the Edge container only sees:

- Traffic **to/from the Edge container** (e.g. its own traffic generator ↔ OpenPLC).
- Depending on the bridge, it may or may not see FUXA ↔ OpenPLC.

For full passive visibility of all SCADA↔PLC traffic you’d use a SPAN/TAP or host networking with traffic routed through the host. For protocol-level validation and demos, this lab is sufficient.

## Optional: second PLC

In `docker-compose.yml` you can add `openplc2` (same image, different container name and ports) to simulate a multi-PLC site.
