# Testing Metadata Parsers & UI for New Protocols

## 1. How to test (no Edge app)

### Unit tests (IT/IIoT metadata parsers)

```bash
cd /home/axtech/Documents/CyberDragon
PYTHONPATH=. python cyberdragon_edge/tests/test_metadata_parsers.py
```

### Quick integration script (dispatcher + sample packets)

```bash
PYTHONPATH=. python cyberdragon_edge/run_metadata_parsing_test.py
```

This runs RDP, SSH, SMB, DNS, MQTT, HTTP, AMQP sample packets through the metadata dispatcher and prints OK/FAIL.

### OT parsers (Modbus, DNP3, OPC-UA)

```bash
PYTHONPATH=. python cyberdragon_edge/run_ot_parsing_test.py
```

---

## 2. Is there a need to change the UI for the new protocols?

**Yes, but only so that when you add metadata events to the pipeline, the dashboard can show them.**

### What was changed in the UI

- **Events table** now has:
  - **Details** – for OT: FC, action_type, ref; for **metadata**: `action` and `user_hint` (e.g. SESSION_START, SSH version, SNI hostname).
  - **Exposure** – new column: Yes/No/— from `payload.external_exposure` (for IT/IIoT metadata events).
- So the same Events page can show both **OT events** (Modbus, DNP3, OPC-UA with Control/Safety) and **metadata events** (RDP, SSH, SMB, DNS, NTP, HTTP/HTTPS, MQTT, AMQP with action/user_hint and Exposure).

### When do the new protocols appear in the UI?

**The Edge app is now integrated with the metadata parsers.** When you run the Edge app with `PYTHONPATH` including the project root (so `cyberdragon_edge` is importable):

1. Capture runs **OT parsers** (Modbus, DNP3, OPC-UA) and **metadata parsers** (RDP, SSH, SMB, LDAP, DNS, NTP, HTTP/HTTPS, MQTT, AMQP).
2. Both kinds of events are written to the **same `events` table**.
3. The **Events** tab shows all of them: Protocol, Details (action, user_hint for IT/IIoT), Control/Safety (OT), Exposure (IT/IIoT).

So you will see IT/IIoT protocols in the UI when there is **traffic on those ports** (e.g. SSH on 22, HTTP on 80, MQTT on 1883). If you only have Modbus/DNP3/OPC-UA traffic, you will only see those until you generate or capture RDP/SSH/HTTP/MQTT/etc.

### How to run the Edge app (so metadata is active)

From the project root, with `cyberdragon_edge` on the path:

```bash
cd /home/axtech/Documents/CyberDragon
PYTHONPATH=. python edge/main.py
```

Or set `PYTHONPATH` once: `export PYTHONPATH=/home/axtech/Documents/CyberDragon` then `python edge/main.py`.  
If `cyberdragon_edge` is not importable, the app still runs but only OT parsers are used (no RDP/SSH/MQTT etc. in the UI).

### Summary

| What | How |
|------|-----|
| Test metadata parsers only | `python cyberdragon_edge/tests/test_metadata_parsers.py` or `run_metadata_parsing_test.py` |
| UI for new protocols | Details shows action/user_hint; Exposure column added. |
| See IT/IIoT in dashboard | Run Edge app with `PYTHONPATH=.`; capture traffic on 22, 80, 443, 3389, 1883, etc. |
