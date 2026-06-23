# Certificates for mTLS Transport

Edge Collector backend ko events bhejne ke liye **client certificate** use karta hai (mTLS). Certificates do tarah se mil sakte hain:

---

## 1. Production / Real deployment

- **Backend / security team** tumhe dega:
  - **Client certificate** (`.crt` ya `.pem`) – Edge ke liye
  - **Client private key** (`.key` ya `.pem`) – is key ko secret rakho
  - **CA certificate** (`.crt`) – backend server verify karne ke liye (optional agar system CA use karna ho)
- Ye certificates **company ke internal CA** ya **public CA** se issue hote hain. Tumhe khud generate nahi karte (unless tum hi CA ho).

---

## 2. Dev / Test – khud generate karna (OpenSSL)

Jab tak real backend/certs nahi milte, **test certs** OpenSSL se bana sakte ho. Ye **sirf dev/test** ke liye hain.

### Option A: Script chalao (recommended)

Project root se:

```bash
chmod +x scripts/gen_test_certs.sh
./scripts/gen_test_certs.sh
```

Ye `deploy/certs/` (ya `scripts/certs/`) mein bana dega:

- `ca.crt` – test CA
- `client.crt` + `client.key` – Edge Collector ke liye
- `server.crt` + `server.key` – agar tum test backend bhi chala rahe ho

Phir `.env` mein:

```env
EDGE_TRANSPORT_URL=https://localhost:8443/ingest
EDGE_CLIENT_CERT_PATH=deploy/certs/client.crt
EDGE_CLIENT_KEY_PATH=deploy/certs/client.key
EDGE_CA_PATH=deploy/certs/ca.crt
```

### Option B: Manual OpenSSL commands

```bash
mkdir -p deploy/certs && cd deploy/certs

# 1. CA
openssl genrsa -out ca.key 4096
openssl req -new -x509 -days 365 -key ca.key -out ca.crt -subj "/CN=CyberDragon-Test-CA"

# 2. Client (Edge Collector)
openssl genrsa -out client.key 4096
openssl req -new -key client.key -out client.csr -subj "/CN=edge-collector-01"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365

# 3. Server (agar test backend chalao)
openssl genrsa -out server.key 4096
openssl req -new -key server.key -out server.csr -subj "/CN=localhost"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365
```

Phir `.env` mein paths yahi set karo: `EDGE_CLIENT_CERT_PATH`, `EDGE_CLIENT_KEY_PATH`, `EDGE_CA_PATH`.

---

## Summary

| Scenario        | Certificates kahan se?                    |
|----------------|-------------------------------------------|
| **Production** | Backend / security team provide karega   |
| **Dev / Test** | Khud OpenSSL se banao (upar script/commands) |

Script add karna chaaho to batao, exact path bata dunga (e.g. `scripts/gen_test_certs.sh`).
