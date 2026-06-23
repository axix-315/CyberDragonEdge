# Builds Axix Edge (CyberDragon) for OT lab. Context = repo root (..).
FROM python:3.11-slim

# Raw packet capture in container
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy project (context is CyberDragon repo root)
COPY requirements.txt .
COPY edge ./edge
COPY config ./config
COPY axix-ot-lab/scripts ./scripts
COPY tests/data/oui_sample.txt ./oui_sample.txt

RUN mkdir -p data logs && (test -f data/oui.txt || cp oui_sample.txt data/oui.txt)

RUN pip install --no-cache-dir --default-timeout=120 -r requirements.txt pymodbus

EXPOSE 8000

CMD ["sh", "-c", "python /app/scripts/traffic_gen.py & exec python /app/edge/main.py"]
