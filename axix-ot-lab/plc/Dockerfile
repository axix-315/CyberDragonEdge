# Minimal Modbus TCP server (PLC simulator) for OT lab. Listens on 502.
FROM python:3.11-slim

RUN pip install --no-cache-dir pymodbus

WORKDIR /app
COPY server.py .

# Port 502 requires root in container (standard Modbus TCP)
EXPOSE 502
USER root
CMD ["python", "-u", "server.py"]
