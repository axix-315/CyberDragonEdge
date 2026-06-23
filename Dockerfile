FROM python:3.12-slim

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap-dev gcc \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV EDGE_DASHBOARD_HOST=0.0.0.0
ENV EDGE_DASHBOARD_PORT=18096

EXPOSE 18096

CMD ["python", "edge/main.py"]
