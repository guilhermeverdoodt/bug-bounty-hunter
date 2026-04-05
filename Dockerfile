FROM python:3.12-slim

WORKDIR /app

# Install system deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml .
RUN pip install --no-cache-dir .

COPY src/ src/

# Data directory
RUN mkdir -p /data
ENV BH_DATA_DIR=/data

CMD ["python", "-m", "src.cli", "run"]
