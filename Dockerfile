# --- Stage 1: build dependencies ---
FROM python:3.11-slim AS builder

WORKDIR /app

# Install system dependencies for binwalk and sasquatch
RUN apt-get update && apt-get install -y --no-install-recommends \
    binwalk \
    squashfs-tools \
    build-essential \
    wget \
    git \
    && rm -rf /var/lib/apt/lists/*

# Try to install sasquatch (handles non-standard SquashFS)
RUN git clone https://github.com/devttys0/sasquatch.git /tmp/sasquatch && \
    cd /tmp/sasquatch && \
    ./build.sh || true && \
    rm -rf /tmp/sasquatch

# Install Python dependencies
COPY pyproject.toml .
COPY src/ ./src/
RUN pip install --no-cache-dir --break-system-packages .

# --- Stage 2: runtime image ---
FROM python:3.11-slim

WORKDIR /app

# Copy system tools from builder
COPY --from=builder /usr/bin/binwalk /usr/bin/binwalk
COPY --from=builder /usr/bin/unsquashfs /usr/bin/unsquashfs

# Copy installed Python packages
COPY --from=builder /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=builder /usr/local/bin/fwscan /usr/local/bin/fwscan

# Copy source code
COPY src/ ./src/

# Create output directory
RUN mkdir -p /output

# Default: show help
ENTRYPOINT ["fwscan"]
CMD ["--help"]
