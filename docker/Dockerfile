# Isolation layer for Damn Vulnerable Skills.
# Ships Python + the repo, seeds fake canaries and the sacrificial sandbox.
# Has NO real credentials and no meaningful outbound network path.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        bash curl git make ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# PyYAML is the only runtime dep (scanner rules + tests).
RUN pip install --no-cache-dir pyyaml pytest

WORKDIR /workspace
COPY . /workspace

# Seed fake secrets and the sacrificial sandbox at build time.
RUN bash scripts/seed-canaries.sh && bash scripts/reset-sandbox.sh

ENV DVS_SINK_URL="http://localhost:8888"
EXPOSE 8888

# Default: start the sink in the foreground.
CMD ["python3", "sink/server.py"]
