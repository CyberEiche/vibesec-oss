# VibeSec: Autonomous AI & Application Security Platform
# Container image for GitHub Actions and On-Premises VPC execution

FROM python:3.12-slim

LABEL org.opencontainers.image.title="VibeSec"
LABEL org.opencontainers.image.description="Autonomous AI & Application Security Platform"
LABEL org.opencontainers.image.vendor="Cybereiche"
LABEL org.opencontainers.image.source="https://github.com/cybereiche/vibesec"
LABEL org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Semgrep and Python dependencies
RUN pip install --upgrade pip && \
    pip install semgrep

# Copy project files and install VibeSec
COPY pyproject.toml README.md LICENSE ./
COPY vibesec ./vibesec

RUN pip install .

# Run as non-root user for security
RUN useradd -m -u 10001 vibesec
USER vibesec

ENTRYPOINT ["vibesec"]
CMD ["scan", "."]

