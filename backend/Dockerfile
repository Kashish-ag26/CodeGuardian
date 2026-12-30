FROM python:3.12-slim

ARG GITLEAKS_VERSION=8.30.1

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SCANNER_HOME=/tmp/cg_scanner_home \
    PORT=7860 \
    DATABASE_URL=sqlite:////tmp/codeguardian.db

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    tar \
    && rm -rf /var/lib/apt/lists/*

# Install Gitleaks matching container architecture
RUN ARCH="$(uname -m)" && \
    case "$ARCH" in \
      x86_64) GL_ARCH="x64" ;; \
      aarch64|arm64) GL_ARCH="arm64" ;; \
      *) echo "Unsupported architecture: $ARCH" && exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/gitleaks.tar.gz \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL_ARCH}.tar.gz" && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    chmod +x /usr/local/bin/gitleaks && \
    rm -f /tmp/gitleaks.tar.gz

WORKDIR /app/backend

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Verify all four real security scanners are installed and executable at build time
RUN mkdir -p "${SCANNER_HOME}" && \
    HOME="${SCANNER_HOME}" semgrep --version && \
    bandit --version && \
    pip-audit --version && \
    gitleaks version

COPY app ./app

# UID 1000 ensures compatibility with Hugging Face Spaces Free Docker as well as Render/Railway
RUN useradd --create-home --uid 1000 --shell /usr/sbin/nologin codeguardian && \
    chown -R codeguardian:codeguardian /app "${SCANNER_HOME}"

USER codeguardian

EXPOSE 7860 8000

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-7860}/api/health" || exit 1

CMD ["sh", "-c", "uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-7860} --workers 1"]
