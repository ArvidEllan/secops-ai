# SecOps AI Platform — runs the PowerShell app on cross-platform PowerShell Core (Linux).
# Base: official Microsoft PowerShell image (Debian). ~300MB, no other deps needed.
FROM mcr.microsoft.com/powershell:lts-debian-12

# Run as a non-root user (least privilege).
RUN useradd --create-home --uid 10001 secops
WORKDIR /app

# Copy the application.
COPY . /app

# Create writable runtime dirs and hand the app dir to the non-root user.
RUN mkdir -p /app/logs/mcp-audit /app/reports/weekly \
 && chown -R secops:secops /app

USER secops

# Bind to the strong wildcard so port-mapped traffic reaches the listener inside the container.
ENV SECOPS_HTTP_PORT=8787 \
    SECOPS_BIND=+ \
    SECOPS_SEED_DEMO=false

EXPOSE 8787

# Liveness: the JSON health endpoint must return 200.
HEALTHCHECK --interval=30s --timeout=5s --start-period=8s --retries=3 \
  CMD pwsh -NoLogo -NoProfile -Command "try { Invoke-WebRequest -UseBasicParsing http://localhost:$($env:SECOPS_HTTP_PORT)/api/health -TimeoutSec 3 | Out-Null; exit 0 } catch { exit 1 }"

ENTRYPOINT ["pwsh","-NoLogo","-NoProfile","-File","/app/docker/entrypoint.ps1"]
