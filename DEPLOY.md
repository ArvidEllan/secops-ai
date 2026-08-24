# Deploying SecOps AI Platform

## 1. Docker Compose (recommended)

```bash
cp .env.example .env      # adjust cadence/retention if needed
docker compose up -d --build
docker compose ps
```

| Service | Image | Host port | Notes |
|---|---|---|---|
| `api` | `secops-core-api:latest` | `127.0.0.1:8787` → container `8080` | dashboards + JSON API + guard |
| `flows` | `secops-flows:latest` | `127.0.0.1:9090` → container `9090` | scheduler jobs + SSE stream |

Volumes:
- `./data/seed` mounted **read-only** into the API — ground truth stays on the host.
- `./data/runtime` shared between API and flows — the scan journal + job state.
- named volume `secops-audit` → `/app/logs` — audit trail survives restarts.
- `./reports` bind mount in flows — generated weekly reports appear on the host.

Verify:

```bash
curl -s localhost:8787/api/health
curl -s localhost:8787/api/version
curl -s localhost:9090/healthz
bash tests/smoke.sh
```

Logs & audit trail:

```bash
docker compose logs -f api flows
docker compose exec api ls /app/logs/mcp-audit
```

### Reverse proxy

The compose file binds to loopback only. To publish externally, put an
authenticating proxy (SSO/OIDC, mTLS, or VPN) in front and forward to the
container ports; never expose raw ports on a public interface.

## 2. ECS Fargate

`deploy/ecs-task-def.json` defines both containers on one task (`awsvpc`,
Fargate). Adjust:

1. Replace `<ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/secops-core-api:latest`
   and `…/secops-flows:latest` with your pushed images:
   ```bash
   docker compose build
   docker tag secops-core-api:latest <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/secops-core-api:latest
   docker tag secops-flows:latest   <ACCOUNT>.dkr.ecr.<REGION>.amazonaws.com/secops-flows:latest
   docker push …   # both images
   ```
2. Set the log group/region in each `logConfiguration`.
3. Wire persistence for `/app/logs` and `/app/data/runtime` (EFS read-write)
   so audit retention holds across task recycling; keep `/app/data/seed`
   either baked or EFS-mounted read-only.
4. Register the definition and create the service:
   ```bash
   aws ecs register-task-definition --cli-input-json file://deploy/ecs-task-def.json
   aws ecs create-service --cluster <cluster> --service secops-ai \
     --task-definition secops-ai --launch-type FARGATE --desired-count 1 \
     --network-configuration 'awsvpcConfiguration={subnets=[<subnet>],securityGroups=[<sg>]}'
   ```

## 3. Configuration reference

### Core API
| Env | Default | Purpose |
|---|---|---|
| `SECOPS_BIND` / `SECOPS_HTTP_PORT` | `0.0.0.0` / `8080` | listener |
| `SECOPS_SEED_DIR` | `<root>/data/seed` | seed location |
| `SECOPS_RUNTIME_DIR` | `<root>/data/runtime` | scan journal + CTI snapshot |
| `SECOPS_AUDIT_DIR` | `<root>/logs/mcp-audit` | audit/alert JSONL |
| `SECOPS_APPS_DIR` | `<root>/apps` | dashboard static root |
| `SECOPS_ALLOW_PRIVATE_TARGETS` | `false` | allow http-check against private IPs (lab only!) |
| `SECOPS_NVD_API_KEY` | *(empty)* | optional NVD API key for higher rate limits |

### Flows worker
| Env | Default | Purpose |
|---|---|---|
| `FLOWS_PORT` | `9090` | HTTP/SSE listener |
| `SECOPS_API_URL` | `http://127.0.0.1:8080` | core API base (`http://api:8080` in compose) |
| `SCAN_INTERVAL_SEC` | `1800` | attack-surface scan cadence |
| `SLA_INTERVAL_SEC` | `900` | SLA watch cadence |
| `CTI_INTERVAL_SEC` | `604800` | threat-intel weekly check cadence |
| `REPORT_INTERVAL_SEC` | `604800` | weekly report cadence |
| `PRUNE_INTERVAL_SEC` | `86400` | retention prune cadence |
| `AUDIT_RETENTION_DAYS` | `90` | audit/alert retention target |
| `SECOPS_AUDIT_DIR` / `SECOPS_REPORTS_DIR` / `SECOPS_RUNTIME_DIR` | repo defaults | volume overrides |

## 4. Upgrades & ops notes

- Both images are rebuilt from source on `--build`; no external dependencies,
  so builds work fully offline given the base images.
- Seed changes: edit files under `data/seed`, then `POST /api/admin/reload`
  (or restart the api container).
- Audit retention is enforced by the flows `prune` job against
  `AUDIT_RETENTION_DAYS`. The Live Ops page streams new records as they land.
- Healthchecks: `api` uses `/api/health`; `flows` uses `/healthz`;
  compose gates `flows` startup on `api` health.
