# Deploying the SecOps AI Platform

## Which tool is best?

| Your situation | Use | Why |
|----------------|-----|-----|
| Any single machine / on-prem / another laptop | **Docker Compose** | One command, portable, persists the audit trail. Start here. |
| AWS, production, keep it private | **ECS Fargate** behind an **internal** ALB | No servers to manage, scales, integrates with IAM/CloudWatch/SSO. |
| AWS, simplest single box | **EC2 + Docker Compose** | Same as local, on a private EC2 instance. |
| AWS, minimal ops, OK with a managed public endpoint | App Runner | Easiest, but **public by default** — only with SSO in front (see caveat). |

**Recommendation:** the platform is now packaged as a Docker image (the app runs on cross-platform
PowerShell 7). **Docker is the right unit of deployment.** Run it with Compose anywhere; on AWS,
run that same image on **ECS Fargate in a private subnet behind an internal ALB**. This is an
internal security tool that displays your vulnerabilities and audit data — **do not expose it to
the public internet.**

---

## Security must-dos (read before deploying)

1. **No public exposure.** Keep it in a private subnet / behind a VPN or an authenticating proxy.
   The default `docker-compose.yml` binds to `127.0.0.1` on the host for exactly this reason.
2. **Add authentication.** The app itself has no login. Put SSO in front:
   - AWS: ALB + Amazon Cognito (or OIDC) authentication action, or
   - Anywhere: an `oauth2-proxy` / reverse proxy (nginx/Caddy) enforcing your IdP.
3. **Real MCP credentials** (GitHub/Datadog/etc.) go in **AWS Secrets Manager / SSM Parameter
   Store** and are injected as `secrets` in the task definition — never baked into the image
   (`.env` is git- and docker-ignored).
4. **Persist the audit trail.** Mount durable storage at `/app/logs` (named volume locally, EFS
   on Fargate) so the MCP audit log survives restarts and meets the 90-day retention target.
5. **Terminate TLS** at the ALB / reverse proxy (the app serves plain HTTP internally).

---

## Option A — Any machine (Docker Compose)  ← start here

Requires Docker Desktop / Docker Engine.

```bash
cd secops-ai
docker compose up -d --build
# open http://localhost:8787/
docker compose logs -f          # watch it
docker compose down             # stop (named volumes keep audit logs + reports)
```

Run the tests or a report inside the container:

```bash
docker compose exec secops-ai pwsh -File /app/tests/Run-Tests.ps1
docker compose exec secops-ai pwsh -File /app/scripts/New-WeeklyReport.ps1
```

To reach it from other hosts, front it with an authenticating reverse proxy and change the port
binding from `127.0.0.1:8787:8787` to `8787:8787`.

---

## Option B — AWS ECS Fargate (recommended for AWS)

### 1. Build and push the image to ECR

```bash
AWS_ACCOUNT=<ACCOUNT_ID>; REGION=<REGION>
aws ecr create-repository --repository-name secops-ai --region $REGION
aws ecr get-login-password --region $REGION \
  | docker login --username AWS --password-stdin $AWS_ACCOUNT.dkr.ecr.$REGION.amazonaws.com

docker build -t secops-ai .
docker tag  secops-ai:latest $AWS_ACCOUNT.dkr.ecr.$REGION.amazonaws.com/secops-ai:latest
docker push $AWS_ACCOUNT.dkr.ecr.$REGION.amazonaws.com/secops-ai:latest
```

### 2. Register the task definition

Edit `deploy/ecs-task-def.json` (fill in `<ACCOUNT_ID>` / `<REGION>`), create the log group, register:

```bash
aws logs create-log-group --log-group-name /ecs/secops-ai --region $REGION
aws ecs register-task-definition --cli-input-json file://deploy/ecs-task-def.json --region $REGION
```

### 3. Run the service — privately

- Create/choose an ECS **cluster** (Fargate).
- Create an **internal** Application Load Balancer (scheme: `internal`) with a target group on
  port **8787**, health check path **`/api/health`**.
- Add an **authentication** action on the ALB HTTPS listener (Cognito / OIDC).
- Create an ECS **service** using the task definition, in **private subnets**, security group
  allowing 8787 only from the ALB.
- Inject MCP credentials via the task definition `secrets` block from Secrets Manager.
- For durable audit logs, add an **EFS** volume mounted at `/app/logs`.

Resource footprint is tiny: **256 CPU / 512 MB** is plenty.

---

## Option C — AWS EC2 + Docker Compose

1. Launch a small EC2 instance (t3.micro is enough) in a **private subnet**; reach it via SSM
   Session Manager or a bastion/VPN.
2. Install Docker, copy the repo (or `git clone`), then `docker compose up -d --build`.
3. Front it with an internal ALB or a reverse proxy that enforces auth. Do not open 8787 to `0.0.0.0/0`.

---

## Option D — AWS App Runner (caveat)

App Runner can deploy the ECR image directly and is the least-ops option, but its endpoint is
**public by default**. Only use it with App Runner's IAM/VPC controls plus an auth layer, or
prefer ECS Fargate for a genuinely private internal tool.

---

## What was made container-ready

- The app now runs on **PowerShell 7 (`pwsh`) on Linux** via `mcr.microsoft.com/powershell`.
- All file paths use forward slashes + `Join-Path` (portable across Windows and Linux) — verified
  by the full test suite passing unchanged.
- `server/serve.ps1` binds to `SECOPS_BIND` (`+` inside the container) and reads `SECOPS_HTTP_PORT`.
- Runs as **non-root** (uid 10001); Docker `HEALTHCHECK` hits `/api/health`.

### Note on verification
The Docker image was **not built on the authoring machine** (Docker isn't installed there), so the
Linux image build itself is unproven locally — run `docker compose up --build` once in your
environment to confirm. The application code is verified cross-platform: the 34-assertion control
suite passes with the portable paths, and `pwsh`/HttpListener are supported on Linux. If binding to
`+` is ever rejected on your host, set `SECOPS_BIND=*` as an alternative wildcard.
