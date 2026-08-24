# Meridian Fi — Infrastructure Map (Product → Service → Provider)

> Sample/illustrative data for the SecOps AI Platform. Ground truth for agents.
> Machine-readable equivalents live in `data/seed/services.json`.

## Naming conventions

| Object | Convention | Example |
|---|---|---|
| Services | kebab-case `<function>-<noun>` | `payments-engine`, `custody-vault` |
| Owning teams | `<domain>-squad` | `payments-squad`, `blockchain-squad` |
| Repositories | `<org>/<service>` on GitHub | `meridianfi/payments-engine` |
| Managed registry | ECR `123456789012.dkr.ecr.us-east-1.amazonaws.com/<service>:<semver>` | |
| Cloud assets | `<env>-<region>-<role>-<nn>` | `prod-use1-alb-console-01` |
| Domains | `<product>.meridianfi.io`; legacy estate on `meridianfi.net` | `console.meridianfi.io` |

## Products
| Product | Description | Backed by services |
|---------|-------------|--------------------|
| Treasury Console | Corporate treasury & payouts UI | payments-engine, ledger-core, identity-gateway |
| Merchant API | Partner-facing payments API | payments-engine, compliance-hub, identity-gateway |
| Settlement API | Public crypto settlement API | custody-vault, chain-indexer, identity-gateway |
| Ops Console | Internal ops console | identity-gateway, kyc-orchestrator, ledger-core |

## Services and squads
| Service | Type | Tier | Owning squad | Category |
|---------|------|------|--------------|----------|
| payments-engine | eks | critical | payments-squad | payments |
| ledger-core | eks | critical | payments-squad | financial |
| identity-gateway | eks | critical | identity-squad | iam |
| custody-vault | eks | high | blockchain-squad | blockchain |
| chain-indexer | serverless | high | blockchain-squad | blockchain |
| compliance-hub | eks | high | compliance-squad | compliance |
| kyc-orchestrator | serverless | high | compliance-squad | compliance |
| comms-dispatcher | serverless | medium | platform-squad | supporting |
| insights-reporter | serverless | low | platform-squad | supporting |
| fraud-scoring-ml | eks | high | ai-platform-squad | internal_platform |

## External providers
| Provider | Used by | Purpose | SLA (RTO align) |
|----------|---------|---------|-----------------|
| Fireblocks | custody-vault | Custody / MPC signing | 4h |
| Archer | compliance-hub | GRC / risk register sync | 24h |
| Sardine | kyc-orchestrator | Identity & fraud signals | 8h |
| Datadog | all | Observability | n/a |

## Container registries
- **Managed:** `123456789012.dkr.ecr.us-east-1.amazonaws.com/*` (Meridian Fi ECR).
- **Third-party:** `docker.io/*`, `ghcr.io/*`, `public.ecr.aws/*` — flagged for extra tracking.

## Cloud estate summary
Multi-cloud + on-prem. Authoritative machine-readable inventory lives in
`data/seed/cloud-inventory.json`; security-gap rollups are computed by the
core API (`/api/cloud/gaps`) and rendered on the IT Landscape dashboard.

| Provider | Accounts/subscriptions | Notes |
|---|---|---|
| AWS | prod-payments, prod-data, nonprod-shared | Primary estate: EKS, Lambda, RDS, S3 |
| GCP | prod-blockchain, dev-sandbox | BigQuery analytics, GCE indexer workers |
| Azure | corp-identity, dr-replica | Entra ID hybrid, DR workloads |
| On-prem | dc-east, dc-west, office-hq | VMware clusters, legacy billing VM |

## AI / ML components
- `fraud-scoring-ml`: XGBoost model, served via FastAPI; consumes managed ML endpoints.
- LLM integration: `compliance-hub` calls an internal summarization LLM for SAR drafting.
- Data pipelines: `chain-indexer` → feature store → `fraud-scoring-ml`.
