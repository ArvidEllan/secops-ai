# Company X — Infrastructure Map (Product → Service → Provider)

> Sample/illustrative data for the SecOps AI Platform. Ground truth for agents.
> Machine-readable equivalents live in `data/seed/services.json`.

## Products
| Product | Description | Backed by services |
|---------|-------------|--------------------|
| Treasury Portal | Corporate treasury & payouts UI | payment-service, ledger-service, auth-service |
| B2B API | Partner-facing payments API | payment-service, compliance-service, auth-service |
| Pavian API | Public crypto settlement API | wallet-service, blockchain-indexer, auth-service |
| Admin Dashboard | Internal ops console | auth-service, kyc-service, ledger-service |

## Services and pods
| Service | Type | Tier | Owning pod | Category |
|---------|------|------|------------|----------|
| payment-service | eks | critical | payments-pod | payments |
| ledger-service | eks | critical | payments-pod | financial |
| auth-service | eks | critical | identity-pod | onboarding |
| wallet-service | eks | high | blockchain-pod | blockchain |
| blockchain-indexer | serverless | high | blockchain-pod | blockchain |
| compliance-service | eks | high | compliance-pod | compliance |
| kyc-service | serverless | high | compliance-pod | compliance |
| notification-service | serverless | medium | platform-pod | supporting |
| reporting-service | serverless | low | platform-pod | supporting |
| ml-fraud-scorer | eks | high | ai-platform-pod | internal_platform |

## External providers
| Provider | Used by | Purpose | SLA (RTO align) |
|----------|---------|---------|-----------------|
| Fireblocks | wallet-service | Custody / MPC signing | 4h |
| Archer | compliance-service | GRC / risk register sync | 24h |
| Sardine | kyc-service | Identity & fraud signals | 8h |
| Datadog | all | Observability | n/a |

## Container registries
- **Managed:** `123456789012.dkr.ecr.us-east-1.amazonaws.com/*` (company-x ECR).
- **Third-party:** `docker.io/*`, `ghcr.io/*`, `public.ecr.aws/*` — flagged for extra tracking.

## AI / ML components
- `ml-fraud-scorer`: XGBoost model, served via FastAPI; consumes `sagemaker` endpoints.
- LLM integration: `compliance-service` calls an internal summarization LLM for SAR drafting.
- Data pipelines: `blockchain-indexer` → feature store → `ml-fraud-scorer`.
