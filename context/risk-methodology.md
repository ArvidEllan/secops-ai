# Company X — Risk Assessment Methodology

## 1. Scoring model
Risk is scored as **Impact × Likelihood**, each on a 1–5 scale.

### Likelihood (1–5)
| Score | Label | Meaning |
|-------|-------|---------|
| 5 | Almost Certain | Actively exploited in the wild; exploit is public + trivial |
| 4 | Likely | Public exploit exists; low skill required |
| 3 | Possible | PoC exists; moderate skill / access required |
| 2 | Unlikely | Theoretical; high skill or privileged access required |
| 1 | Rare | No known path; strong preconditions |

### Impact (1–5)
| Score | Label | Meaning |
|-------|-------|---------|
| 5 | Critical | Loss of funds, mass PII breach, or Critical-tier outage |
| 4 | High | Significant data exposure or High-tier service outage |
| 3 | Medium | Limited data exposure or Medium-tier degradation |
| 2 | Low | Minor, contained impact |
| 1 | Minimal | Negligible impact |

## 2. Risk score matrix
| Likelihood \ Impact | 1 | 2 | 3 | 4 | 5 |
|---------------------|---|---|---|---|---|
| 5 | 5 | 10 | 15 | 20 | 25 |
| 4 | 4 | 8  | 12 | 16 | 20 |
| 3 | 3 | 6  | 9  | 12 | 15 |
| 2 | 2 | 4  | 6  | 8  | 10 |
| 1 | 1 | 2  | 3  | 4  | 5  |

## 3. Risk bands
| Band | Score range | Response SLA |
|------|-------------|--------------|
| Critical | 15–25 | Remediate / mitigate within 48h |
| High     | 10–14 | Remediate within 7 days |
| Medium   | 5–9   | Remediate within 30 days |
| Low      | 1–4   | Track; remediate on normal cycle |

## 4. Deriving Likelihood from vulnerability signals
When triaging a CVE, derive Likelihood from observable signals:
- **Exploit available = true** and **EPSS ≥ 0.5** → Likelihood 5
- **Exploit available = true** and **EPSS ≥ 0.3** → Likelihood 4
- **EPSS ≥ 0.3** (no public exploit) → Likelihood 3
- **In production + internet-exposed service** → +1 (cap at 5)
- Otherwise base on CVSS: ≥9.0→3, ≥7.0→2, else 1

Impact is taken from the affected service's **BIA tier**:
Critical→5, High→4, Medium→3, Low→2.

## 5. Control categorization
Every control is one of:
- **Likelihood reduction** (preventive): patching, WAF, network policy, IAM least privilege.
- **Impact reduction** (detective / responsive): monitoring, backups, segmentation, incident response.

## 6. RTO / RPO anomaly rules
A dependency graph is **anomalous** when any of the following hold:
1. An upstream dependency has a **longer RTO** than the downstream service that relies on it.
2. A **Critical** tier service has a longer RTO than a service it depends on that is non-critical.
3. A service depends on an external provider whose SLA is not aligned with the service RTO.

## 7. Attack-surface exposure scoring (ASM)

Attack-surface assets (websites, API endpoints, IP assets) are scored with the same
Impact × Likelihood matrix as vulnerabilities.

### Impact (per asset class)
- **Website / endpoint**: highest BIA tier of the backing service(s). Endpoints that
  handle PII have an impact floor of **4** ("significant data exposure").
- **IP asset**: tier of the mapped service; **unmapped** internet-facing assets default to
  **3** (unknown ownership = unknown blast radius, scored conservatively).

### Likelihood = 1 + Σ issue weights (capped at 5)
| Signal | Code | Weight |
|---|---|---|
| Certificate expired / expires ≤14d | `cert_expired` / `cert_expiring` | 2 |
| Certificate expires ≤30d | `cert_renewal_due` | 1 |
| TLSv1.0/1.1 minimum accepted | `tls10_allowed` / `tls11_allowed` | 2 / 1 |
| Legacy protocol still offered | `legacy_protocol_offered` | 1 |
| Secure-header score <50 / <80 | `weak_header_baseline` / `partial_header_baseline` | 2 / 1 |
| No WAF in front of website | `no_waf` | 1 |
| Admin/login panel internet-reachable | `admin_panel_internet_exposed` | 1 |
| Website served without auth layer | `unauthenticated_site` | 1 |
| Internet-reachable endpoint without authN | `unauthenticated_endpoint` | 2 |
| Endpoint without rate limiting | `no_rate_limit` | 1 |
| No/basic input validation | `no_input_validation` / `basic_input_validation` | 1 / 0 |
| PII returned without authentication | `pii_without_auth` | 2 |
| Management port open to 0.0.0.0 (22/23/3389/5900/9090/3000) | `risky_port_management` | 2 |
| Datastore/queue port open to 0.0.0.0 (3306/5432/6379/…) | `risky_port_data-store` | 2 |
| Legacy service port open to 0.0.0.0 (21/445/139) | `risky_port_legacy-service` | 1 |
| Outdated software banner | `outdated_banner` | 1 |
| Critical/high attack event vs asset ≤30d — blocked | `actively_targeted` | 2 |
| Critical event with action=**allowed** (exploitation likely succeeded) | `actively_targeted` | 3 |

The **exposure index** is the mean asset risk score ÷ 25 × 100 (0–100).

## 8. SLA clock computation

Response clocks from section 3 are computed per item from its discovery date:
- Critical → due +48h · High → +168h · Medium → +720h · Low → no clock (`track_only`).
- States: `breached` (past due), `due_soon` (≤24h remaining), `on_track`, `track_only`.
- The flows worker alerts once per newly-breached item and forgets recovered items so a
  future re-breach re-alerts.

## 9. Threat-intelligence matching (CTI weekly check)

The weekly check fetches CISA KEV additions and NVD publications for a 7-day window,
then matches every advisory against the SaaS application inventory
(`data/seed/saas-apps.json`).

### Matching outcomes
| Status | Meaning |
|---|---|
| `confirmed` | Self-hosted instance whose version falls inside the advisory's affected range |
| `possible`  | Vendor-managed SaaS sharing the named product (confirm via vendor advisory), or self-hosted without pinned version |

Version-cleared instances (self-hosted, outside the affected range) are kept visible but
explicitly marked *assessed NOT affected*. Matching uses vendor + product/alias token
overlap; KEV metadata wins when an advisory appears in both feeds.

### Scoring
- **Impact** = criticality tier of the most critical matched app.
- **Likelihood**: `5` when listed as actively exploited (KEV / ransomware campaign),
  else CVSS ≥ 9 → `3`, ≥ 7 → `2`, else `1`.

The flows worker alerts once per NEW confirmed Critical/High match and forgets cleared ones.

## 10. Multi-cloud security-gap scoring (IT Landscape)

Each account/subscription/project is assessed across seven control pillars
(IAM least privilege, MFA enforcement, encryption at rest, centralized logging,
backup & restore tested, network segmentation, secrets management) with status
`pass | partial | fail`. A non-passing control becomes a **gap** scored with the org matrix:

- **Impact** = account criticality tier.
- **Likelihood** = `4` for a full fail, `2` for partial coverage.

Provider posture percentage = `100 − (Σ gap scores ÷ (accounts × pillars × 20)) × 100`,
where 20 is the maximum possible per-pillar score (impact 5 × likelihood 4).
