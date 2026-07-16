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
