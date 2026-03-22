# Data Governance Framework
## Cybersecurity Log Monitoring System

---

## 1. Data Classification

| Level | Label | Examples | Retention | Access |
|-------|-------|----------|-----------|--------|
| **L1** | Public | Aggregated threat stats | Indefinite | All roles |
| **L2** | Internal | Anonymised event summaries | 1 year | Analyst+ |
| **L3** | Confidential | Raw logs, IP addresses, usernames | 90 days | Analyst+ |
| **L4** | Restricted | PII, credentials, decryption keys | 30 days | Admin only |

---

## 2. Data Lifecycle Management

```
Ingestion → Staging → Transformation → Warehouse → Archive → Purge
  (Raw)     (L4)        (L3/L2)         (L2/L1)    (Cold)   (Delete)
```

| Phase | Storage | Retention | Encryption |
|-------|---------|-----------|------------|
| Raw Landing | S3/Stage | 14 days | AES-256 at rest |
| Curated | PostgreSQL/Snowflake | 90 days | TDE + TLS |
| Analytics | Materialized Views | 1 year | TLS in transit |
| Archive | S3 Glacier / Cold Storage | 7 years | AES-256 |
| Purge | N/A | After retention | Secure delete |

---

## 3. Access Control Matrix

| Resource | Admin | Analyst | Viewer | ETL | Auditor |
|----------|-------|---------|--------|-----|---------|
| `fact_security_events` | CRUD | R + annotate | R (masked, 30d) | CRUD | R |
| `dim_source` | CRUD | R | R (masked) | CRUD | R |
| `dim_threat` | CRUD | R | R | CRUD | R |
| `dim_user` | CRUD | R (dept only) | — | CRUD | R |
| Raw logs | CRUD | R | — | R | R |
| Materialized views | CRUD | R | R | Refresh | R |
| RBAC audit log | R | — | — | — | R |
| Schema DDL | CRUD | — | — | — | — |

---

## 4. Encryption Strategy

### At Rest
- **PostgreSQL**: Transparent Data Encryption (TDE) via `pgcrypto`
- **Snowflake**: Automatic AES-256 encryption (Tri-Secret Secure for Enterprise)
- **S3/Blob Storage**: SSE-S3 or SSE-KMS

### In Transit
- **Database connections**: TLS 1.3 enforced (`sslmode=verify-full`)
- **Kafka**: TLS + SASL/SCRAM-SHA-256
- **API/Dashboard**: HTTPS with certificate pinning

### Key Management
- Rotation: Every 90 days
- Storage: AWS KMS / Azure Key Vault / HashiCorp Vault
- Access: Separation of duties (key admin ≠ data admin)

---

## 5. Compliance Mapping

| Requirement | Framework | Implementation |
|-------------|-----------|----------------|
| Access logging | SOC 2 Type II | `rbac_audit_log` table + pgAudit |
| Data retention | GDPR Art. 5(1)(e) | Automatic partition archival |
| Right to erasure | GDPR Art. 17 | Username anonymization scripts |
| Encryption at rest | PCI DSS 3.4 | TDE + column-level encryption |
| MFA for admin | NIST 800-53 IA-2 | SSO with MFA enforcement |
| Least privilege | ISO 27001 A.9.4 | RBAC with RLS policies |
| Audit trail | HIPAA § 164.312 | Immutable audit log |
| Incident response | NIST CSF | Automated alerting pipeline |

---

## 6. Data Quality Rules

| Rule | Table | Check | Action |
|------|-------|-------|--------|
| Non-null timestamp | `fact_security_events` | `event_timestamp IS NOT NULL` | Reject |
| Valid IP format | `dim_source` | Regex `^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$` | Flag |
| Risk score range | `fact_security_events` | `0 ≤ risk_score ≤ 100` | Clamp |
| Deduplication | All facts | Hash-based dedup key | Merge |
| Referential integrity | All FKs | FK constraint check | Reject |
| Freshness | MVs | Refresh within 15 min | Alert |

---

## 7. Monitoring & Alerting

| Metric | Threshold | Alert Channel |
|--------|-----------|---------------|
| ETL failure rate | > 5% | PagerDuty (P2) |
| Critical events/hour | > 100 | PagerDuty (P1) |
| MV staleness | > 30 min | Slack |
| Failed login attempts | > 10/min | PagerDuty (P1) |
| Storage utilization | > 80% | Email |
| Query latency P99 | > 5s | Slack |
