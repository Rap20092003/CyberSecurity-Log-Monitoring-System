# Cybersecurity Log Monitoring System — Project Report

**Date:** February 25, 2026  
**Author:** SecOps Engineering Team  
**Version:** 2.0

---

## 1. Executive Summary

This project delivers a comprehensive **end-to-end Cybersecurity Log Monitoring System** that ingests, processes, stores, secures, and visualizes security event data from enterprise infrastructure. The system demonstrates a production-grade data pipeline architecture spanning six operational layers:

| Layer | Technologies | Purpose |
|-------|-------------|---------|
| **Ingestion** | Apache Kafka, Syslog | Real-time multi-format log collection |
| **Processing** | Python ETL, Apache Spark | Batch analytics + stream processing |
| **Storage** | PostgreSQL, Snowflake | Star/snowflake schema data warehouse |
| **Security** | RBAC, Masking, RLS | Multi-role data access governance |
| **Analytics** | Streamlit, Plotly | Interactive 3-page security dashboard |
| **Orchestration** | Docker Compose, Airflow | Container management + pipeline scheduling |

The system processes **4 log formats**, classifies threats across **15 categories** mapped to the **MITRE ATT&CK** framework, detects anomalies using **3 statistical methods**, and enforces security through a **5-role RBAC hierarchy** with dynamic data masking and row-level security.

---

## 2. System Architecture

```mermaid
flowchart TB
    subgraph Sources["📥 Log Sources"]
        FW["🔥 Firewalls"]
        IDS["🔍 IDS/IPS"]
        EP["💻 Endpoints"]
        CL["☁️ Cloud"]
    end

    subgraph Ingestion["🔄 Ingestion Layer"]
        KF["Apache Kafka"]
        SY["Syslog Parser"]
    end

    subgraph Processing["⚡ Processing Layer"]
        ETL["Python ETL"]
        SPB["Spark Batch"]
        SPS["Spark Streaming"]
        AD["Anomaly Detection"]
    end

    subgraph Storage["🏛️ Storage Layer"]
        PG["PostgreSQL"]
        MV["Materialized Views"]
    end

    subgraph Security["🔒 Security Layer"]
        RBAC["RBAC"]
        MASK["Data Masking"]
        RLS["Row-Level Security"]
    end

    subgraph Analytics["📊 Analytics Layer"]
        ST["Streamlit Dashboard"]
    end

    Sources --> Ingestion --> Processing --> Storage --> Security --> Analytics
```

### Data Flow

```
Raw Logs (Syslog, JSON, CSV, XML)
  → Extract (multi-format parser)
    → Transform (threat classification, GeoIP enrichment, deduplication)
      → Load (PostgreSQL star schema)
        → Aggregate (materialized views)
          → Visualize (Streamlit + Plotly)
```

---

## 3. Project Structure

```
Cybersecurity Log Monitoring System/
├── data_warehouse/            # Schema definitions + seed data
│   ├── star_schema.sql        #   Central fact + 6 dimension tables
│   ├── snowflake_schema.sql   #   Normalized 3NF schema variant
│   ├── seed_data.sql          #   1,000 realistic security events
│   └── schema_diagram.md      #   ERD documentation
├── sql/                       # Advanced SQL techniques
│   ├── cte_queries.sql        #   Recursive CTEs, lateral movement tracing
│   ├── window_functions.sql   #   LAG/LEAD, DENSE_RANK, rolling averages
│   ├── materialized_views.sql #   Pre-aggregated hourly/daily KPIs
│   ├── indexing_strategy.sql  #   B-Tree, GIN, partial, covering indexes
│   └── partitioning.sql       #   Range partitioning by month
├── etl/                       # Python ETL pipeline
│   ├── extract.py             #   4-format parser (Syslog, JSON, CSV, XML)
│   ├── transform.py           #   15 threat classifiers + enrichment
│   ├── load.py                #   SQL Alchemy bulk loader
│   ├── pipeline.py            #   Full pipeline orchestrator
│   └── config.py              #   Database + pipeline configuration
├── spark/                     # Apache Spark processing
│   ├── batch_processing.py    #   6 batch analysis pipelines
│   ├── streaming.py           #   Kafka → Spark Structured Streaming
│   ├── anomaly_detection.py   #   Z-Score, K-Means, spike detection
│   └── spark_config.py        #   Spark session configuration
├── snowflake/                 # Snowflake-specific features
│   ├── ddl.sql                #   Snowflake schema with VARIANT columns
│   ├── optimization.sql       #   Clustering keys + search optimization
│   ├── semi_structured.sql    #   FLATTEN, LATERAL, VARIANT queries
│   └── time_travel.sql        #   Point-in-time queries + change tracking
├── security/                  # Access control + governance
│   ├── rbac.sql               #   5-role hierarchy with grants
│   ├── data_masking.sql       #   Dynamic masking functions + views
│   ├── row_level_security.sql #   9 RLS policies + dept filtering
│   └── governance.md          #   Classification, compliance, encryption
├── dashboard/                 # Streamlit visualization
│   ├── app.py                 #   Main dashboard with KPIs
│   ├── components.py          #   Reusable UI components
│   ├── mock_data.py           #   Data generation for demo
│   └── pages/
│       ├── 1_📡_Real_Time_Monitor.py
│       ├── 2_🎯_Threat_Analytics.py
│       └── 3_📋_Executive_Summary.py
├── performance/               # Optimization documentation
│   ├── query_optimization.md  #   PostgreSQL, Spark, Kafka tuning
│   └── benchmark.py           #   Performance benchmarking script
├── docker/                    # Container definitions
│   ├── Dockerfile.dashboard   #   Streamlit container
│   └── Dockerfile.spark       #   Spark processing container
├── dags/                      # Airflow orchestration
│   └── security_log_dag.py    #   15-minute scheduled ETL pipeline
├── docs/                      # Documentation
│   ├── architecture.md        #   Mermaid architecture diagrams
│   └── presentation_structure.md
├── sample_data/               # Test data files
│   ├── firewall_logs.log      #   Syslog format
│   ├── security_events.json   #   JSON structured logs
│   └── log_export.csv         #   CSV export
├── docker-compose.yml         #   Multi-service orchestration
├── requirements.txt           #   Python dependencies
└── .env.example               #   Environment configuration
```

**Total:** 48 files across 13 directories

---

## 4. Component Deep Dive

### 4.1 Data Warehouse Design

#### Star Schema
The central **fact table** `fact_security_events` connects to **6 dimension tables** via foreign keys:

| Table | Columns | Purpose |
|-------|---------|---------|
| `fact_security_events` | 20 | Event metrics, JSONB payload, risk scores |
| `dim_time` | 13 | Date hierarchy, shifts, business hours |
| `dim_source` | 13 | Log source systems (IP, OS, vendor, location) |
| `dim_threat` | 11 | MITRE ATT&CK mapping, CVE references |
| `dim_severity` | 8 | SLA targets, escalation rules |
| `dim_user` | 10 | User identity, privilege levels |
| `dim_destination` | 10 | Network targets, geo-coordinates |

#### Seed Data
- **1,000 realistic security events** with diverse threat categories
- **721 time dimension records** covering a 30-day window
- **15 threat types** mapped to MITRE tactics and techniques
- **5 severity levels** with defined SLA response/resolution times

#### Snowflake Schema
A normalized variant splitting `dim_source` into `dim_source`, `dim_os_details`, `dim_vendor`, and `dim_department` — demonstrating both schema design approaches.

---

### 4.2 Advanced SQL Techniques

#### Common Table Expressions (4 queries)
| Query | Technique | Purpose |
|-------|-----------|---------|
| Lateral movement chain | `WITH RECURSIVE` | Traces attacker paths across hosts (up to 10 hops) |
| Multi-vector correlation | Multi-level CTE | Identifies coordinated attacks from multiple sources |
| Deduplication | `ROW_NUMBER()` | Removes duplicate events within 1-minute windows |
| Top-N threats | Running totals | Ranks threats per category with cumulative counts |

#### Window Functions (5 queries)
| Query | Functions Used | Detection Target |
|-------|---------------|-----------------|
| Rapid-fire login detection | `LAG`, `LEAD`, range frames | Brute-force attacks (< 5s between attempts) |
| Most attacked hosts | `DENSE_RANK`, `PARTITION BY` | Top-N targets by severity tier |
| 7-day rolling severity | `AVG OVER (ROWS)` | Gradual escalation detection |
| Cumulative threat tracking | `SUM OVER`, `PERCENT_RANK`, `NTILE` | Threat accumulation patterns |
| Session gap analysis | `LAG` + Z-Score | Unusual silence periods (evasion) |

#### Indexing Strategy (16 indexes)
- **7 B-Tree indexes** — timestamp, composite, covering
- **3 GIN indexes** — JSONB payload, protocol, geo filtering
- **3 Partial indexes** — high severity, active alerts, failed auth
- **1 Covering index** — dashboard KPI queries
- **2 Dimension indexes** — IP, MITRE technique lookups

#### Materialized Views (4 views)
| View | Aggregation | Use Case |
|------|-------------|----------|
| `mv_hourly_event_summary` | Per-hour, by severity + type | Dashboard time-series chart |
| `mv_daily_threat_summary` | Per-day, by threat + MITRE tactic | Threat analytics page |
| `mv_source_risk_profile` | Per-source, risk scoring | Top attackers widget |
| `mv_severity_sla_compliance` | Per-severity, SLA tracking | Executive summary |

#### Table Partitioning
Range partitioning of `fact_security_events` by month with automatic child table creation and indexes.

---

### 4.3 Python ETL Pipeline

#### Extract Layer
Supports **4 log formats** with automatic format detection by file extension:

| Format | Parser | Key Features |
|--------|--------|-------------|
| Syslog (RFC 3164/5424) | Regex-based | Dual-pattern fallback, priority extraction |
| JSON | `json.loads` | JSON-lines + JSON array support |
| CSV | `csv.DictReader` | Header-aware column mapping |
| Windows Event XML | `xml.etree.ElementTree` | Namespace-aware, EventData extraction |

#### Transform Layer
- **15 threat keyword classifiers** (brute force, malware, SQL injection, ransomware, phishing, DDoS, exfiltration, port scan, privilege escalation, C2, PowerShell, etc.)
- **Risk score calculation** (0–100) with severity mapping
- **IP extraction** via regex for source/destination parsing
- **Timestamp normalization** across 6 formats
- **Deduplication** using SHA-256 hash keys
- **Enrichment stubs** for GeoIP (MaxMind) and threat intel (STIX/TAXII)

#### Load Layer
- **SQLAlchemy** bulk insert with batch sizing (default 1,000 rows)
- Dimension table upsert with conflict handling
- Fact table bulk loading with automatic time dimension resolution

---

### 4.4 Apache Spark Processing

#### Batch Processing (6 analyses)
| Analysis | Technique | Output |
|----------|-----------|--------|
| Threat aggregation by category | `groupBy` + multi-agg | Category-level risk metrics |
| MITRE ATT&CK distribution | `countDistinct`, technique counting | Tactic heatmap data |
| Top 20 attacking sources | Multi-join + severity filter | Attacker profile table |
| Hourly event trends | `date_trunc` time-series | Trend line data |
| User risk scoring | Weighted composite score | `0.4×avg + 0.3×max + 0.3×threats` |
| Results persistence | `write.jdbc` | `spark_threat_aggregation` table |

#### Structured Streaming
- **Kafka consumer** → JSON parse → severity enrichment → windowed aggregation
- **5-minute sliding windows** with 1-minute slide, 10-minute watermark
- **3 output sinks**: console monitor, Kafka alerts topic, PostgreSQL warehouse
- **Critical alert detection**: auto-routes risk_score ≥ 85 to alerts topic

#### Anomaly Detection (3 methods)
| Method | Algorithm | Threshold |
|--------|-----------|-----------|
| Z-Score | Per-source hourly statistics | > 3 standard deviations |
| K-Means clustering | MLlib pipeline (Assembler → Scaler → KMeans k=3) | Smallest cluster = anomalous |
| Spike detection | Rolling window (12-interval lookback) | > 2× rolling average + 2σ |

---

### 4.5 Snowflake Features

| Feature | Implementation |
|---------|---------------|
| **VARIANT columns** | `parsed_payload VARIANT` for semi-structured log data |
| **FLATTEN + LATERAL** | Extract nested array elements from JSON payloads |
| **Clustering keys** | `(event_timestamp, severity_id)` for query co-location |
| **Search optimization** | Point lookup and substring search acceleration |
| **Time travel** | `AT (TIMESTAMP => ...)` for point-in-time queries |
| **UNDROP** | Table recovery within retention window |
| **Change tracking** | `CHANGES(INFORMATION => DEFAULT)` for CDC |

---

### 4.6 Security Implementation

#### Role-Based Access Control (5 roles)

```mermaid
graph TD
    SA["security_admin"] --> AN["soc_analyst"]
    SA --> AU["auditor"]
    AN --> VW["soc_viewer"]
    SA --> ETL["etl_service"]

    style SA fill:#FF4444,color:#FFF
    style AN fill:#FF8C00,color:#FFF
    style VW fill:#FFD700,color:#000
    style ETL fill:#4A9EFF,color:#FFF
    style AU fill:#00E676,color:#000
```

| Role | Fact Table | Dimensions | Special Privileges |
|------|-----------|------------|-------------------|
| `security_admin` | Full CRUD | Full CRUD | All tables, schema changes |
| `soc_analyst` | SELECT + UPDATE annotations | SELECT | 90-day window, severity ≥ Medium |
| `soc_viewer` | SELECT (masked, 30-day) | SELECT (masked) | High/Critical only |
| `etl_service` | Full CRUD | Full CRUD | Pipeline operations |
| `auditor` | SELECT | SELECT | Full read access, audit log |

#### Dynamic Data Masking (4 functions)
| Function | Input → Output |
|----------|---------------|
| `mask_ip_address()` | `192.168.1.100` → `192.168.xxx.xxx` |
| `mask_ip_full()` | `192.168.1.100` → `xxx.xxx.xxx.xxx` |
| `mask_username()` | `admin.smith` → `a*****.s****` |
| `mask_email()` | `user@example.com` → `u***@e*****.com` |

Two role-specific masked views: `v_events_masked_viewer` (full masking) and `v_events_masked_analyst` (partial masking).

#### Row-Level Security (9 policies)
- **Time-based**: viewers limited to 30 days, analysts to 90 days
- **Severity-based**: viewers see only High/Critical events
- **Department-based**: source filtering by `user_department_mapping`
- **Update control**: analysts can only annotate events within their time window

#### Data Governance
- **4-tier classification** (Public → Internal → Confidential → Restricted)
- **6-phase data lifecycle** (Ingestion → Staging → Transform → Warehouse → Archive → Purge)
- **Compliance mapping** to SOC 2, GDPR, PCI DSS, HIPAA, NIST, ISO 27001
- **Encryption strategy**: TDE at rest, TLS 1.3 in transit, 90-day key rotation

---

### 4.7 Interactive Dashboard

The dashboard is a **3-page Streamlit application** with a premium dark-theme glassmorphism UI:

| Page | Key Visualizations |
|------|-------------------|
| **Home** | 4 KPI cards, feature grid, architecture summary |
| **📡 Real-Time Monitor** | Live event feed, time-series area chart, severity donut, source bar chart |
| **🎯 Threat Analytics** | MITRE ATT&CK heatmap, threat category pie, treemap, risk distribution |
| **📋 Executive Summary** | Security posture gauge, SLA compliance bars, geo-attack map, trend sparklines |

**Design System:**
- Dark theme with glassmorphism (frosted-glass cards, gradient text)
- Color palette: `#00D4FF`, `#4A9EFF`, `#8B5CF6`, `#00E676`, `#FF4444`
- Responsive grid layouts, hover effects, subtle animations

---

### 4.8 Orchestration

#### Docker Compose (4 services + 2 optional)

| Service | Image | Port | Profile |
|---------|-------|------|---------|
| PostgreSQL | `postgres:16-alpine` | 5432 | core |
| Dashboard | Custom (Dockerfile.dashboard) | 8501 | core |
| Spark Master | `apache/spark:3.5.4` | 8080, 7077 | `spark` |
| Spark Worker | `apache/spark:3.5.4` | — | `spark` |
| Zookeeper | `confluentinc/cp-zookeeper:7.6.0` | — | `kafka` |
| Kafka | `confluentinc/cp-kafka:7.6.0` | 9092 | `kafka` |

**Usage:**
```bash
# Core services (PostgreSQL + Dashboard)
docker-compose up -d

# Full stack
docker-compose --profile spark --profile kafka up -d
```

#### Apache Airflow DAG
- **15-minute schedule** for ETL pipeline execution
- Sensors for file availability + database connectivity
- Task flow: extract → transform → load → refresh materialized views → health check

---

### 4.9 Performance Tuning

| Area | Optimizations |
|------|--------------|
| **PostgreSQL** | Connection pooling, WAL tuning, parallel queries, autovacuum for high-ingest tables |
| **Spark** | AQE, broadcast joins for dimensions, predicate pushdown, DataFrame caching |
| **Kafka** | Batch sizing (32KB), LZ4 compression, manual offset commits |
| **Dashboard** | `@st.cache_data` (TTL 300s), materialized view queries, Plotly data point limits |

**Target KPIs:**

| Metric | Target | Alert Threshold |
|--------|--------|-----------------|
| ETL throughput | > 10K events/sec | < 5K events/sec |
| Query P95 latency | < 500ms | > 2s |
| Dashboard load time | < 3s | > 5s |
| Kafka consumer lag | < 1,000 msgs | > 10,000 msgs |

---

## 5. Deployment Status

### Current State (Verified)

| Component | Status | Details |
|-----------|--------|---------|
| PostgreSQL | ✅ Running | Healthy, all 8 init scripts executed cleanly |
| Dashboard | ✅ Running | HTTP 200 at `http://localhost:8501` |
| Spark | ⏸ Available | Requires `--profile spark` (image: `apache/spark:3.5.4`) |
| Kafka | ⏸ Available | Requires `--profile kafka` |
| ETL Scripts | ✅ Ready | Standalone Python execution |
| SQL Scripts | ✅ Loaded | All schemas, indexes, views, security policies applied |

---

## 6. Compliance & Standards Alignment

| Framework | Coverage |
|-----------|----------|
| **SOC 2 Type II** | Access logging via RBAC audit log + pgAudit |
| **GDPR** | Data retention policies, right-to-erasure scripts, classification |
| **PCI DSS** | TDE encryption, column-level masking, least privilege |
| **HIPAA** | Immutable audit trail, access controls |
| **NIST 800-53** | MFA enforcement plan, automated alerting |
| **ISO 27001** | RBAC with RLS, data lifecycle management |
| **MITRE ATT&CK** | 15 threat mappings to tactics and techniques |

---

## 7. Future Enhancements

| Priority | Enhancement | Impact |
|----------|-------------|--------|
| 🔴 High | Unit test suite (`pytest`) | Code reliability, CI readiness |
| 🔴 High | Dashboard authentication (OAuth/LDAP) | Access control for UI |
| 🟡 Medium | Live Kafka log producer/simulator | End-to-end streaming demo |
| 🟡 Medium | ML threat scoring (XGBoost/scikit-learn) | Predictive risk classification |
| 🟡 Medium | Grafana system monitoring | ETL throughput, Kafka lag, query latency |
| 🟢 Low | GeoIP enrichment (MaxMind GeoLite2) | Real IP → location mapping |
| 🟢 Low | STIX/TAXII threat feeds | External threat intelligence |
| 🟢 Low | SOAR playbook integration | Automated incident response |

---

## 8. Conclusion

The Cybersecurity Log Monitoring System demonstrates a production-grade architecture for security event monitoring across the full data lifecycle. With **48 source files** spanning data engineering, big data processing, security, and visualization, the project serves as a comprehensive reference implementation for:

- **Data Warehouse Design** — Star + snowflake schemas with proper normalization
- **Advanced SQL** — Recursive CTEs, window functions, partial indexes, materialized views
- **ETL/ELT Engineering** — Multi-format parsing, threat classification, deduplication
- **Big Data Processing** — Spark batch analytics, structured streaming, MLlib anomaly detection
- **Security Engineering** — RBAC, dynamic masking, RLS, governance frameworks
- **Data Visualization** — Premium Streamlit dashboard with interactive Plotly charts
- **DevOps** — Docker Compose orchestration, Airflow scheduling, performance tuning
