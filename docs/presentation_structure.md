# Presentation Structure
## Cybersecurity Log Monitoring System

---

## Slide Outline

### 1. Title Slide
- **Title**: End-to-End Cybersecurity Log Monitoring System
- **Subtitle**: Enterprise-Grade Security Analytics Platform
- **Key Visual**: Architecture overview diagram

### 2. Problem Statement
- 10,000+ security events per day across enterprises
- Manual log review is unsustainable
- Alert fatigue leads to missed threats
- Compliance requirements demand auditability

### 3. Solution Architecture
- **Diagram**: Full system architecture (Mermaid flowchart)
- Data flow: Sources → Ingestion → Processing → Storage → Analytics
- Key differentiators: Real-time + batch, MITRE mapping, automated alerting

### 4. Data Warehouse Design
- **Star Schema**: Central fact table + 6 dimensions
- **Snowflake Schema**: Normalized sub-dimensions
- **Key Metrics**: 1000+ synthetic events, JSONB semi-structured support
- **Visual**: ERD diagram

### 5. Advanced SQL Techniques
- **CTEs**: Lateral movement tracing, threat correlation
- **Window Functions**: Brute-force detection, session gap analysis
- **Indexing**: B-Tree, GIN, partial, covering indexes
- **Partitioning**: Range (monthly) + list (severity)
- **Materialized Views**: 5 pre-aggregated dashboard KPIs

### 6. ETL/ELT Pipeline
- **Multi-format extraction**: Syslog, JSON, CSV, XML
- **Transformation**: 15 threat keywords, 7 timestamp formats, dedup
- **Loading**: Bulk insert, upsert (ON CONFLICT), MV refresh
- **Orchestration**: Airflow DAG with 15-min schedule

### 7. Spark Processing
- **Batch Analysis**: Threat aggregation, MITRE distribution, user risk scoring
- **Streaming**: Kafka → Spark Structured Streaming → PostgreSQL
- **Anomaly Detection**: Z-Score, K-Means clustering, spike detection

### 8. Snowflake Optimization
- **VARIANT columns**: Semi-structured JSON storage
- **FLATTEN/LATERAL**: Multi-level array explosion
- **Time Travel**: Point-in-time queries, UNDROP, CLONE
- **Clustering Keys**: Date + severity optimized pruning
- **Search Optimization**: Point lookup acceleration

### 9. Security Implementation
- **RBAC**: 5-role hierarchy with column-level grants
- **Data Masking**: IP, username, email, raw log masking functions
- **Row-Level Security**: Time + severity + department policies
- **Governance**: Classification, encryption, compliance mapping

### 10. Dashboard Demo
- **Real-Time Monitor**: KPIs, timeline, threat categories, live feed
- **Threat Analytics**: MITRE heatmap, attack patterns, risk distribution
- **Executive Summary**: Security posture gauges, action items
- **Tech**: Streamlit + Plotly with premium dark theme

### 11. Performance & Optimization
- PostgreSQL tuning (connection pooling, WAL, autovacuum)
- Spark optimization (AQE, broadcast joins, caching)
- Query benchmarking (8 pattern profiles with P95 tracking)
- Dashboard caching strategy

### 12. DevOps & Deployment
- Docker Compose: 6 services orchestrated
- Auto-initialization: Schema + seed data on first boot
- Health checks and monitoring
- Environment-based configuration

### 13. Future Enhancements
- Machine learning threat scoring (scikit-learn, PyTorch)
- SOAR integration (automated response playbooks)
- STIX/TAXII threat intelligence feeds
- Multi-tenant SaaS deployment
- GraphQL API for external consumers

### 14. Q&A
- Key metrics and differentiators summary
- Technology decision rationale
- Scalability considerations

---

## Demo Script

1. `docker-compose up -d` — Start all services
2. Open `http://localhost:8501` — Streamlit dashboard
3. Navigate through 3 pages: Real-Time → Threat Analytics → Executive
4. Show filter interactions and real-time KPI updates
5. Open `http://localhost:8080` — Spark Master UI
6. Optional: Run `python -m etl.pipeline --source sample_data/`
