# 🛡️ Cybersecurity Log Monitoring System

A comprehensive, end-to-end security information and event management (SIEM) system for ingesting, processing, storing, analyzing, and visualizing cybersecurity logs at scale.

![Architecture](docs/architecture_banner.png)

---

## 🏗️ Architecture Overview

```
┌─────────────┐   ┌──────────┐   ┌───────────────┐   ┌──────────────┐   ┌────────────────┐
│  Log Sources │──▶│  Kafka   │──▶│  Spark Stream │──▶│  PostgreSQL  │──▶│   Streamlit    │
│  (syslog,   │   │  Broker  │   │  / Batch      │   │  Data        │──▶│   Dashboard    │
│   JSON,CSV) │   └──────────┘   └───────────────┘   │  Warehouse   │   └────────────────┘
└─────────────┘                                       └──────────────┘
       │                                                     ▲
       └──────────── Python ETL Pipeline ────────────────────┘
```

## 📦 Components

| Component | Technology | Description |
|-----------|-----------|-------------|
| **Data Warehouse** | PostgreSQL / Snowflake | Star & Snowflake schema design |
| **ETL Pipeline** | Python, SQLAlchemy | Extract, transform, load from multiple log formats |
| **Stream Processing** | Apache Spark, Kafka | Real-time and batch log processing |
| **Storage Optimization** | Snowflake | Clustering, time travel, semi-structured data |
| **Security** | SQL RBAC, Masking | Role-based access, dynamic data masking, RLS |
| **Dashboard** | Streamlit, Plotly | Interactive threat monitoring & analytics |
| **Orchestration** | Apache Airflow | Scheduled pipeline execution |
| **Infrastructure** | Docker Compose | Full-stack containerized deployment |

## 🚀 Quick Start

### Prerequisites
- Docker & Docker Compose
- Python 3.11+ (for local development)

### Run with Docker Compose
```bash
# Clone and navigate
cd "Cybersecurity Log Monitoring System"

# Copy environment template
cp .env.example .env

# Launch all services
docker compose up -d

# Access the dashboard
open http://localhost:8501
```

### Local Development
```bash
# Create virtual environment
python -m venv venv
venv\Scripts\activate     # Windows
source venv/bin/activate  # Linux/Mac

# Install dependencies
pip install -r requirements.txt

# Run the dashboard
cd dashboard
streamlit run app.py
```

## 📁 Project Structure

```
├── dashboard/              # Streamlit interactive dashboard
│   ├── app.py              # Main entry point
│   ├── components.py       # Reusable UI components
│   ├── mock_data.py        # Demo data generator
│   ├── .streamlit/         # Streamlit configuration
│   └── pages/              # Multi-page navigation
├── data_warehouse/         # Star & Snowflake schema DDL
├── sql/                    # Advanced SQL (CTEs, window funcs, indexes)
├── etl/                    # Python ETL/ELT pipeline
├── spark/                  # PySpark batch & streaming jobs
├── snowflake/              # Snowflake-specific optimization
├── security/               # RBAC, masking, governance
├── performance/            # Benchmarks & tuning guides
├── dags/                   # Airflow DAG definitions
├── docker/                 # Dockerfiles & init scripts
├── sample_data/            # Example log files
├── docs/                   # Architecture & presentation
├── docker-compose.yml      # Full-stack orchestration
└── requirements.txt        # Python dependencies
```

## 📊 Dashboard Preview

The Streamlit dashboard provides three main views:

1. **🔴 Real-Time Monitor** — Live threat feed, auto-refreshing metrics, severity gauge
2. **📈 Threat Analytics** — Historical trends, MITRE ATT&CK heatmap, top attackers
3. **📋 Executive Summary** — KPI cards, SLA compliance, trend sparklines

## 🔒 Security Features

- **RBAC**: 5-tier role hierarchy (Security Admin → SOC Analyst → Viewer)
- **Dynamic Data Masking**: PII protection for IP addresses, emails, usernames
- **Row-Level Security**: Department and classification-based access control
- **Audit Logging**: Complete trail of data access and modifications
- **Encryption**: At-rest and in-transit encryption strategy

## 📄 Documentation

- [Project Report (PDF)](docs/project_report.pdf)
- [Architecture Diagram](docs/architecture.md)
- [Presentation Structure](docs/PRESENTATION.md)
- [Security Governance](security/governance.md)
- [Performance Tuning Guide](performance/tuning_config.md)
- [Query Optimization](performance/query_optimization.md)

## 🪪 License

This project is for educational and research purposes.
